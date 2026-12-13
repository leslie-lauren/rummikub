"""Builds voice.mp3, the spoken clips the game plays: "your turn" in Japanese and
the ten-second countdown, all in one file, and prints where each clip sits in it.

    pip install pyopenjtalk-plus lameenc numpy
    python tools/make-voice.py voice.mp3

The voice is the HTS voice "Mei" that ships with pyopenjtalk (MMDAgent Project
Team, Nagoya Institute of Technology, CC BY 3.0), spoken a little higher and
faster than recorded.
"""
import json, sys, warnings

warnings.filterwarnings("ignore")
import lameenc
import numpy as np
import pyopenjtalk

RATE = 48000
HALF_TONES = 2  # raise the pitch this much
GAP = 0.35  # silence between clips, so a clip can never bleed into the next
CLIPS = [
    ("turn", "あなたの番だよ！", 1.05),
    # English numbers as Japanese says them: ten, nine, eight ... one.
    ("10", "テン", 1.1),
    ("9", "ナイン", 1.1),
    ("8", "エイト", 1.1),
    ("7", "セブン", 1.1),
    ("6", "シックス", 1.1),
    ("5", "ファイブ", 1.1),
    ("4", "フォー", 1.1),
    ("3", "スリー", 1.1),
    ("2", "ツー", 1.1),
    ("1", "ワン", 1.1),
]


def clip(text, speed):
    wave, rate = pyopenjtalk.tts(text, speed=speed, half_tone=HALF_TONES)
    assert rate == RATE, rate
    wave = np.asarray(wave, dtype=np.float64)
    # Cut the silence either side, keeping a breath of it.
    loud = np.flatnonzero(np.abs(wave) > 0.02 * np.max(np.abs(wave)))
    pad = int(0.02 * RATE)
    wave = wave[max(0, loud[0] - pad) : loud[-1] + pad]
    # Every clip equally loud, with room to spare below full scale.
    wave = wave / np.sqrt(np.mean(wave**2)) * 0.16
    wave = wave * min(1.0, 0.9 / np.max(np.abs(wave)))
    fade = int(0.008 * RATE)
    wave[:fade] *= np.linspace(0, 1, fade)
    wave[-fade:] *= np.linspace(1, 0, fade)
    return wave


parts, cues, at = [np.zeros(int(0.15 * RATE))], {}, 0.15
for name, text, speed in CLIPS:
    wave = clip(text, speed)
    # Each cue starts a little early and ends a little late: players differ by a
    # few hundredths of a second in where they think an MP3 begins.
    cues[name] = [round(at - 0.05, 3), round(len(wave) / RATE + 0.12, 3)]
    parts += [wave, np.zeros(int(GAP * RATE))]
    at += len(wave) / RATE + GAP
pcm = (np.concatenate(parts) * 32767).astype(np.int16)

encoder = lameenc.Encoder()
encoder.set_bit_rate(64)
encoder.set_in_sample_rate(RATE)
encoder.set_channels(1)
encoder.set_quality(2)
encoder.silence()
mp3 = encoder.encode(pcm.tobytes()) + encoder.flush()
open(sys.argv[1], "wb").write(mp3)
print(json.dumps({"seconds": round(len(pcm) / RATE, 2), "bytes": len(mp3), "cues": cues}))
