# Rummikub

A self-contained, single-file Rummikub game for the browser. Built for playing with family.

**Play it live:** https://rummikub-snowy.vercel.app

No build step, no dependencies — open `index.html` and play.

## Accounts

Signing in is optional. An account is a user name and a password; the games it is in follow the
player to any device they sign in on, and the user name is the name shown in every game. Accounts
are handled by the `rummikub-auth` edge function (`supabase/functions/rummikub-auth`) and three
tables reachable only by that function (`supabase/migrations`). Passwords are kept only as a salted
PBKDF2 hash. There is no email, so a forgotten password cannot be reset. An account does not lock a
game: a game can still be read and played by whoever holds its code.

## Credits

The spoken "your turn" and countdown (`voice.mp3`) use the HTS voice "Mei" by the MMDAgent Project
Team, Nagoya Institute of Technology, licensed under
[CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). The clips were synthesised with Open JTalk
and raised in pitch; `tools/make-voice.py` rebuilds the file.
