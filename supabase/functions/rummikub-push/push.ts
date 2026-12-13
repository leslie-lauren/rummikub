// Turn alerts for the Rummikub game, sent as Web Push so they arrive when the
// game is closed. This file has no Deno-specific code, so the tests can run it
// in Node; index.ts wires it to the edge runtime.
//
// The page calls this function with one of:
//   { action: "key" }                         -> the public key browsers subscribe with
//   { action: "sync", sub, games }            -> this device wants alerts for these games
//   { action: "notify", code, by, v }         -> player `by` just saved version v of a game
//   { action: "seen", id, code, v }           -> this device showed version v to its player
//   { action: "test", sub }                   -> send this device a test alert
//
// What an alert says is worked out here from the saved game, never taken from
// the caller, and each device is told about each version of a game at most once.

export type Deps = {
  url: string; // the project's API URL
  key: string; // a key that may read and write the push tables
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  delayMs: number; // how long a device has to say it already showed a change
  subject: string; // contact URL the push services ask for
  defer?: (work: Promise<unknown>) => void; // keep working after the reply is sent
  log?: (...args: unknown[]) => void;
  vapid?: Vapid; // cached signing keys
};
type Vapid = { publicKey: string; privateKey: CryptoKey };
type Sub = { endpoint: string; p256dh: string; auth: string };
type Message = { title: string; body: string };
type Query = (method: string, path: string, body?: unknown, prefer?: string) => Promise<any>;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "apikey, authorization, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
// Push services browsers hand out endpoints for. Anything else is refused, so
// this function cannot be pointed at an arbitrary server.
const PUSH_HOSTS = [
  ".googleapis.com",
  ".google.com",
  ".push.services.mozilla.com",
  ".push.apple.com",
  ".notify.windows.com",
];
const CODE = /^[A-Z]{4}$/;
const MAX_GAMES = 40;
const DAY = 86400;

const utf8 = new TextEncoder();
function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) (out.set(p, at), (at += p.length));
  return out;
}
export function fromB64(text: string): Uint8Array {
  const plain = text.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const bin = atob(plain + "=".repeat((4 - (plain.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function hkdf(salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, length: number) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8),
  );
}

// Message encryption for Web Push (RFC 8291, aes128gcm). `fixed` pins the
// random parts so a test can compare against the RFC's worked example.
export async function encryptPayload(
  plain: Uint8Array,
  p256dh: Uint8Array,
  auth: Uint8Array,
  fixed?: { salt: Uint8Array; keys: CryptoKeyPair },
): Promise<Uint8Array> {
  const ecdh = { name: "ECDH", namedCurve: "P-256" };
  const mine = fixed ? fixed.keys : await crypto.subtle.generateKey(ecdh, true, ["deriveBits"]);
  const myPublic = new Uint8Array(await crypto.subtle.exportKey("raw", mine.publicKey));
  const theirs = await crypto.subtle.importKey("raw", p256dh, ecdh, false, []);
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: theirs }, mine.privateKey, 256),
  );
  const ikm = await hkdf(auth, shared, concat(utf8.encode("WebPush: info\0"), p256dh, myPublic), 32);
  const salt = fixed ? fixed.salt : crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, utf8.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, utf8.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  // One record: the message, then the byte that marks the last record.
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, concat(plain, new Uint8Array([2]))),
  );
  const recordSize = new Uint8Array([0, 0, 16, 0]); // 4096
  return concat(salt, recordSize, new Uint8Array([myPublic.length]), myPublic, sealed);
}

// The Authorization header that tells a push service who is sending (RFC 8292).
export async function vapidHeader(
  endpoint: string,
  vapid: Vapid,
  subject: string,
  nowSeconds: number,
): Promise<string> {
  const part = (o: unknown) => toB64(utf8.encode(JSON.stringify(o)));
  const unsigned =
    part({ typ: "JWT", alg: "ES256" }) +
    "." +
    part({ aud: new URL(endpoint).origin, exp: nowSeconds + DAY / 2, sub: subject });
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      vapid.privateKey,
      utf8.encode(unsigned),
    ),
  );
  return `vapid t=${unsigned}.${toB64(signature)}, k=${vapid.publicKey}`;
}

function allowedEndpoint(endpoint: unknown): boolean {
  if (typeof endpoint !== "string" || endpoint.length > 1000) return false;
  try {
    const url = new URL(endpoint);
    return (
      "https:" === url.protocol &&
      !url.port &&
      !url.username &&
      PUSH_HOSTS.some((h) => url.hostname.endsWith(h))
    );
  } catch (_) {
    return false;
  }
}
function parseSub(raw: any): Sub | null {
  try {
    if (!raw || !allowedEndpoint(raw.endpoint) || !raw.keys) return null;
    const p256dh = fromB64(String(raw.keys.p256dh)),
      auth = fromB64(String(raw.keys.auth));
    if (65 !== p256dh.length || 4 !== p256dh[0] || 16 !== auth.length) return null;
    return { endpoint: raw.endpoint, p256dh: toB64(p256dh), auth: toB64(auth) };
  } catch (_) {
    return null;
  }
}
async function subId(endpoint: string): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(endpoint)));
  return [...hash.slice(0, 20)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function database(deps: Deps): Query {
  const headers: Record<string, string> = { apikey: deps.key, "Content-Type": "application/json" };
  // The older keys are tokens and must also be sent as one; the newer keys must not.
  /^eyJ/.test(deps.key) && (headers.Authorization = "Bearer " + deps.key);
  return async (method, path, body, prefer) => {
    const res = await deps.fetch(deps.url + "/rest/v1/" + path, {
      method,
      headers: prefer ? { ...headers, Prefer: prefer } : headers,
      body: undefined === body ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`database ${method} ${path.split("?")[0]}: ${res.status}`);
    return text ? JSON.parse(text) : null;
  };
}

// The signing keys are made here the first time they are needed and kept in a
// table only this function can read, so the private key never leaves the project.
async function loadVapid(deps: Deps, q: Query): Promise<Vapid> {
  if (deps.vapid) return deps.vapid;
  const path = "rummikub_push_keys?id=eq.1&select=public_key,private_jwk";
  const ecdsa = { name: "ECDSA", namedCurve: "P-256" };
  let rows = await q("GET", path);
  if (!rows.length) {
    const pair = await crypto.subtle.generateKey(ecdsa, true, ["sign", "verify"]);
    await q(
      "POST",
      "rummikub_push_keys?on_conflict=id",
      {
        id: 1,
        public_key: toB64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))),
        private_jwk: await crypto.subtle.exportKey("jwk", pair.privateKey),
      },
      "resolution=ignore-duplicates,return=minimal",
    );
    // Read back, in case another request made the keys at the same moment.
    rows = await q("GET", path);
  }
  const privateKey = await crypto.subtle.importKey("jwk", rows[0].private_jwk, ecdsa, false, [
    "sign",
  ]);
  return (deps.vapid = { publicKey: rows[0].public_key, privateKey });
}

// Sends one alert. "gone" means the browser has dropped the subscription.
async function sendPush(
  deps: Deps,
  vapid: Vapid,
  sub: Sub,
  payload: unknown,
  options: { ttl: number; topic?: string },
): Promise<{ ok: boolean; gone: boolean; status: number }> {
  const body = await encryptPayload(
    utf8.encode(JSON.stringify(payload)),
    fromB64(sub.p256dh),
    fromB64(sub.auth),
  );
  const headers: Record<string, string> = {
    Authorization: await vapidHeader(sub.endpoint, vapid, deps.subject, Math.floor(Date.now() / 1e3)),
    "Content-Encoding": "aes128gcm",
    "Content-Type": "application/octet-stream",
    TTL: String(options.ttl),
    Urgency: "high",
  };
  options.topic && (headers.Topic = options.topic);
  let status = 0;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await deps.fetch(sub.endpoint, { method: "POST", headers, body });
      status = res.status;
      await res.text().catch(() => "");
    } catch (_) {
      status = 0;
    }
    // Worth one more try only if the push service itself had a problem.
    if (status > 0 && status < 500 && 429 !== status) break;
    attempt || (await new Promise((r) => setTimeout(r, 800)));
  }
  return { ok: status >= 200 && status < 300, gone: 404 === status || 410 === status, status };
}

function name(raw: unknown): string {
  return ("string" === typeof raw ? raw : "").replace(/\s+/g, " ").trim().slice(0, 20);
}
// What a change means to one player, or null if it is not worth an alert.
// `by` is the player who made the change.
export function messageFor(
  state: any,
  player: number,
  by: number | null,
  code: string,
): Message | null {
  const other = 1 === player ? 2 : 1,
    them = name(state.names && state.names[other]) || "Your opponent";
  if ("deleted" === state.phase)
    return state.deletedBy === player ? null : { title: `${them} deleted game ${code}`, body: "" };
  if (by === player) return null;
  if ("over" === state.phase)
    return state.winner === player
      ? { title: "You won the round!", body: `Against ${them}.` }
      : state.winner
        ? { title: `${them} won the round`, body: "" }
        : { title: "The round ended in a draw", body: `Against ${them}.` };
  if ("playing" !== state.phase || state.paused) return null;
  const mine = state.turn === player;
  // A game nobody has moved in yet: the opponent just joined, dealt the round
  // again, or asked for another round.
  if (!state.last && !(state.turns > 0)) {
    const news =
      state.restart && state.restart.by === other
        ? `${them} restarted the game`
        : state.rounds && state.rounds.length
          ? `${them} started a new round`
          : `${them} joined your game`;
    return mine ? { title: "Your turn", body: news + "." } : { title: news, body: "" };
  }
  if (!mine) return null;
  const last = state.last && state.last.player === other ? state.last : null,
    count = last && Array.isArray(last.tiles) ? last.tiles.length : 0,
    what = !last
      ? ""
      : "played" === last.kind
        ? `${them} played ${count} tile${1 === count ? "" : "s"}.`
        : "drew" === last.kind
          ? `${them} drew a tile.`
          : "passed" === last.kind
            ? `${them} passed.`
            : "timeout" === last.kind
              ? `${them} ran out of time.`
              : "";
  return { title: `Your turn against ${them}`, body: what };
}

// Tells every device that has not yet heard about version v of a game.
async function notifyJob(deps: Deps, q: Query, code: string, by: number | null, v: number | null) {
  // Devices with the game on screen get this long to say so; they need no alert.
  deps.delayMs && (await new Promise((r) => setTimeout(r, deps.delayMs)));
  const room = (await q("GET", `rummikub_rooms?code=eq.${code}&select=state,version`))[0];
  if (!room || !room.state) {
    await q("DELETE", `rummikub_push?code=eq.${code}`);
    return { ok: true, room: false };
  }
  // The game has moved on since this was asked for; that change brings its own alert.
  if (v && room.version > v) return { ok: true, stale: true };
  // Marking and reading in one step means two requests can never both alert a device.
  const rows: any[] = await q(
    "PATCH",
    `rummikub_push?code=eq.${code}&sent_version=lt.${room.version}`,
    { sent_version: room.version },
    "return=representation",
  );
  const vapid = rows.length ? await loadVapid(deps, q) : null,
    statuses: number[] = [],
    gone: string[] = [];
  await Promise.all(
    rows.map(async (row) => {
      const message = messageFor(room.state, row.player, by, code);
      if (!message || !vapid) return;
      const result = await sendPush(
        deps,
        vapid,
        row,
        { ...message, code, v: room.version },
        { ttl: DAY, topic: code },
      );
      (statuses.push(result.status), result.gone && gone.push(row.sub));
    }),
  );
  gone.length && (await q("DELETE", `rummikub_push?sub=in.(${gone.join(",")})`));
  "deleted" === room.state.phase && (await q("DELETE", `rummikub_push?code=eq.${code}`));
  return { ok: true, version: room.version, devices: rows.length, statuses };
}

function reply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, "Content-Type": "application/json" },
  });
}
const whole = (n: unknown): number | null =>
  "number" === typeof n && Number.isInteger(n) && n > 0 && n < 2 ** 31 ? n : null;
const seat = (n: unknown): number | null => (1 === n || 2 === n ? n : null);

export async function handle(req: Request, deps: Deps): Promise<Response> {
  if ("OPTIONS" === req.method) return new Response(null, { status: 204, headers: CORS });
  if ("POST" !== req.method) return reply({ ok: true, service: "rummikub-push" });
  let body: any;
  try {
    const text = await req.text();
    if (text.length > 2e4) return reply({ error: "too large" }, 413);
    body = JSON.parse(text);
  } catch (_) {
    return reply({ error: "bad request" }, 400);
  }
  if (!body || "object" !== typeof body) return reply({ error: "bad request" }, 400);
  if (!deps.url || !deps.key) return reply({ error: "not configured" }, 500);
  const q = database(deps),
    code = "string" === typeof body.code && CODE.test(body.code) ? body.code : null;
  try {
    switch (body.action) {
      case "key":
        return reply({ ok: true, key: (await loadVapid(deps, q)).publicKey });
      case "sync": {
        const sub = parseSub(body.sub);
        if (!sub) return reply({ error: "bad subscription" }, 400);
        const games = new Map<string, number>();
        for (const g of Array.isArray(body.games) ? body.games.slice(0, MAX_GAMES) : [])
          g && "string" === typeof g.code && CODE.test(g.code) && seat(g.player) &&
            games.set(g.code, g.player);
        const id = await subId(sub.endpoint),
          vapid = await loadVapid(deps, q),
          codes = [...games.keys()];
        // Forget the games this device has left, then record the ones it is in.
        await q(
          "DELETE",
          `rummikub_push?sub=eq.${id}` + (codes.length ? `&code=not.in.(${codes.join(",")})` : ""),
        );
        codes.length &&
          (await q(
            "POST",
            "rummikub_push?on_conflict=sub,code",
            codes.map((c) => ({
              sub: id,
              code: c,
              player: games.get(c),
              endpoint: sub.endpoint,
              p256dh: sub.p256dh,
              auth: sub.auth,
              updated_at: new Date().toISOString(),
            })),
            "resolution=merge-duplicates,return=minimal",
          ));
        return reply({ ok: true, id, key: vapid.publicKey, games: codes.length });
      }
      case "seen": {
        const v = whole(body.v);
        if (!code || !v || !/^[0-9a-f]{40}$/.test(String(body.id)))
          return reply({ error: "bad request" }, 400);
        await q(
          "PATCH",
          `rummikub_push?sub=eq.${body.id}&code=eq.${code}&sent_version=lt.${v}`,
          { sent_version: v },
          "return=minimal",
        );
        return reply({ ok: true });
      }
      case "notify": {
        if (!code) return reply({ error: "bad request" }, 400);
        const job = notifyJob(deps, q, code, seat(body.by), whole(body.v));
        if (body.wait) return reply(await job);
        const quiet = job.catch((e) => deps.log && deps.log("notify failed:", String(e)));
        deps.defer ? deps.defer(quiet) : await quiet;
        return reply({ ok: true });
      }
      case "test": {
        const sub = parseSub(body.sub);
        if (!sub) return reply({ error: "bad subscription" }, 400);
        const result = await sendPush(
          deps,
          await loadVapid(deps, q),
          sub,
          { title: "Turn alerts are on", body: "This is how you will hear about your turn.", test: !0 },
          { ttl: 120 },
        );
        return reply({ ok: result.ok, status: result.status });
      }
      case "health": {
        // Reports whether the pieces are in place, never any of their values.
        let tables = !1;
        try {
          (await q("GET", "rummikub_push?select=sub&limit=1"),
            await q("GET", "rummikub_push_keys?select=id&limit=1"),
            (tables = !0));
        } catch (_) {}
        return reply({ ok: tables, tables, background: !!deps.defer });
      }
      default:
        return reply({ error: "unknown action" }, 400);
    }
  } catch (e) {
    deps.log && deps.log("request failed:", String(e));
    return reply({ error: "failed" }, 500);
  }
}
