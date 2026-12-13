// Accounts for the Rummikub game: a user name and a password, and the list of
// games that account is in, so the same games show up on every device its
// player signs in on. This file has no Deno-specific code, so the tests can run
// it in Node; index.ts wires it to the edge runtime.
//
// The page calls this function with one of:
//   { action: "signup", username, password }       -> { token, user, games }
//   { action: "login", username, password }        -> { token, user, games }
//   { action: "me", token }                        -> { user, games }
//   { action: "games", token, add, remove }        -> { user, games }
//   { action: "rename", token, username }          -> { user, games }
//   { action: "password", token, old, password }   -> { ok }
//   { action: "logout", token }                    -> { ok }
//   { action: "delete", token, password }          -> { ok }
//
// An account says who is playing and which games are theirs. It does not lock a
// game: as before, a game can be read and played by whoever holds its code.
//
// Passwords are never stored. What is kept is a slow salted hash (PBKDF2), and
// of a sign-in token only its hash, so the tables alone let nobody sign in.

export type Deps = {
  url: string; // the project's API URL
  key: string; // a key that may read and write the account tables
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  now?: () => number;
  log?: (...args: unknown[]) => void;
  iterations?: number; // hashing rounds for new passwords (tests use fewer)
};
type Query = (method: string, path: string, body?: unknown, prefer?: string) => Promise<any>;
type Game = { code: string; player: number; name: string };

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "apikey, authorization, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const CODE = /^[A-Z]{4}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const MAX_GAMES = 60;
export const ITERATIONS = 600000;
const MAX_FAILS = 8; // wrong passwords in a row before the account rests
const LOCK_MS = 15 * 60e3;
const SIGNUPS_PER_HOUR = 40; // across everyone, so the table cannot be flooded
const HOUR = 3600e3;
const DAY = 24 * HOUR;

const utf8 = new TextEncoder();
function toB64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64(text: string): Uint8Array {
  const plain = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(plain + "=".repeat((4 - (plain.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(text))));
}
export async function hashPassword(password: string, salt: Uint8Array, iterations: number) {
  const key = await crypto.subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  return new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256),
  );
}
// Compares without stopping at the first difference.
function same(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return 0 === diff;
}

// A user name is also the name shown in games, so it follows the game's limit.
// Letters and digits of any script, with single spaces, dots, dashes or
// underscores inside.
export function cleanName(raw: unknown): string | null {
  if ("string" !== typeof raw) return null;
  const name = raw.normalize("NFKC").replace(/\s+/g, " ").trim();
  return name.length >= 2 && name.length <= 14 && /^[\p{L}\p{N}](?:[\p{L}\p{N} ._-]*[\p{L}\p{N}])?$/u.test(name)
    ? name
    : null;
}
// Two names that differ only in capitals are the same account.
function nameKey(name: string): string {
  return name.toLowerCase();
}
function okPassword(raw: unknown): raw is string {
  return "string" === typeof raw && raw.length >= 6 && raw.length <= 200;
}

function reply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, "Content-Type": "application/json" },
  });
}
// A refusal the page can show as it is.
function refuse(error: string, message: string, status = 400): Response {
  return reply({ error, message }, status);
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
    // The table only: what was asked for can hold a name or a token's hash.
    if (!res.ok)
      throw Object.assign(new Error(`database ${method} ${path.split("?")[0]}: ${res.status}`), {
        status: res.status,
      });
    return text ? JSON.parse(text) : null;
  };
}
const enc = encodeURIComponent;

async function gamesOf(q: Query, userId: string): Promise<Game[]> {
  const rows: any[] = await q(
    "GET",
    `rummikub_user_games?user_id=eq.${userId}&select=code,player,name,added_at&order=added_at.desc`,
  );
  return rows.map((r) => ({ code: r.code, player: r.player, name: r.name }));
}
async function openSession(deps: Deps, q: Query, userId: string): Promise<string> {
  const token = toB64(crypto.getRandomValues(new Uint8Array(32))),
    at = new Date((deps.now || Date.now)()).toISOString();
  await q(
    "POST",
    "rummikub_sessions",
    { token_hash: await sha256(token), user_id: userId, created_at: at, seen_at: at },
    "return=minimal",
  );
  return token;
}
// The account a token belongs to, or null. Notes, at most once a day, that the
// device is still in use, so stale sign-ins can be cleared out one day.
async function userFor(q: Query, token: unknown, now: number): Promise<any | null> {
  if ("string" !== typeof token || !TOKEN.test(token)) return null;
  const hash = await sha256(token),
    session = (await q("GET", `rummikub_sessions?token_hash=eq.${hash}&select=user_id,seen_at`))[0];
  if (!session) return null;
  const user = (await q("GET", `rummikub_users?id=eq.${session.user_id}&select=*`))[0] || null;
  user &&
    now - Date.parse(session.seen_at) > DAY &&
    (await q(
      "PATCH",
      `rummikub_sessions?token_hash=eq.${hash}`,
      { seen_at: new Date(now).toISOString() },
      "return=minimal",
    ));
  return user;
}
const publicUser = (user: any) => ({ username: user.username });

// Checks a password against an account, counting wrong tries. Returns null when
// right, otherwise the refusal to send.
async function checkPassword(deps: Deps, q: Query, user: any, password: unknown): Promise<Response | null> {
  const now = (deps.now || Date.now)();
  if (user.locked_until && Date.parse(user.locked_until) > now)
    return refuse("locked", "Too many wrong tries. Wait 15 minutes and try again.", 429);
  const right =
    "string" === typeof password &&
    password.length <= 200 &&
    same(await hashPassword(password, fromB64(user.salt), user.iterations), fromB64(user.hash));
  if (right) {
    (user.failed || user.locked_until) &&
      (await q("PATCH", `rummikub_users?id=eq.${user.id}`, { failed: 0, locked_until: null }, "return=minimal"));
    return null;
  }
  const failed = (user.failed || 0) + 1,
    lock = failed >= MAX_FAILS;
  await q(
    "PATCH",
    `rummikub_users?id=eq.${user.id}`,
    { failed: lock ? 0 : failed, locked_until: lock ? new Date(now + LOCK_MS).toISOString() : null },
    "return=minimal",
  );
  return refuse("wrong", "That user name and password don't match.", 401);
}
function parseGames(raw: unknown): Game[] {
  const out = new Map<string, Game>();
  for (const g of Array.isArray(raw) ? raw.slice(0, MAX_GAMES) : []) {
    if (!g || "string" !== typeof g.code || !CODE.test(g.code)) continue;
    if (1 !== g.player && 2 !== g.player) continue;
    const name = ("string" === typeof g.name ? g.name : "").replace(/\s+/g, " ").trim().slice(0, 20);
    out.set(g.code, { code: g.code, player: g.player, name });
  }
  return [...out.values()];
}

export async function handle(req: Request, deps: Deps): Promise<Response> {
  if ("OPTIONS" === req.method) return new Response(null, { status: 204, headers: CORS });
  if ("POST" !== req.method) return reply({ ok: true, service: "rummikub-auth" });
  let body: any;
  try {
    const text = await req.text();
    if (text.length > 2e4) return refuse("too_large", "That is too much to send.", 413);
    body = JSON.parse(text);
  } catch (_) {
    return refuse("bad_request", "Something went wrong. Try again.");
  }
  if (!body || "object" !== typeof body || Array.isArray(body))
    return refuse("bad_request", "Something went wrong. Try again.");
  if (!deps.url || !deps.key) return refuse("not_configured", "Accounts are not set up yet.", 500);
  const q = database(deps),
    now = (deps.now || Date.now)();
  try {
    switch (body.action) {
      case "signup": {
        const username = cleanName(body.username);
        if (!username)
          return refuse("bad_name", "Pick a user name of 2 to 14 letters or numbers.");
        if (!okPassword(body.password))
          return refuse("bad_password", "Pick a password of at least 6 characters.");
        const key = nameKey(username);
        if ((await q("GET", `rummikub_users?username_key=eq.${enc(key)}&select=id`)).length)
          return refuse("taken", "That user name is taken. Pick another, or sign in.", 409);
        const recent: any[] = await q(
          "GET",
          `rummikub_users?created_at=gt.${enc(new Date(now - HOUR).toISOString())}&select=id&limit=${SIGNUPS_PER_HOUR}`,
        );
        if (recent.length >= SIGNUPS_PER_HOUR)
          return refuse("busy", "Too many new accounts just now. Try again in an hour.", 429);
        const salt = crypto.getRandomValues(new Uint8Array(16)),
          iterations = deps.iterations || ITERATIONS,
          hash = await hashPassword(body.password, salt, iterations);
        let user: any;
        try {
          user = (
            await q(
              "POST",
              "rummikub_users",
              {
                username,
                username_key: key,
                salt: toB64(salt),
                hash: toB64(hash),
                iterations,
                created_at: new Date(now).toISOString(),
              },
              "return=representation",
            )
          )[0];
        } catch (e) {
          // Someone took the name between the check and the save.
          if (409 === (e as any).status)
            return refuse("taken", "That user name is taken. Pick another, or sign in.", 409);
          throw e;
        }
        return reply({ ok: true, token: await openSession(deps, q, user.id), user: publicUser(user), games: [] });
      }
      case "login": {
        const username = cleanName(body.username),
          user = username
            ? (await q("GET", `rummikub_users?username_key=eq.${enc(nameKey(username))}&select=*`))[0]
            : null;
        // The same answer whether the name or the password is wrong.
        if (!user) return refuse("wrong", "That user name and password don't match.", 401);
        const no = await checkPassword(deps, q, user, body.password);
        if (no) return no;
        return reply({
          ok: true,
          token: await openSession(deps, q, user.id),
          user: publicUser(user),
          games: await gamesOf(q, user.id),
        });
      }
    }
    // Everything else is for a signed-in player.
    const user = await userFor(q, body.token, now);
    if (!user) return refuse("signed_out", "You have been signed out. Sign in again.", 401);
    switch (body.action) {
      case "me":
        return reply({ ok: true, user: publicUser(user), games: await gamesOf(q, user.id) });
      case "games": {
        const remove = (Array.isArray(body.remove) ? body.remove.slice(0, MAX_GAMES) : []).filter(
            (c: unknown) => "string" === typeof c && CODE.test(c),
          ),
          add = parseGames(body.add).filter((g) => !remove.includes(g.code));
        remove.length &&
          (await q("DELETE", `rummikub_user_games?user_id=eq.${user.id}&code=in.(${remove.join(",")})`));
        // A game already in the account keeps the seat it was first saved with.
        add.length &&
          (await q(
            "POST",
            "rummikub_user_games?on_conflict=user_id,code",
            add.map((g) => ({ user_id: user.id, ...g, added_at: new Date(now).toISOString() })),
            "resolution=ignore-duplicates,return=minimal",
          ));
        let games = await gamesOf(q, user.id);
        // The oldest go once an account holds more than fits.
        if (games.length > MAX_GAMES) {
          const extra = games.slice(MAX_GAMES).map((g) => g.code);
          await q("DELETE", `rummikub_user_games?user_id=eq.${user.id}&code=in.(${extra.join(",")})`);
          games = games.slice(0, MAX_GAMES);
        }
        return reply({ ok: true, user: publicUser(user), games });
      }
      case "rename": {
        const username = cleanName(body.username);
        if (!username)
          return refuse("bad_name", "Pick a user name of 2 to 14 letters or numbers.");
        const key = nameKey(username);
        if (key !== user.username_key) {
          if ((await q("GET", `rummikub_users?username_key=eq.${enc(key)}&select=id`)).length)
            return refuse("taken", "That user name is taken. Pick another.", 409);
        }
        try {
          await q("PATCH", `rummikub_users?id=eq.${user.id}`, { username, username_key: key }, "return=minimal");
        } catch (e) {
          if (409 === (e as any).status) return refuse("taken", "That user name is taken. Pick another.", 409);
          throw e;
        }
        await q("PATCH", `rummikub_user_games?user_id=eq.${user.id}`, { name: username }, "return=minimal");
        return reply({ ok: true, user: { username }, games: await gamesOf(q, user.id) });
      }
      case "password": {
        if (!okPassword(body.password))
          return refuse("bad_password", "Pick a password of at least 6 characters.");
        const no = await checkPassword(deps, q, user, body.old);
        if (no)
          return 401 === no.status ? refuse("wrong", "Your current password is not right.", 401) : no;
        const salt = crypto.getRandomValues(new Uint8Array(16)),
          iterations = deps.iterations || ITERATIONS;
        await q(
          "PATCH",
          `rummikub_users?id=eq.${user.id}`,
          { salt: toB64(salt), hash: toB64(await hashPassword(body.password, salt, iterations)), iterations },
          "return=minimal",
        );
        // Every other device is signed out.
        await q(
          "DELETE",
          `rummikub_sessions?user_id=eq.${user.id}&token_hash=neq.${await sha256(body.token)}`,
        );
        return reply({ ok: true });
      }
      case "logout":
        await q("DELETE", `rummikub_sessions?token_hash=eq.${await sha256(body.token)}`);
        return reply({ ok: true });
      case "delete": {
        const no = await checkPassword(deps, q, user, body.password);
        if (no) return 401 === no.status ? refuse("wrong", "That password is not right.", 401) : no;
        // The account's games and sign-ins go with it.
        await q("DELETE", `rummikub_user_games?user_id=eq.${user.id}`);
        await q("DELETE", `rummikub_sessions?user_id=eq.${user.id}`);
        await q("DELETE", `rummikub_users?id=eq.${user.id}`);
        return reply({ ok: true });
      }
    }
    return refuse("bad_request", "Something went wrong. Try again.");
  } catch (e) {
    deps.log && deps.log("rummikub-auth failed:", String(e));
    return refuse("server", "Something went wrong on our side. Try again.", 500);
  }
}
