// Entry point for the Supabase edge runtime. All of the logic is in auth.ts.
import { handle } from "./auth.ts";

declare const Deno: {
  env: { get(name: string): string | undefined };
  serve(handler: (req: Request) => Response | Promise<Response>): unknown;
};

// The project's server-side key. Newer projects list their keys by name; older
// ones have a single service key.
function serverKey(): string {
  try {
    const keys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}"),
      key = keys.default || Object.values(keys)[0];
    if ("string" === typeof key && key) return key;
  } catch (_) {}
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
}

const deps = {
  url: Deno.env.get("SUPABASE_URL") || "",
  key: serverKey(),
  fetch: (input: string, init?: RequestInit) => fetch(input, init),
  now: () => Date.now(),
  log: (...args: unknown[]) => console.log(...args),
};

Deno.serve((req) => handle(req, deps));
