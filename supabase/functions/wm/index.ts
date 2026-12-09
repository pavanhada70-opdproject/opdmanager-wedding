// Wedding Manager API on Supabase: same actions as the old api.php (login, logout, pull, push).
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
const ORIGINS = ["https://wedding.opdmanager.in", "https://shaadi.opdmanager.in", "https://opdmanager.in", "https://pavanhada70-opdproject.github.io"];
const TOKEN_DAYS = 120;
let cfg: { passcode: string; secret: string } | null = null;

async function config() {
  if (cfg) return cfg;
  const { data, error } = await db.from("wm_config").select("passcode, secret").eq("id", 1).single();
  if (error || !data) throw new Error("config missing");
  cfg = data;
  return cfg;
}
async function hmac(msg: string) {
  const { secret } = await config();
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" }[c]!));
}
function same(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function validToken(t: string | null) {
  if (!t) return false;
  const [exp, sig] = t.split(".");
  if (!exp || !sig || Number(exp) < Date.now() / 1000) return false;
  return same(sig, await hmac("ok." + exp));
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  const allow = ORIGINS.includes(origin) || /^https:\/\/[a-z0-9-]+\.onrender\.com$/.test(origin) ? origin : ORIGINS[0];
  const headers: Record<string, string> = {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "content-type, x-wm-token",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  };
  const out = (d: unknown, status = 200) => new Response(JSON.stringify(d), { status, headers });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers });

  try {
    const url = new URL(req.url);
    const action = url.searchParams.get("action") ?? "";
    const body = req.method === "POST" ? await req.json().catch(() => null) : null;

    if (action === "login") {
      const pass = String(body?.pass ?? "");
      const { passcode } = await config();
      if (!same(passcode, pass)) {
        await new Promise((r) => setTimeout(r, 800));
        return out({ error: "wrong passcode" }, 401);
      }
      const exp = Math.floor(Date.now() / 1000) + TOKEN_DAYS * 86400;
      return out({ ok: 1, token: exp + "." + (await hmac("ok." + exp)) });
    }
    if (action === "logout") return out({ ok: 1 });
    if (!(await validToken(req.headers.get("x-wm-token")))) return out({ error: "login required" }, 401);

    if (action === "pull") {
      const since = Number(url.searchParams.get("since") ?? 0) || 0;
      const { data, error } = await db.rpc("wm_pull", { since });
      if (error) throw error;
      return out(data);
    }
    if (action === "push" && req.method === "POST") {
      const rows = Array.isArray(body?.rows) ? body.rows : [];
      if (rows.length > 2000) return out({ error: "too many rows" }, 413);
      const who = String(body?.who ?? "").slice(0, 80);
      const { data, error } = await db.rpc("wm_push", { rows, who });
      if (error) throw error;
      return out({ ok: 1, saved: data });
    }
    return out({ error: "unknown action" }, 400);
  } catch (e) {
    console.error("wedding api:", e);
    return out({ error: "server error" }, 500);
  }
});
