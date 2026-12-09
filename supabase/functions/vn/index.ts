// Vendor booking app API: open sign-up with mobile number + password + 4-digit reset PIN.
// Actions: signup, login, reset, me, profile, password, delete (account), scan (register photo via Gemini), list, save, del.
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
const ORIGINS = ["https://wedding.opdmanager.in", "https://shaadi.opdmanager.in", "https://opdmanager.in", "https://pavanhada70-opdproject.github.io"];
const TOKEN_DAYS = 180, ITER = 100000, MAX_FAILS = 8, LOCK_MIN = 15, MAX_BOOKINGS = 3000;
const enc = new TextEncoder();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
let secret: string | null = null;

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u)).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" }[c]!));
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
function same(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function getSecret() {
  if (secret) return secret;
  const { data, error } = await db.from("wm_config").select("secret").eq("id", 1).single();
  if (error || !data) throw new Error("config missing");
  secret = "vendor:" + data.secret;
  return secret;
}
async function hmac(msg: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(await getSecret()), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(msg))));
}
async function pbkdf2(pw: string, salt: Uint8Array, iter: number) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64(new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256)));
}
async function hashPw(pw: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${ITER}$${b64(salt)}$${await pbkdf2(pw, salt, ITER)}`;
}
async function checkPw(pw: string, stored: string) {
  const [, it, s, h] = stored.split("$");
  return same(await pbkdf2(pw, unb64(s), Number(it)), h);
}
async function token(u: { id: string; pv: number }) {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_DAYS * 86400;
  return `${u.id}.${u.pv}.${exp}.${await hmac(`vn.${u.id}.${u.pv}.${exp}`)}`;
}
async function userFromToken(t: string | null) {
  if (!t) return null;
  const [id, pv, exp, sig] = t.split(".");
  if (!id || !pv || !exp || !sig || Number(exp) < Date.now() / 1000) return null;
  if (!same(sig, await hmac(`vn.${id}.${pv}.${exp}`))) return null;
  const { data } = await db.from("vn_users").select("id, phone, name, biz, cat, city, pv").eq("id", id).maybeSingle();
  return data && String(data.pv) === pv ? data : null;
}
const phoneOf = (p: unknown) => {
  const d = String(p ?? "").replace(/\D/g, "");
  return d.length === 12 && d.startsWith("91") ? d.slice(2) : d;
};
const str = (v: unknown, n = 80) => String(v ?? "").trim().slice(0, n);
const pause = () => new Promise((r) => setTimeout(r, 600));
// Per-IP throttle (stored as a salted hash of the IP in wm_audit): stops password guessing across many accounts.
async function ipKey(req: Request) {
  const ip = (req.headers.get("x-forwarded-for") ?? req.headers.get("cf-connecting-ip") ?? "").split(",")[0].trim() || "?";
  const d = await crypto.subtle.digest("SHA-256", enc.encode("ip:" + ip + ":" + Deno.env.get("SUPABASE_URL")));
  return b64(new Uint8Array(d)).slice(0, 22);
}
async function tooMany(req: Request, kind: string, max: number, minutes: number) {
  const { count } = await db.from("wm_audit").select("id", { count: "exact", head: true }).eq("action", kind).eq("target", await ipKey(req)).gte("at", new Date(Date.now() - minutes * 60000).toISOString());
  return (count ?? 0) >= max;
}
async function hit(req: Request, kind: string) { await db.from("wm_audit").insert({ who: "ip", action: kind, target: await ipKey(req) }); }

// Count a wrong try; lock after MAX_FAILS. Returns an error response body.
async function fail(u: { id: string; fails: number }, req?: Request) {
  const fails = u.fails + 1;
  const lock = fails >= MAX_FAILS ? new Date(Date.now() + LOCK_MIN * 60000).toISOString() : null;
  await db.from("vn_users").update({ fails: lock ? 0 : fails, lock_until: lock }).eq("id", u.id);
  if (req) await hit(req, "ip_fail_vn");
  await pause();
  return lock ? { error: "locked", minutes: LOCK_MIN } : { error: "wrong", left: MAX_FAILS - fails };
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  const headers: Record<string, string> = {
    "Access-Control-Allow-Origin": ORIGINS.includes(origin) ? origin : ORIGINS[0],
    "Access-Control-Allow-Headers": "content-type, x-vn-token",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  };
  const out = (d: unknown, status = 200) => new Response(JSON.stringify(d), { status, headers });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers });

  try {
    const action = new URL(req.url).searchParams.get("action") ?? "";
    const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};
    const profile = (u: Record<string, unknown>) => ({ phone: u.phone, name: u.name, biz: u.biz, cat: u.cat, city: u.city });

    if (action === "signup") {
      if (await tooMany(req, "ip_signup_vn", 5, 60)) return out({ error: "locked", minutes: 60 }, 429);
      const phone = phoneOf(body.phone), pass = String(body.pass ?? ""), pin = String(body.pin ?? "");
      if (!/^[6-9][0-9]{9}$/.test(phone)) return out({ error: "phone" }, 400);
      if (pass.length < 6 || pass.length > 100) return out({ error: "pass" }, 400);
      if (!/^[0-9]{4}$/.test(pin)) return out({ error: "pin" }, 400);
      const name = str(body.name), biz = str(body.biz);
      if (!name || !biz) return out({ error: "name" }, 400);
      const { data: ex } = await db.from("vn_users").select("id").eq("phone", phone).maybeSingle();
      if (ex) return out({ error: "exists" }, 409);
      const row = { phone, name, biz, cat: str(body.cat, 40), city: str(body.city), pass_hash: await hashPw(pass), pin_hash: await hashPw(pin) };
      const { data, error } = await db.from("vn_users").insert(row).select("id, phone, name, biz, cat, city, pv").single();
      if (error) {
        if (error.code === "23505") return out({ error: "exists" }, 409);
        throw error;
      }
      await hit(req, "ip_signup_vn");
      return out({ ok: 1, token: await token(data), me: profile(data) });
    }

    if (action === "login" || action === "reset") {
      const phone = phoneOf(body.phone);
      if (await tooMany(req, "ip_fail_vn", 20, 15)) return out({ error: "locked", minutes: 15 }, 429);
      const { data: u } = await db.from("vn_users").select("*").eq("phone", phone).maybeSingle();
      if (!u) { await hit(req, "ip_fail_vn"); await pause(); return out({ error: "nouser" }, 404); }
      if (u.lock_until && new Date(u.lock_until).getFullYear() > 2900) return out({ error: "disabled" }, 403);
      if (u.lock_until && new Date(u.lock_until) > new Date()) {
        return out({ error: "locked", minutes: Math.ceil((new Date(u.lock_until).getTime() - Date.now()) / 60000) }, 429);
      }
      if (action === "login") {
        if (!(await checkPw(String(body.pass ?? ""), u.pass_hash))) return out(await fail(u, req), 401);
        await db.from("vn_users").update({ fails: 0, lock_until: null }).eq("id", u.id);
        return out({ ok: 1, token: await token(u), me: profile(u) });
      }
      const pass = String(body.pass ?? "");
      if (pass.length < 6 || pass.length > 100) return out({ error: "pass" }, 400);
      if (!(await checkPw(String(body.pin ?? ""), u.pin_hash))) return out(await fail(u, req), 401);
      const pv = u.pv + 1;
      await db.from("vn_users").update({ pass_hash: await hashPw(pass), pv, fails: 0, lock_until: null }).eq("id", u.id);
      return out({ ok: 1, token: await token({ id: u.id, pv }), me: profile(u) });
    }

    const me = await userFromToken(req.headers.get("x-vn-token"));
    if (!me) return out({ error: "login" }, 401);

    if (action === "me") return out({ ok: 1, me: profile(me) });
    if (action === "profile") {
      const upd = { name: str(body.name) || me.name, biz: str(body.biz) || me.biz, cat: str(body.cat, 40), city: str(body.city) };
      await db.from("vn_users").update(upd).eq("id", me.id);
      return out({ ok: 1, me: profile({ ...me, ...upd }) });
    }
    if (action === "password") {
      const { data: u } = await db.from("vn_users").select("pass_hash, pv").eq("id", me.id).single();
      if (!u || !(await checkPw(String(body.old ?? ""), u.pass_hash))) { await pause(); return out({ error: "wrong" }, 401); }
      const pass = String(body.pass ?? "");
      if (pass.length < 6 || pass.length > 100) return out({ error: "pass" }, 400);
      const pv = u.pv + 1;
      await db.from("vn_users").update({ pass_hash: await hashPw(pass), pv }).eq("id", me.id);
      return out({ ok: 1, token: await token({ id: me.id, pv }) });
    }
    if (action === "delete") {
      const { data: u } = await db.from("vn_users").select("pass_hash").eq("id", me.id).single();
      if (!u || !(await checkPw(String(body.pass ?? ""), u.pass_hash))) { await pause(); return out({ error: "wrong" }, 401); }
      await db.from("vn_users").delete().eq("id", me.id);
      return out({ ok: 1 });
    }
    if (action === "scan") {
      db.from("wm_audit").insert({ who: me.phone, action: "ai_scan", target: "vendor register" }).then(() => {});
      // Read a photo of the vendor's booking register with Gemini and return draft bookings for review.
      const key = Deno.env.get("GEMINI_API_KEY");
      if (!key) return out({ error: "nokey" }, 503);
      const img = String(body.image ?? ""), mime = /^image\/(jpeg|png|webp)$/.test(String(body.mime)) ? String(body.mime) : "image/jpeg";
      if (!img || img.length > 7_000_000) return out({ error: "image" }, 400);
      const today = new Date(Date.now() + 330 * 60000).toISOString().slice(0, 10);
      const prompt = `This is a photo of an Indian wedding vendor's booking register (handwritten or printed, Hindi and/or English). Today is ${today}.
Extract every booking entry. Return ONLY a JSON array; each item:
{"client": name of client/family, "cphone": 10-digit phone or "", "ev": event (e.g. शादी, बारात, रिसेप्शन, Birthday) or "", "date": "YYYY-MM-DD" (if the year is missing, use the next such date on or after today), "time": "HH:MM" 24-hour or "", "place": place/venue or "", "work": service/items booked or "", "total": total amount number or 0, "adv": advance received number or 0, "note": anything else useful or ""}
Read Hindi and Devanagari digits correctly. Keep names in the script written. Skip rows that have no date. Do not invent data; use "" or 0 when unsure.`;
      const models = ["gemini-3.6-flash", "gemini-3.5-flash", "gemini-2.5-flash"];
      let text = "", last = "";
      for (const m of models) {
        const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-goog-api-key": key },
          body: JSON.stringify({ contents: [{ parts: [{ text: prompt }, { inline_data: { mime_type: mime, data: img } }] }], generationConfig: { responseMimeType: "application/json", temperature: 0.1 } }),
        });
        if ([400, 403, 404, 429].includes(r.status) && m !== models[models.length - 1]) { last = `${m}:${r.status}`; console.error("gemini skip", m, r.status, (await r.text()).slice(0, 200)); continue; }
        if (r.status === 429) return out({ error: "busy" }, 429);
        if (!r.ok) { console.error("gemini", m, r.status, (await r.text()).slice(0, 300)); return out({ error: "ai" }, 502); }
        const j = await r.json();
        text = j?.candidates?.[0]?.content?.parts?.map((p: { text?: string }) => p.text ?? "").join("") ?? "";
        break;
      }
      if (!text) { console.error("gemini none", last); return out({ error: "ai" }, 502); }
      let items: unknown;
      try { items = JSON.parse(text.replace(/^```(json)?|```$/g, "").trim()); } catch { return out({ ok: 1, items: [] }); }
      const arr = (Array.isArray(items) ? items : []).slice(0, 60).map((x: Record<string, unknown>) => ({
        client: str(x.client), cphone: String(x.cphone ?? "").replace(/\D/g, "").slice(-10), ev: str(x.ev, 40),
        date: /^\d{4}-\d{2}-\d{2}$/.test(String(x.date)) ? String(x.date) : "", time: /^\d{2}:\d{2}$/.test(String(x.time)) ? String(x.time) : "",
        place: str(x.place), work: str(x.work, 120), total: Math.max(0, Number(x.total) || 0), adv: Math.max(0, Number(x.adv) || 0), note: str(x.note, 200),
      })).filter((x) => x.date && x.client);
      return out({ ok: 1, items: arr });
    }
    if (action === "list") {
      const { data, error } = await db.from("vn_bookings").select("id, data, updated_at").eq("uid", me.id).limit(MAX_BOOKINGS);
      if (error) throw error;
      return out({ ok: 1, rows: data });
    }
    if (action === "save") {
      const items = (Array.isArray(body.items) ? body.items : [body]).slice(0, 50);
      const saved = [];
      for (const it of items) {
        const data = it?.data;
        if (!data || typeof data !== "object" || JSON.stringify(data).length > 6000) return out({ error: "data" }, 400);
        if (typeof it.id === "string" && UUID.test(it.id)) {
          const { data: r, error } = await db.from("vn_bookings").update({ data, updated_at: new Date().toISOString() }).eq("id", it.id).eq("uid", me.id).select("id").maybeSingle();
          if (error) throw error;
          if (r) { saved.push(r.id); continue; }
        }
        const { count } = await db.from("vn_bookings").select("id", { count: "exact", head: true }).eq("uid", me.id);
        if ((count ?? 0) >= MAX_BOOKINGS) return out({ error: "full" }, 413);
        const { data: r, error } = await db.from("vn_bookings").insert({ uid: me.id, data }).select("id").single();
        if (error) throw error;
        saved.push(r.id);
      }
      return out({ ok: 1, ids: saved });
    }
    if (action === "del") {
      if (UUID.test(String(body.id ?? ""))) await db.from("vn_bookings").delete().eq("id", String(body.id)).eq("uid", me.id);
      return out({ ok: 1 });
    }
    return out({ error: "unknown action" }, 400);
  } catch (e) {
    console.error("vendor api:", e);
    return out({ error: "server" }, 500);
  }
});
