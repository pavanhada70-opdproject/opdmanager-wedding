// Wedding Manager API (many weddings).
// Each wedding has a Wedding ID (code), a head password (hashed) and a family password the head shares.
// Head = role "a"; family members = role "m" with a member id (mid) once they say who they are.
// The head can hide sections per member; hidden collections are filtered here, not just in the page.
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
  auth: { persistSession: false },
});
const ORIGINS = ["https://wedding.opdmanager.in", "https://shaadi.opdmanager.in", "https://opdmanager.in", "https://pavanhada70-opdproject.github.io"];
const TOKEN_DAYS = 120, ITER = 100000, MAX_FAILS = 8, LOCK_MIN = 15;
// Section (tab) -> data collections it needs. Hiding a section removes these for that member.
const SECTION_COLLS: Record<string, string[]> = {
  guests: ["guests"], needs: ["needs"], vendors: ["vendors"], schedule: ["slots"], shagun: ["shagun"], exp: ["exp"],
};
const enc = new TextEncoder();
let cfg: { passcode: string; secret: string } | null = null;

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u)).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" }[c]!));
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
function same(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function config() {
  if (cfg) return cfg;
  const { data, error } = await db.from("wm_config").select("passcode, secret").eq("id", 1).single();
  if (error || !data) throw new Error("config missing");
  cfg = data;
  return cfg;
}
async function hmac(msg: string) {
  const { secret } = await config();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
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
async function checkAdmin(pw: string, w: { id: string; admin_hash: string }) {
  if (w.admin_hash === "legacy") {
    const { passcode } = await config();
    if (!same(passcode, pw)) return false;
    await db.from("wm_weddings").update({ admin_hash: await hashPw(pw) }).eq("id", w.id);
    return true;
  }
  const [, it, s, h] = w.admin_hash.split("$");
  return same(await pbkdf2(pw, unb64(s), Number(it)), h);
}
type Wed = { id: string; code: string; name: string; admin_hash: string; fam_pass: string | null; av: number; fv: number; perms: Record<string, string[]>; fails: number; lock_until: string | null };
type Ses = { w: Wed; role: "a" | "m"; mid: string };

async function token(w: Wed, role: "a" | "m", mid: string | number) {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_DAYS * 86400;
  const ver = role === "a" ? w.av : w.fv;
  const m = String(mid || 0).replace(/[^0-9a-zA-Z_-]/g, "").slice(0, 40) || "0";
  const body = `${w.id}.${role}.${m}.${ver}.${exp}`;
  return `${body}.${await hmac("wm2." + body)}`;
}
async function session(t: string | null): Promise<Ses | null> {
  if (!t) return null;
  const p = t.split(".");
  if (p.length !== 6) return null;
  const [wid, role, mid, ver, exp, sig] = p;
  if (Number(exp) < Date.now() / 1000 || (role !== "a" && role !== "m")) return null;
  if (!same(sig, await hmac("wm2." + p.slice(0, 5).join(".")))) return null;
  const { data: w } = await db.from("wm_weddings").select("*").eq("id", wid).maybeSingle();
  if (!w) return null;
  if (w.lock_until && new Date(w.lock_until).getFullYear() > 2900) return null; // disabled by super-admin
  if (String(role === "a" ? w.av : w.fv) !== ver) return null;
  return { w, role, mid };
}
const hiddenFor = (s: Ses) => s.role === "a" ? [] : (s.w.perms?.[s.mid] ?? s.w.perms?.default ?? []);
const hiddenColls = (s: Ses) => new Set(hiddenFor(s).flatMap((k) => SECTION_COLLS[k] ?? []));
const info = (s: Ses) => ({ role: s.role, mid: s.mid, wid: s.w.id, code: s.w.code, name: s.w.name, hidden: hiddenFor(s) });
const str = (v: unknown, n = 80) => String(v ?? "").trim().slice(0, n);
const pause = () => new Promise((r) => setTimeout(r, 700));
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
// Login history per wedding (shown to the head): action wm_login / wm_fail / wm_join, target = wedding id.
function devOf(req: Request) {
  const ua = req.headers.get("user-agent") ?? "";
  const os = /iPhone|iPad/.test(ua) ? "iPhone" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "?";
  const br = /SamsungBrowser/.test(ua) ? "Samsung" : /Edg\//.test(ua) ? "Edge" : /CriOS|Chrome/.test(ua) ? "Chrome" : /Firefox|FxiOS/.test(ua) ? "Firefox" : /Safari/.test(ua) ? "Safari" : "";
  return (os + (br ? " · " + br : "")).slice(0, 40);
}
function ipShort(req: Request) {
  const ip = (req.headers.get("x-forwarded-for") ?? req.headers.get("cf-connecting-ip") ?? "").split(",")[0].trim();
  const p = ip.split(".");
  return p.length === 4 ? `${p[0]}.${p[1]}.x.x` : ip.split(":").slice(0, 3).join(":") + (ip.includes(":") ? ":…" : "");
}
async function logIn(req: Request, wid: string, action: string, detail: Record<string, unknown>) {
  const cc = (req.headers.get("cf-ipcountry") ?? "").slice(0, 2);
  await db.from("wm_audit").insert({ who: "wm", action, target: wid, detail: { ...detail, dev: devOf(req), ip: ipShort(req), cc } });
}
const codeOf = (v: unknown) => String(v ?? "").trim().toLowerCase().replace(/\s+/g, "-");

async function headOf(wid: string) {
  const { data } = await db.from("wm_items").select("data").eq("wid", wid).eq("coll", "settings").eq("id", "main").eq("del", 0).maybeSingle();
  try { return data?.data ? String(JSON.parse(data.data).head ?? "") : ""; } catch { return ""; }
}
async function familyOf(wid: string) {
  const { data } = await db.from("wm_items").select("id, data").eq("wid", wid).eq("coll", "family").eq("del", 0);
  return (data ?? []).map((r) => { try { return JSON.parse(r.data); } catch { return null; } }).filter(Boolean);
}

// Gemini helper (key in Supabase secret GEMINI_API_KEY). Returns model text, or an error code.
async function gemini(parts: unknown[]): Promise<{ text?: string; error?: string }> {
  const key = Deno.env.get("GEMINI_API_KEY");
  if (!key) return { error: "nokey" };
  const models = ["gemini-3.6-flash", "gemini-3.5-flash", "gemini-2.5-flash"];
  for (const m of models) {
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-goog-api-key": key },
      body: JSON.stringify({ contents: [{ parts }], generationConfig: { responseMimeType: "application/json", temperature: 0.1 } }),
    });
    if ([400, 403, 404, 429].includes(r.status) && m !== models[models.length - 1]) { console.error("gemini skip", m, r.status, (await r.text()).slice(0, 200)); continue; }
    if (r.status === 429) return { error: "busy" };
    if (!r.ok) { console.error("gemini", m, r.status, (await r.text()).slice(0, 300)); return { error: "ai" }; }
    const j = await r.json();
    return { text: j?.candidates?.[0]?.content?.parts?.map((p: { text?: string }) => p.text ?? "").join("") ?? "" };
  }
  return { error: "ai" };
}

// Private photo storage (receipts, quotes, lists) per wedding: bucket wm-photos, path <wedding id>/<uuid>.jpg
const BUCKET = "wm-photos";
let bucketOk = false;
async function ensureBucket() {
  if (bucketOk) return;
  const { data } = await db.storage.getBucket(BUCKET);
  if (!data) {
    const { error } = await db.storage.createBucket(BUCKET, { public: false, fileSizeLimit: 4 * 1024 * 1024 });
    if (error && !/exist/i.test(error.message)) throw error;
  }
  bucketOk = true;
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  const headers: Record<string, string> = {
    "Access-Control-Allow-Origin": ORIGINS.includes(origin) ? origin : ORIGINS[0],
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
    const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};

    if (action === "signup") {
      if (await tooMany(req, "ip_signup_wm", 5, 60)) return out({ error: "locked", minutes: 60 }, 429);
      const code = codeOf(body.code), pass = String(body.pass ?? ""), name = str(body.name), you = str(body.you);
      if (!/^[a-z0-9][a-z0-9-]{2,29}$/.test(code)) return out({ error: "code" }, 400);
      if (pass.length < 6 || pass.length > 100) return out({ error: "pass" }, 400);
      if (!name || !you) return out({ error: "name" }, 400);
      const { data: ex } = await db.from("wm_weddings").select("id").eq("code", code).maybeSingle();
      if (ex) return out({ error: "taken" }, 409);
      const { data: w, error } = await db.from("wm_weddings").insert({ code, name, admin_hash: await hashPw(pass) }).select("*").single();
      if (error) { if (error.code === "23505") return out({ error: "taken" }, 409); throw error; }
      const mid = Date.now();
      const rows = [
        { c: "family", id: String(mid), data: JSON.stringify({ id: mid, name: you, phone: str(body.phone, 15), rel: "self" }), del: 0 },
        { c: "settings", id: "main", data: JSON.stringify({ head: mid, hl: { mode: "family", name } }), del: 0 },
      ];
      const { error: e2 } = await db.rpc("wm_push", { rows, who: you, w: w.id });
      if (e2) throw e2;
      await hit(req, "ip_signup_wm");
      const s: Ses = { w, role: "a", mid: String(mid) };
      return out({ ok: 1, token: await token(w, "a", mid), ...info(s) });
    }

    if (action === "login") {
      const code = codeOf(body.code), pass = String(body.pass ?? "");
      if (await tooMany(req, "ip_fail_wm", 20, 15)) return out({ error: "locked", minutes: 15 }, 429);
      const { data: w } = await db.from("wm_weddings").select("*").eq("code", code).maybeSingle();
      if (!w) { await hit(req, "ip_fail_wm"); await pause(); return out({ error: "nocode" }, 404); }
      if (w.lock_until && new Date(w.lock_until).getFullYear() > 2900) return out({ error: "disabled" }, 403);
      if (w.lock_until && new Date(w.lock_until) > new Date()) {
        return out({ error: "locked", minutes: Math.ceil((new Date(w.lock_until).getTime() - Date.now()) / 60000) }, 429);
      }
      let role: "a" | "m" | null = null;
      if (await checkAdmin(pass, w)) role = "a";
      else if (w.fam_pass && same(w.fam_pass, pass)) role = "m";
      if (!role) {
        const fails = w.fails + 1, lock = fails >= MAX_FAILS ? new Date(Date.now() + LOCK_MIN * 60000).toISOString() : null;
        await db.from("wm_weddings").update({ fails: lock ? 0 : fails, lock_until: lock }).eq("id", w.id);
        await hit(req, "ip_fail_wm");
        await logIn(req, w.id, "wm_fail", { locked: lock ? 1 : 0 });
        await pause();
        return out(lock ? { error: "locked", minutes: LOCK_MIN } : { error: "wrong", left: MAX_FAILS - fails }, 401);
      }
      if (w.fails) await db.from("wm_weddings").update({ fails: 0, lock_until: null }).eq("id", w.id);
      await logIn(req, w.id, "wm_login", { role });
      const mid = role === "a" ? await headOf(w.id) : "0";
      const s: Ses = { w, role, mid: mid || "0" };
      const fam = role === "m" ? (await familyOf(w.id)).map((m) => ({ id: m.id, name: m.name, rel: m.rel ?? "" })) : undefined;
      return out({ ok: 1, token: await token(w, role, s.mid), ...info(s), family: fam });
    }
    if (action === "logout") return out({ ok: 1 });

    // Public invitation website (/i/?w=<code>&g=<guest key>): no login. Only the card the head published is returned.
    if (action === "card" || action === "rsvp") {
      const src = action === "card" ? url.searchParams : new URLSearchParams();
      const code = codeOf(src.get("w") ?? body.w), gk = String(src.get("g") ?? body.g ?? "").replace(/[^a-z0-9]/g, "").slice(0, 16);
      if (action === "rsvp" && await tooMany(req, "ip_rsvp", 30, 60)) return out({ error: "locked", minutes: 60 }, 429);
      const { data: w } = await db.from("wm_weddings").select("id, code, lock_until").eq("code", code).maybeSingle();
      if (!w || (w.lock_until && new Date(w.lock_until).getFullYear() > 2900)) return out({ error: "nocard" }, 404);
      const { data: cr } = await db.from("wm_items").select("data").eq("wid", w.id).eq("coll", "settings").eq("id", "card").eq("del", 0).maybeSingle();
      let card: Record<string, unknown> | null = null;
      try { card = cr?.data ? JSON.parse(cr.data) : null; } catch { card = null; }
      if (!card || !card.on) return out({ error: "nocard" }, 404);
      const { data: gr } = await db.from("wm_items").select("id, data").eq("wid", w.id).eq("coll", "guests").eq("del", 0);
      const guests = (gr ?? []).map((r) => { try { return JSON.parse(r.data); } catch { return null; } }).filter(Boolean) as Record<string, unknown>[];
      const byKey = gk.length >= 6 ? guests.find((g) => g.ik === gk) : undefined;
      if (action === "card") {
        const ph = (Array.isArray(card.ph) ? card.ph : []).filter((p: unknown) => typeof p === "string" && p.startsWith(w.id + "/") && !p.includes("..")).slice(0, 8);
        let photos: string[] = [];
        if (ph.length) {
          await ensureBucket();
          const { data } = await db.storage.from(BUCKET).createSignedUrls(ph, 86400);
          photos = (data ?? []).map((d) => d.signedUrl).filter(Boolean) as string[];
        }
        const g = byKey ? { name: byKey.name, n: byKey.n, fn: byKey.fn, rsvp: byKey.rsvp ?? null } : null;
        return out({ ok: 1, card: { ...card, ph: undefined }, photos, guest: g });
      }
      if (req.method !== "POST") return out({ error: "post" }, 405);
      // RSVP: update the invited guest (personal link, else same mobile number), or add them to the guest list.
      const name = str(body.name), phone = str(body.phone, 20).replace(/[^\d+]/g, ""), yes = !!body.yes;
      const n = Math.max(1, Math.min(50, Math.round(Number(body.n) || 1)));
      const evKeys = new Set((Array.isArray(card.ev) ? card.ev : []).map((e: { k?: unknown }) => String(e?.k ?? "")));
      const fns = (Array.isArray(body.fns) ? body.fns : []).map(String).filter((k: string) => evKeys.has(k)).slice(0, 20);
      const arr = /^\d{4}-\d{2}-\d{2}$/.test(String(body.arr ?? "")) ? String(body.arr) : "";
      const note = str(body.note, 400), place = str(body.place, 60);
      if (!byKey && !name) return out({ error: "name" }, 400);
      const ten = phone.replace(/\D/g, "").slice(-10);
      const g = byKey ?? (ten.length === 10 ? guests.find((x) => String(x.phone ?? "").replace(/\D/g, "").slice(-10) === ten) : undefined);
      const rsvp = { yes: yes ? 1 : 0, n, at: new Date().toISOString(), note, web: 1, ...(name && g && name !== g.name ? { as: name } : {}) };
      let row: Record<string, unknown>;
      if (g) {
        row = { ...g, rsvp, n: yes ? n : g.n, st: yes ? 3 : g.st, fn: yes && fns.length ? fns : g.fn, arr: yes && arr ? arr : g.arr, phone: g.phone || phone };
      } else {
        const id = Date.now();
        row = { id, name, place, n, phone, side: 0, fn: fns.length ? fns : [...evKeys], st: yes ? 3 : 0, room: 0, pick: 0, arr, arrT: "", by: 0, grp: [], rsvp };
      }
      const { error } = await db.rpc("wm_push", { rows: [{ c: "guests", id: String(row.id), data: JSON.stringify(row), del: 0 }], who: "RSVP · " + (name || String(row.name)).slice(0, 60), w: w.id });
      if (error) throw error;
      await hit(req, "ip_rsvp");
      return out({ ok: 1 });
    }

    const s = await session(req.headers.get("x-wm-token"));
    if (!s) return out({ error: "login required" }, 401);

    if (action === "join") {
      // A family member says who they are: an existing family entry, or a new one with name + relation.
      const fam = await familyOf(s.w.id);
      let mid = String(body.mid ?? "");
      if (mid && !fam.some((m) => String(m.id) === mid)) return out({ error: "nomember" }, 404);
      if (!mid) {
        const name = str(body.name);
        if (!name) return out({ error: "name" }, 400);
        const id = Date.now();
        const row = { c: "family", id: String(id), data: JSON.stringify({ id, name, phone: str(body.phone, 15), rel: str(body.rel, 40) }), del: 0 };
        const { error } = await db.rpc("wm_push", { rows: [row], who: name, w: s.w.id });
        if (error) throw error;
        mid = String(id);
      }
      const who = fam.find((m) => String(m.id) === mid)?.name ?? str(body.name);
      await logIn(req, s.w.id, "wm_join", { name: String(who ?? "").slice(0, 60) });
      const n: Ses = { ...s, mid };
      return out({ ok: 1, token: await token(s.w, s.role, mid), ...info(n) });
    }
    if (action === "me") return out({ ok: 1, ...info(s) });

    if (action === "pull") {
      const since = Number(url.searchParams.get("since") ?? 0) || 0;
      const { data, error } = await db.rpc("wm_pull", { since, w: s.w.id });
      if (error) throw error;
      const hide = hiddenColls(s);
      if (hide.size) data.rows = data.rows.filter((r: { c: string }) => !hide.has(r.c));
      return out({ ...data, me: info(s) });
    }
    if (action === "push" && req.method === "POST") {
      let rows = Array.isArray(body?.rows) ? body.rows : [];
      if (rows.length > 2000) return out({ error: "too many rows" }, 413);
      rows = rows.filter((r: { c?: unknown; id?: unknown; data?: unknown }) => r && typeof r.c === "string" && String(r.id ?? "").length <= 80 && (r.data == null || String(r.data).length <= 60000));
      if (s.role === "m") {
        // Members: never settings or hidden sections; in "family" they may only change their own entry.
        const hide = hiddenColls(s);
        rows = rows.filter((r: { c: string; id: unknown }) => r.c !== "settings" && !hide.has(r.c) && (r.c !== "family" || String(r.id) === String(s.mid)));
      }
      const who = String(body?.who ?? "").slice(0, 80);
      const { data, error } = await db.rpc("wm_push", { rows, who, w: s.w.id });
      if (error) throw error;
      return out({ ok: 1, saved: data });
    }

    if (action === "listscan") {
      db.from("wm_audit").insert({ who: s.w.code, action: "ai_scan", target: "family list" }).then(() => {});
      // Read a needed-items list (photo or typed text), e.g. from the halwai, and sort each item to a vendor category.
      const cats = (Array.isArray(body.cats) ? body.cats : []).slice(0, 60).map((c: unknown[]) => [String(c?.[0] ?? "").slice(0, 20), String(c?.[1] ?? "").slice(0, 60)]);
      const keys = new Set(cats.map((c: string[]) => c[0]));
      const img = String(body.image ?? ""), txt = str(body.text, 8000);
      if ((!img && !txt) || img.length > 7_000_000) return out({ error: "image" }, 400);
      const prompt = `This is a list of items needed for an Indian wedding (often written by the halwai/caterer for the tent house and the kirana shop), in Hindi and/or English, maybe handwritten.
Extract every item. Return ONLY a JSON array of objects {"item": item name as written, "qty": quantity with unit as written or "", "cat": vendor key}.
"cat" must be one of these keys: ${cats.map((c: string[]) => c[0] + " = " + c[1]).join("; ")}.
Pick the shop that would supply the item: groceries, spices, oil, ghee, sugar, flour, dal, rice, dry fruits -> kirana; vegetables and fruits -> sabzi; milk, curd, paneer, mawa -> dairy; cooking setup like bhatti, big utensils (kadhai, bhagona), gas burners, tables, chairs, tent, durrie, lights for kitchen -> tent; flowers -> florist; disposable plates, glasses -> kirana unless another key fits better.
Read Devanagari digits correctly. Keep item names in the script written. Do not invent items.`;
      const parts: unknown[] = [{ text: prompt }];
      if (img) parts.push({ inline_data: { mime_type: "image/jpeg", data: img } });
      else parts.push({ text: "LIST:\n" + txt });
      const g = await gemini(parts);
      if (g.error) return out({ error: g.error }, g.error === "busy" ? 429 : g.error === "nokey" ? 503 : 502);
      let items: unknown;
      try { items = JSON.parse(String(g.text).replace(/^```(json)?|```$/g, "").trim()); } catch { return out({ ok: 1, items: [] }); }
      const arr = (Array.isArray(items) ? items : []).slice(0, 200).map((x: Record<string, unknown>) => ({
        item: str(x.item, 80), qty: str(x.qty, 40), cat: keys.has(String(x.cat)) ? String(x.cat) : "kirana",
      })).filter((x) => x.item);
      return out({ ok: 1, items: arr });
    }

    if (action === "photoup" || action === "photourl" || action === "photodel") {
      if (hiddenFor(s).includes("vendors")) return out({ error: "hidden" }, 403);
      await ensureBucket();
      const mine = (p: unknown) => typeof p === "string" && p.startsWith(s.w.id + "/") && !p.includes("..");
      if (action === "photoup") {
        const img = String(body.image ?? "");
        if (!img || img.length > 5_500_000) return out({ error: "image" }, 400);
        const bytes = Uint8Array.from(atob(img), (c) => c.charCodeAt(0));
        const path = `${s.w.id}/${crypto.randomUUID()}.jpg`;
        const { error } = await db.storage.from(BUCKET).upload(path, bytes, { contentType: "image/jpeg" });
        if (error) throw error;
        return out({ ok: 1, path });
      }
      if (action === "photourl") {
        const paths = (Array.isArray(body.paths) ? body.paths : []).filter(mine).slice(0, 60);
        if (!paths.length) return out({ ok: 1, urls: {} });
        const { data, error } = await db.storage.from(BUCKET).createSignedUrls(paths, 3600);
        if (error) throw error;
        const urls: Record<string, string> = {};
        (data ?? []).forEach((d) => { if (d.path && d.signedUrl) urls[d.path] = d.signedUrl; });
        return out({ ok: 1, urls });
      }
      if (!mine(body.path)) return out({ error: "path" }, 400);
      await db.storage.from(BUCKET).remove([String(body.path)]);
      return out({ ok: 1 });
    }

    // Head-only actions
    if (s.role !== "a") return out({ error: "head only" }, 403);
    if (action === "share") return out({ ok: 1, code: s.w.code, name: s.w.name, famPass: s.w.fam_pass ?? "", perms: s.w.perms ?? {} });
    if (action === "setfam") {
      const p = String(body.pass ?? "");
      if (p.length < 4 || p.length > 40) return out({ error: "pass" }, 400);
      const { data: w } = await db.from("wm_weddings").select("admin_hash").eq("id", s.w.id).single();
      if (w && w.admin_hash !== "legacy" && (await checkAdmin(p, { id: s.w.id, admin_hash: w.admin_hash }))) return out({ error: "sameAsHead" }, 400);
      await db.from("wm_weddings").update({ fam_pass: p, fv: s.w.fv + 1 }).eq("id", s.w.id);
      return out({ ok: 1, famPass: p });
    }
    if (action === "perms") {
      const p = body.perms && typeof body.perms === "object" ? body.perms : {};
      const clean: Record<string, string[]> = {};
      for (const [k, v] of Object.entries(p).slice(0, 300)) {
        if (Array.isArray(v)) clean[String(k).slice(0, 40)] = v.map(String).filter((x) => x in SECTION_COLLS);
      }
      await db.from("wm_weddings").update({ perms: clean }).eq("id", s.w.id);
      return out({ ok: 1, perms: clean });
    }
    if (action === "adminpass") {
      const { data: w } = await db.from("wm_weddings").select("*").eq("id", s.w.id).single();
      if (!(await checkAdmin(String(body.old ?? ""), w))) { await pause(); return out({ error: "wrong" }, 401); }
      const p = String(body.pass ?? "");
      if (p.length < 6 || p.length > 100) return out({ error: "pass" }, 400);
      if (w.fam_pass && same(w.fam_pass, p)) return out({ error: "sameAsFam" }, 400);
      const av = w.av + 1;
      await db.from("wm_weddings").update({ admin_hash: await hashPw(p), av }).eq("id", s.w.id);
      return out({ ok: 1, token: await token({ ...w, av }, "a", s.mid) });
    }
    if (action === "logins") {
      const { data } = await db.from("wm_audit").select("at, action, detail").in("action", ["wm_login", "wm_fail", "wm_join", "wm_kick"]).eq("target", s.w.id).order("at", { ascending: false }).limit(60);
      return out({ ok: 1, rows: data ?? [] });
    }
    if (action === "kickall") {
      // Log out every other phone: bumps both versions, so all old head and family tokens stop working.
      const { data: w } = await db.from("wm_weddings").select("*").eq("id", s.w.id).single();
      const av = w.av + 1, fv = w.fv + 1;
      await db.from("wm_weddings").update({ av, fv }).eq("id", s.w.id);
      await logIn(req, s.w.id, "wm_kick", {});
      return out({ ok: 1, token: await token({ ...w, av, fv }, "a", s.mid) });
    }
    if (action === "rename") {
      const name = str(body.name);
      if (!name) return out({ error: "name" }, 400);
      await db.from("wm_weddings").update({ name }).eq("id", s.w.id);
      return out({ ok: 1, name });
    }
    return out({ error: "unknown action" }, 400);
  } catch (e) {
    console.error("wedding api:", e);
    return out({ error: "server error" }, 500);
  }
});
