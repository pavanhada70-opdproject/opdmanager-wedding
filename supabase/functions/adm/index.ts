// Super-admin API for the whole Wedding Manager platform.
// Login: table wm_admin (email + PBKDF2 hash). Token: HMAC with wm_config.secret, 12 hours, invalidated by ver bump.
// Every change is written to wm_audit.
import { createClient } from "npm:@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const ORIGINS = ["https://wedding.opdmanager.in", "https://pavanhada70-opdproject.github.io"];
const TOKEN_H = 12, ITER = 210000, MAX_FAILS = 5, LOCK_MIN = 30, BUCKET = "wm-photos";
const OFF = "2999-01-01T00:00:00Z"; // lock_until value that means "disabled by admin"
const enc = new TextEncoder();
let secret = "";

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u)).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" }[c]!));
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
function same(a: string, b: string) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
async function hmac(msg: string) {
  if (!secret) { const { data } = await db.from("wm_config").select("secret").eq("id", 1).single(); secret = data!.secret; }
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(msg))));
}
async function pbkdf2(pw: string, salt: Uint8Array, iter: number) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64(new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256)));
}
async function hashPw(pw: string, iter = ITER) { const salt = crypto.getRandomValues(new Uint8Array(16)); return `pbkdf2$${iter}$${b64(salt)}$${await pbkdf2(pw, salt, iter)}`; }
async function checkPw(pw: string, h: string) { const [, it, s, x] = String(h).split("$"); if (!x) return false; return same(await pbkdf2(pw, unb64(s), Number(it)), x); }
const pause = () => new Promise((r) => setTimeout(r, 800));
const str = (v: unknown, n = 120) => String(v ?? "").trim().slice(0, n);
const parse = (s: string) => { try { return JSON.parse(s); } catch { return null; } };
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
const isOff = (l: string | null) => !!l && new Date(l).getFullYear() > 2900;

async function audit(who: string, action: string, target = "", detail: unknown = {}) {
  await db.from("wm_audit").insert({ who, action, target, detail });
}
async function session(t: string | null) {
  if (!t) return null;
  const p = t.split(".");
  if (p.length !== 4) return null;
  const [em, ver, exp, sig] = p;
  if (Number(exp) < Date.now() / 1000) return null;
  if (!same(sig, await hmac("adm1." + p.slice(0, 3).join(".")))) return null;
  const email = new TextDecoder().decode(unb64(em));
  const { data } = await db.from("wm_admin").select("email, ver").eq("email", email).maybeSingle();
  return data && String(data.ver) === ver ? data : null;
}
async function token(email: string, ver: number) {
  const body = `${b64(enc.encode(email))}.${ver}.${Math.floor(Date.now() / 1000) + TOKEN_H * 3600}`;
  return `${body}.${await hmac("adm1." + body)}`;
}
async function all<T>(q: () => any, page = 1000): Promise<T[]> {
  const out: T[] = [];
  for (let from = 0; ; from += page) {
    const { data, error } = await q().range(from, from + page - 1);
    if (error) throw error;
    out.push(...(data ?? []));
    if (!data || data.length < page) return out;
  }
}
async function removeFolder(prefix: string) {
  const { data } = await db.storage.from(BUCKET).list(prefix, { limit: 1000 });
  const paths = (data ?? []).map((f) => `${prefix}/${f.name}`);
  if (paths.length) await db.storage.from(BUCKET).remove(paths);
  return paths.length;
}

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") ?? "";
  const headers: Record<string, string> = {
    "Access-Control-Allow-Origin": ORIGINS.includes(origin) ? origin : ORIGINS[0],
    "Access-Control-Allow-Headers": "content-type, x-adm-token",
    "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin",
    "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
  };
  const out = (d: unknown, status = 200) => new Response(JSON.stringify(d), { status, headers });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers });
  if (req.method !== "POST") return out({ error: "method" }, 405);
  try {
    const action = new URL(req.url).searchParams.get("action") ?? "";
    const body = await req.json().catch(() => ({}));

    if (action === "login") {
      const email = str(body.email).toLowerCase(), pass = String(body.pass ?? "");
      if (await tooMany(req, "ip_fail_adm", 10, 30)) return out({ error: "locked", minutes: 30 }, 429);
      const { data: a } = await db.from("wm_admin").select("*").eq("email", email).maybeSingle();
      if (!a) { await hit(req, "ip_fail_adm"); await pause(); return out({ error: "wrong" }, 401); }
      if (a.lock_until && new Date(a.lock_until) > new Date()) return out({ error: "locked", minutes: Math.ceil((new Date(a.lock_until).getTime() - Date.now()) / 60000) }, 429);
      if (!(await checkPw(pass, a.pass_hash))) {
        const fails = a.fails + 1, lock = fails >= MAX_FAILS ? new Date(Date.now() + LOCK_MIN * 60000).toISOString() : null;
        await db.from("wm_admin").update({ fails: lock ? 0 : fails, lock_until: lock }).eq("email", email);
        await audit(email, "login_failed");
        await hit(req, "ip_fail_adm");
        await pause();
        return out(lock ? { error: "locked", minutes: LOCK_MIN } : { error: "wrong", left: MAX_FAILS - fails }, 401);
      }
      await db.from("wm_admin").update({ fails: 0, lock_until: null }).eq("email", email);
      await audit(email, "login");
      return out({ ok: 1, token: await token(email, a.ver), email });
    }

    const me = await session(req.headers.get("x-adm-token"));
    if (!me) return out({ error: "login required" }, 401);
    const who = me.email;

    if (action === "overview") {
      const [weds, items, users, books, aud] = await Promise.all([
        all<any>(() => db.from("wm_weddings").select("id, code, name, created_at, lock_until")),
        all<any>(() => db.from("wm_items").select("wid, coll, del, updated_at, data").eq("del", 0)),
        all<any>(() => db.from("vn_users").select("id, created_at, lock_until")),
        all<any>(() => db.from("vn_bookings").select("uid, updated_at")),
        all<any>(() => db.from("wm_audit").select("action, at").gte("at", new Date(Date.now() - 30 * 864e5).toISOString())),
      ]);
      const c: Record<string, number> = {};
      let guestsPeople = 0, vendorsBooked = 0, paid = 0, agreed = 0;
      for (const r of items) {
        c[r.coll] = (c[r.coll] ?? 0) + 1;
        if (r.coll === "guests") { const g = parse(r.data); guestsPeople += Number(g?.n) || 0; }
        if (r.coll === "vendors") { const v = parse(r.data); if (v?.st >= 2) vendorsBooked++; paid += Number(v?.paid) || 0; agreed += Number(v?.total) || 0; }
      }
      const days: Record<string, number> = {};
      for (let i = 13; i >= 0; i--) days[new Date(Date.now() - i * 864e5).toISOString().slice(0, 10)] = 0;
      for (const r of items) { const d = String(r.updated_at).slice(0, 10); if (d in days) days[d]++; }
      const scans = aud.filter((a) => a.action === "ai_scan").length;
      const logins = aud.filter((a) => a.action === "login").length;
      return out({ ok: 1, weddings: weds.length, weddingsOff: weds.filter((w) => isOff(w.lock_until)).length, counts: c, guestsPeople, vendorsBooked, paid, agreed,
        vendorAccounts: users.length, vendorBookings: books.length, newVendors7: users.filter((u) => Date.now() - new Date(u.created_at).getTime() < 7 * 864e5).length,
        newWeddings7: weds.filter((w) => Date.now() - new Date(w.created_at).getTime() < 7 * 864e5).length, activity: days, aiScans30: scans, adminLogins30: logins });
    }

    if (action === "weddings") {
      const [weds, items] = await Promise.all([
        all<any>(() => db.from("wm_weddings").select("id, code, name, created_at, lock_until, fails, fam_pass, perms").order("created_at", { ascending: false })),
        all<any>(() => db.from("wm_items").select("wid, coll, updated_at, who, data").eq("del", 0)),
      ]);
      const by: Record<string, any> = {};
      for (const r of items) {
        const s = by[r.wid] ??= { members: 0, guests: 0, people: 0, vendors: 0, booked: 0, needs: 0, last: "", lastWho: "", wd: null };
        if (r.coll === "family") s.members++;
        if (r.coll === "guests") { s.guests++; s.people += Number(parse(r.data)?.n) || 0; }
        if (r.coll === "vendors") { const v = parse(r.data); if (v?.name) s.vendors++; if (v?.st >= 2) s.booked++; }
        if (r.coll === "needs") s.needs++;
        if (r.coll === "settings") s.wd = parse(r.data)?.wd ?? null;
        if (String(r.updated_at) > s.last) { s.last = r.updated_at; s.lastWho = r.who ?? ""; }
      }
      return out({ ok: 1, list: weds.map((w) => ({ id: w.id, code: w.code, name: w.name, created: w.created_at, off: isOff(w.lock_until),
        locked: !!w.lock_until && !isOff(w.lock_until) && new Date(w.lock_until) > new Date(), famPassSet: !!w.fam_pass, ...(by[w.id] ?? {}) })) });
    }

    if (action === "wedding") {
      const { data: w } = await db.from("wm_weddings").select("id, code, name, created_at, lock_until, fam_pass, perms").eq("id", str(body.id, 40)).maybeSingle();
      if (!w) return out({ error: "notfound" }, 404);
      const rows = await all<any>(() => db.from("wm_items").select("coll, id, data, who, updated_at").eq("wid", w.id).eq("del", 0));
      return out({ ok: 1, w: { ...w, off: isOff(w.lock_until) }, rows: rows.map((r) => ({ c: r.coll, id: r.id, data: parse(r.data), who: r.who, at: r.updated_at })) });
    }

    if (action === "itemsave" || action === "itemdel") {
      const wid = str(body.wid, 40), c = str(body.c, 20), id = str(body.id, 80);
      const allowed = ["guests", "vendors", "needs", "slots", "family", "shagun", "exp", "custom", "sugg", "done", "assign", "settings"];
      if (!allowed.includes(c) || !id) return out({ error: "bad" }, 400);
      const data = action === "itemsave" ? JSON.stringify(body.data ?? {}) : null;
      if (data && data.length > 200000) return out({ error: "big" }, 400);
      const { error } = await db.rpc("wm_push", { rows: [{ c, id, data, del: action === "itemdel" ? 1 : 0 }], who: "Admin", w: wid });
      if (error) throw error;
      await audit(who, action, wid, { c, id });
      return out({ ok: 1 });
    }

    if (action === "wedset") {
      const id = str(body.id, 40);
      const { data: w } = await db.from("wm_weddings").select("*").eq("id", id).maybeSingle();
      if (!w) return out({ error: "notfound" }, 404);
      const op = str(body.op, 20), up: Record<string, unknown> = {};
      if (op === "headpass") { const p = String(body.pass ?? ""); if (p.length < 6) return out({ error: "short" }, 400); up.admin_hash = await hashPw(p, 100000); up.av = w.av + 1; }
      else if (op === "fampass") { const p = String(body.pass ?? ""); if (p.length < 4) return out({ error: "short" }, 400); up.fam_pass = p; up.fv = w.fv + 1; }
      else if (op === "unlock") { up.fails = 0; up.lock_until = null; }
      else if (op === "disable") { up.lock_until = OFF; up.av = w.av + 1; up.fv = w.fv + 1; }
      else if (op === "enable") { up.lock_until = null; up.fails = 0; }
      else if (op === "logoutall") { up.av = w.av + 1; up.fv = w.fv + 1; }
      else if (op === "rename") { const n = str(body.name, 80); if (!n) return out({ error: "bad" }, 400); up.name = n; }
      else if (op === "code") { const c = str(body.code, 30).toLowerCase(); if (!/^[a-z0-9][a-z0-9-]{2,29}$/.test(c)) return out({ error: "code" }, 400); up.code = c; }
      else return out({ error: "op" }, 400);
      const { error } = await db.from("wm_weddings").update(up).eq("id", id);
      if (error) return out({ error: /duplicate/i.test(error.message) ? "taken" : "db" }, 400);
      await audit(who, "wedding_" + op, w.code);
      return out({ ok: 1 });
    }

    if (action === "weddel") {
      const id = str(body.id, 40);
      const { data: w } = await db.from("wm_weddings").select("id, code").eq("id", id).maybeSingle();
      if (!w) return out({ error: "notfound" }, 404);
      if (str(body.confirm, 40) !== w.code) return out({ error: "confirm" }, 400);
      const photos = await removeFolder(w.id);
      await db.from("wm_items").delete().eq("wid", w.id);
      await db.from("wm_weddings").delete().eq("id", w.id);
      await audit(who, "wedding_delete", w.code, { photos });
      return out({ ok: 1 });
    }

    if (action === "vendors") {
      const [users, books] = await Promise.all([
        all<any>(() => db.from("vn_users").select("id, phone, name, biz, cat, city, created_at, lock_until, fails").order("created_at", { ascending: false })),
        all<any>(() => db.from("vn_bookings").select("uid, updated_at")),
      ]);
      const n: Record<string, { n: number; last: string }> = {};
      for (const b of books) { const s = n[b.uid] ??= { n: 0, last: "" }; s.n++; if (String(b.updated_at) > s.last) s.last = b.updated_at; }
      return out({ ok: 1, list: users.map((u) => ({ ...u, off: isOff(u.lock_until), locked: !!u.lock_until && !isOff(u.lock_until) && new Date(u.lock_until) > new Date(), bookings: n[u.id]?.n ?? 0, last: n[u.id]?.last ?? "" })) });
    }
    if (action === "vendor") {
      const id = str(body.id, 40);
      const { data: u } = await db.from("vn_users").select("id, phone, name, biz, cat, city, created_at, lock_until").eq("id", id).maybeSingle();
      if (!u) return out({ error: "notfound" }, 404);
      const { data: b } = await db.from("vn_bookings").select("id, data, updated_at").eq("uid", id).order("updated_at", { ascending: false }).limit(500);
      return out({ ok: 1, u: { ...u, off: isOff(u.lock_until) }, bookings: b ?? [] });
    }
    if (action === "vendorset") {
      const id = str(body.id, 40);
      const { data: u } = await db.from("vn_users").select("*").eq("id", id).maybeSingle();
      if (!u) return out({ error: "notfound" }, 404);
      const op = str(body.op, 20), up: Record<string, unknown> = {};
      if (op === "pass") { const p = String(body.pass ?? ""); if (p.length < 6) return out({ error: "short" }, 400); up.pass_hash = await hashPw(p, 100000); up.pv = u.pv + 1; up.fails = 0; up.lock_until = null; }
      else if (op === "pin") { const p = String(body.pin ?? ""); if (!/^\d{4}$/.test(p)) return out({ error: "pin" }, 400); up.pin_hash = await hashPw(p, 100000); }
      else if (op === "unlock") { up.fails = 0; up.lock_until = null; }
      else if (op === "disable") { up.lock_until = OFF; up.pv = u.pv + 1; }
      else if (op === "enable") { up.lock_until = null; up.fails = 0; }
      else if (op === "edit") { up.name = str(body.name, 80); up.biz = str(body.biz, 80); up.cat = str(body.cat, 30); up.city = str(body.city, 60); }
      else return out({ error: "op" }, 400);
      const { error } = await db.from("vn_users").update(up).eq("id", id);
      if (error) throw error;
      await audit(who, "vendor_" + op, u.phone);
      return out({ ok: 1 });
    }
    if (action === "vendordel") {
      const id = str(body.id, 40);
      const { data: u } = await db.from("vn_users").select("id, phone").eq("id", id).maybeSingle();
      if (!u) return out({ error: "notfound" }, 404);
      if (str(body.confirm, 20) !== u.phone) return out({ error: "confirm" }, 400);
      await db.from("vn_bookings").delete().eq("uid", id);
      await db.from("vn_users").delete().eq("id", id);
      await audit(who, "vendor_delete", u.phone);
      return out({ ok: 1 });
    }
    if (action === "bookingdel") {
      const { error } = await db.from("vn_bookings").delete().eq("id", str(body.id, 40));
      if (error) throw error;
      await audit(who, "booking_delete", str(body.id, 40));
      return out({ ok: 1 });
    }

    if (action === "audit") {
      const { data } = await db.from("wm_audit").select("*").order("id", { ascending: false }).limit(Math.min(500, Number(body.limit) || 200));
      return out({ ok: 1, list: data ?? [] });
    }
    if (action === "activity") {
      const { data } = await db.from("wm_items").select("wid, coll, id, who, updated_at, del").order("updated_at", { ascending: false }).limit(150);
      const { data: w } = await db.from("wm_weddings").select("id, code");
      const code: Record<string, string> = {}; (w ?? []).forEach((x) => code[x.id] = x.code);
      return out({ ok: 1, list: (data ?? []).map((r) => ({ ...r, code: code[r.wid] ?? "?" })) });
    }
    if (action === "photos") {
      const wid = str(body.wid, 40);
      const { data } = await db.storage.from(BUCKET).list(wid, { limit: 200, sortBy: { column: "created_at", order: "desc" } });
      const paths = (data ?? []).map((f) => `${wid}/${f.name}`);
      if (!paths.length) return out({ ok: 1, list: [] });
      const { data: s } = await db.storage.from(BUCKET).createSignedUrls(paths, 3600);
      return out({ ok: 1, list: (s ?? []).map((x, i) => ({ path: paths[i], url: x.signedUrl, size: data![i].metadata?.size ?? 0, at: data![i].created_at })) });
    }

    if (action === "adminpass") {
      const { data: a } = await db.from("wm_admin").select("*").eq("email", who).single();
      if (!(await checkPw(String(body.old ?? ""), a.pass_hash))) { await pause(); return out({ error: "wrong" }, 401); }
      const p = String(body.pass ?? "");
      if (p.length < 8) return out({ error: "short" }, 400);
      await db.from("wm_admin").update({ pass_hash: await hashPw(p), ver: a.ver + 1 }).eq("email", who);
      await audit(who, "admin_password");
      return out({ ok: 1, token: await token(who, a.ver + 1) });
    }
    if (action === "logoutall") {
      const { data: a } = await db.from("wm_admin").select("ver").eq("email", who).single();
      await db.from("wm_admin").update({ ver: a!.ver + 1 }).eq("email", who);
      return out({ ok: 1 });
    }
    return out({ error: "unknown action" }, 400);
  } catch (e) {
    console.error(e);
    return out({ error: "server" }, 500);
  }
});
