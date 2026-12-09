-- Super-admin login + audit log. Run in the SQL editor.
-- The admin row itself is inserted separately with a PBKDF2 hash (never commit the hash or password).
create table if not exists public.wm_admin (email text primary key, pass_hash text not null, ver int not null default 1, fails int not null default 0, lock_until timestamptz, created_at timestamptz not null default now());
alter table public.wm_admin enable row level security;
create table if not exists public.wm_audit (id bigserial primary key, at timestamptz not null default now(), who text not null, action text not null, target text not null default '', detail jsonb not null default '{}'::jsonb);
alter table public.wm_audit enable row level security;
revoke all on public.wm_admin, public.wm_audit from anon, authenticated;
grant all on public.wm_admin, public.wm_audit to service_role;
grant usage, select on sequence public.wm_audit_id_seq to service_role;
