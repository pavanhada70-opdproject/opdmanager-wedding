-- Vendor self-service: accounts (mobile + password + reset PIN) and their own bookings.
-- Only the edge function (service_role) touches these tables; RLS on with no policies blocks anon/auth keys.
create table if not exists public.vn_users (
  id uuid primary key default gen_random_uuid(),
  phone text not null unique check (phone ~ '^[0-9]{10}$'),
  name text not null default '',
  biz text not null default '',
  cat text not null default '',
  city text not null default '',
  pass_hash text not null,
  pin_hash text not null,
  pv int not null default 1,
  fails int not null default 0,
  lock_until timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists public.vn_bookings (
  id uuid primary key default gen_random_uuid(),
  uid uuid not null references public.vn_users(id) on delete cascade,
  data jsonb not null,
  updated_at timestamptz not null default now()
);
create index if not exists vn_bookings_uid on public.vn_bookings(uid);
alter table public.vn_users enable row level security;
alter table public.vn_bookings enable row level security;
revoke all on public.vn_users, public.vn_bookings from anon, authenticated;
grant select, insert, update, delete on public.vn_users, public.vn_bookings to service_role;
