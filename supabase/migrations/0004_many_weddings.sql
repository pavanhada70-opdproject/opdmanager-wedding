-- Many weddings: each has a Wedding ID (code), a head (admin) password and a shareable family password.
create table if not exists public.wm_weddings (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^[a-z0-9][a-z0-9-]{2,29}$'),
  name text not null default '',
  admin_hash text not null,
  fam_pass text,
  av int not null default 1,
  fv int not null default 1,
  perms jsonb not null default '{}'::jsonb,
  fails int not null default 0,
  lock_until timestamptz,
  created_at timestamptz not null default now()
);
alter table public.wm_weddings enable row level security;
revoke all on public.wm_weddings from anon, authenticated;
grant select, insert, update, delete on public.wm_weddings to service_role;

-- Existing data becomes wedding "hada"; its head password starts as the old family passcode ('legacy' = check wm_config.passcode, re-hashed on first login).
insert into public.wm_weddings (code, name, admin_hash) values ('hada', 'Hada family', 'legacy') on conflict (code) do nothing;
alter table public.wm_items add column if not exists wid uuid;
update public.wm_items set wid = (select id from public.wm_weddings where code = 'hada') where wid is null;
alter table public.wm_items alter column wid set not null;
alter table public.wm_items drop constraint if exists wm_items_pkey;
alter table public.wm_items add primary key (wid, coll, id);
create index if not exists wm_items_wid_rev_idx on public.wm_items (wid, rev);

drop function if exists public.wm_pull(bigint);
drop function if exists public.wm_push(jsonb, text);

create or replace function public.wm_pull(since bigint, w uuid)
returns jsonb language sql stable security invoker set search_path = public as $$
  select jsonb_build_object(
    'rows', coalesce((select jsonb_agg(jsonb_build_object('c', coll, 'id', id, 'data', data, 'del', del, 'rev', rev) order by rev)
                      from (select * from wm_items where wid = w and rev > since order by rev limit 5000) t), '[]'::jsonb),
    'rev', (select coalesce(max(rev), 0) from wm_items where wid = w));
$$;

create or replace function public.wm_push(rows jsonb, who text, w uuid)
returns integer language plpgsql security invoker set search_path = public as $$
declare r jsonb; c text; i text; d smallint; dat text; n int := 0;
  allowed text[] := array['guests','vendors','needs','slots','family','shagun','exp','custom','sugg','done','assign','settings'];
begin
  perform pg_advisory_xact_lock(hashtext(w::text));
  for r in select * from jsonb_array_elements(rows) loop
    c := r->>'c'; i := r->>'id';
    d := case when coalesce(r->>'del','0') in ('0','false','') then 0 else 1 end;
    dat := case when d = 1 then null else r->>'data' end;
    if c is null or not (c = any(allowed)) or i is null or i = '' or length(i) > 64 then continue; end if;
    if d = 0 then
      if dat is null or length(dat) > 65536 then continue; end if;
      begin perform dat::jsonb; exception when others then continue; end;
    end if;
    insert into wm_items (wid, coll, id, data, del, rev, who, updated_at)
      values (w, c, i, dat, d, nextval('wm_rev_seq'), left(who, 80), now())
      on conflict (wid, coll, id) do update set data = excluded.data, del = excluded.del, rev = excluded.rev, who = excluded.who, updated_at = now();
    n := n + 1;
  end loop;
  return n;
end $$;
revoke execute on function public.wm_pull(bigint, uuid), public.wm_push(jsonb, text, uuid) from public, anon, authenticated;
grant execute on function public.wm_pull(bigint, uuid), public.wm_push(jsonb, text, uuid) to service_role;
