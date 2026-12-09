create table if not exists public.wm_items (
  coll text not null, id text not null, data text, del smallint not null default 0,
  rev bigint not null, who text, updated_at timestamptz not null default now(),
  primary key (coll, id));
create index if not exists wm_items_rev_idx on public.wm_items (rev);
create sequence if not exists public.wm_rev_seq;
create table if not exists public.wm_config (id smallint primary key check (id = 1), passcode text not null, secret text not null);
alter table public.wm_items enable row level security;
alter table public.wm_config enable row level security;
revoke all on public.wm_items, public.wm_config from anon, authenticated;
revoke all on sequence public.wm_rev_seq from anon, authenticated;

create or replace function public.wm_pull(since bigint)
returns jsonb language sql stable security invoker set search_path = public as $$
  select jsonb_build_object(
    'rows', coalesce((select jsonb_agg(jsonb_build_object('c', coll, 'id', id, 'data', data, 'del', del, 'rev', rev) order by rev)
                      from (select * from wm_items where rev > since order by rev limit 5000) t), '[]'::jsonb),
    'rev', (select coalesce(max(rev), 0) from wm_items));
$$;

create or replace function public.wm_push(rows jsonb, who text)
returns integer language plpgsql security invoker set search_path = public as $$
declare r jsonb; c text; i text; d smallint; dat text; n int := 0;
  allowed text[] := array['guests','vendors','needs','slots','family','shagun','exp','custom','sugg','done','assign','settings'];
begin
  perform pg_advisory_xact_lock(424242);
  for r in select * from jsonb_array_elements(rows) loop
    c := r->>'c'; i := r->>'id';
    d := case when coalesce(r->>'del','0') in ('0','false','') then 0 else 1 end;
    dat := case when d = 1 then null else r->>'data' end;
    if c is null or not (c = any(allowed)) or i is null or i = '' or length(i) > 64 then continue; end if;
    if d = 0 then
      if dat is null or length(dat) > 65536 then continue; end if;
      begin perform dat::jsonb; exception when others then continue; end;
    end if;
    insert into wm_items (coll, id, data, del, rev, who, updated_at)
      values (c, i, dat, d, nextval('wm_rev_seq'), left(who, 80), now())
      on conflict (coll, id) do update set data = excluded.data, del = excluded.del, rev = excluded.rev, who = excluded.who, updated_at = now();
    n := n + 1;
  end loop;
  return n;
end $$;
revoke execute on function public.wm_pull(bigint), public.wm_push(jsonb, text) from public, anon, authenticated;
grant execute on function public.wm_pull(bigint), public.wm_push(jsonb, text) to service_role;
