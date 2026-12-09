grant usage on schema public to service_role;
grant select, insert, update, delete on public.wm_items, public.wm_config to service_role;
grant usage, select, update on sequence public.wm_rev_seq to service_role;
