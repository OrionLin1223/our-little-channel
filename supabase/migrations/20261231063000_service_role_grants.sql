-- Edge Functions 用 service_role 存取，補上資料表權限
grant select, insert, update, delete on public.pairs to service_role;
grant select, insert, update, delete on public.members to service_role;
grant select, insert, update, delete on public.posts to service_role;
grant select, insert, update, delete on public.push_subscriptions to service_role;
grant select, insert, update, delete on public.widget_snapshots to service_role;
grant select, insert, update, delete on public.vapid_keys to service_role;
