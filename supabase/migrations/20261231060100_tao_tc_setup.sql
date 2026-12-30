-- ============================================================
-- 桃園－台中 雙人小工具 v1：安全版資料庫設定
-- 在 Supabase 後台 SQL Editor 整份貼上執行一次即可。
--
-- 【執行前必做】Supabase 後台 → Authentication → Sign In / Providers
--   → 開啟「Anonymous sign-ins（匿名登入）」。
--   沒開的話，前端 signInAnonymously() 會失敗，無法配對。
--
-- 安全設計（與舊版最大的差別）：
--   * 舊版 posts 的 RLS 是 anon 全開，任何人拿到
--     anon key 就能讀走全部密文、亂塞資料。本版完全不用那種 policy。
--   * 所有表都開 RLS；anon 角色不給任何 table 權限。
--   * 匿名登入後的使用者屬於 authenticated 角色，只能存取
--     「自己所屬配對」的資料。
--   * 配對碼本身永遠不送到伺服器，伺服器只存配對碼的 SHA-256 hash。
--   * 訊息/照片在前端用配對碼衍生金鑰 AES-GCM 加密後才存進 posts，
--     伺服器看到的只有密文。
--   * 推播金鑰（vapid_keys）由 Edge Function 自動產生保管，
--     private key 不經任何人的手，只有 service role 能存取。
--   * 例外：widget_snapshots 是小工具用的明文縮圖與紙條（Scriptable
--     沒辦法做端到端解密），只有使用者主動產生 token 啟用後才會寫入，
--     詳見 README「隱私取捨」。
-- ============================================================

create extension if not exists pgcrypto;

-- ---------- 資料表 ----------
create table if not exists public.pairs (
  id         uuid primary key default gen_random_uuid(),
  code_hash  text not null unique check (code_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now()
);

create table if not exists public.members (
  pair_id    uuid not null references public.pairs(id) on delete cascade,
  user_id    uuid not null,
  role       text not null check (role in ('桃園', '台中')),
  created_at timestamptz not null default now(),
  primary key (pair_id, user_id),
  unique (pair_id, role)          -- 同一配對裡角色不能重複
);

create table if not exists public.posts (
  id         bigint generated always as identity primary key,
  pair_id    uuid not null references public.pairs(id) on delete cascade,
  sender     uuid not null,
  body       text not null check (length(body) < 600000),  -- AES-GCM 密文 base64
  created_at timestamptz not null default now()
);
create index if not exists posts_pair_created_idx
  on public.posts (pair_id, created_at desc);

create table if not exists public.push_subscriptions (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null,
  pair_id      uuid not null references public.pairs(id) on delete cascade,
  endpoint     text not null unique,
  subscription jsonb not null,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

create table if not exists public.widget_snapshots (
  pair_id    uuid not null references public.pairs(id) on delete cascade,
  role       text not null check (role in ('桃園', '台中')),
  token_hash text unique check (token_hash is null or token_hash ~ '^[0-9a-f]{64}$'),
  enabled    boolean not null default false,
  photo      text check (photo is null or length(photo) < 200000),  -- 小縮圖 data URL
  note       text check (note is null or length(note) <= 300),
  countdown  text check (countdown is null or length(countdown) <= 60),
  updated_at timestamptz not null default now(),
  primary key (pair_id, role)
);

-- 推播金鑰（VAPID）：由 send-push Edge Function 第一次被呼叫時
-- 用 WebCrypto 自動產生並存進來，private key 不經任何人的手。
-- 只有 service role 能存取（見下方 RLS 與權限設定）。
create table if not exists public.vapid_keys (
  id          int primary key default 1 check (id = 1),
  public_key  text not null,
  private_key text not null,
  created_at  timestamptz not null default now()
);

-- ---------- 成員檢查輔助函式 ----------
-- security definer 讓 RLS policy 查詢 members 時不會無限遞迴。
create or replace function public.is_pair_member(p_pair_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.members
    where pair_id = p_pair_id and user_id = auth.uid()
  );
$$;

-- ---------- RLS ----------
alter table public.pairs              enable row level security;
alter table public.members            enable row level security;
alter table public.posts              enable row level security;
alter table public.push_subscriptions enable row level security;
alter table public.widget_snapshots   enable row level security;
alter table public.vapid_keys         enable row level security;

-- pairs / widget_snapshots：不給任何直接存取 policy，
-- 只能透過下方 RPC 與 Edge Function（service role）存取。
-- vapid_keys：同樣不給任何 policy，只有 service role 能存取。

-- members：只能看自己所屬配對的成員（用來顯示對方是否已加入）
drop policy if exists members_select on public.members;
create policy members_select on public.members
  for select to authenticated
  using (public.is_pair_member(pair_id));

-- posts：只能讀自己配對的、只能以自己身分寫進自己配對
drop policy if exists posts_select on public.posts;
create policy posts_select on public.posts
  for select to authenticated
  using (public.is_pair_member(pair_id));

drop policy if exists posts_insert on public.posts;
create policy posts_insert on public.posts
  for insert to authenticated
  with check (sender = auth.uid() and public.is_pair_member(pair_id));
-- 不給 update / delete policy：訊息送出後不能改、不能刪（v1 設計）

-- push_subscriptions：只能存取自己的訂閱
drop policy if exists push_select on public.push_subscriptions;
create policy push_select on public.push_subscriptions
  for select to authenticated using (user_id = auth.uid());

drop policy if exists push_insert on public.push_subscriptions;
create policy push_insert on public.push_subscriptions
  for insert to authenticated
  with check (user_id = auth.uid() and public.is_pair_member(pair_id));

drop policy if exists push_update on public.push_subscriptions;
create policy push_update on public.push_subscriptions
  for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and public.is_pair_member(pair_id));

drop policy if exists push_delete on public.push_subscriptions;
create policy push_delete on public.push_subscriptions
  for delete to authenticated using (user_id = auth.uid());

-- ---------- 權限：anon 什麼都不給，只給登入者（匿名登入也算） ----------
revoke all on public.pairs, public.members, public.posts,
              public.push_subscriptions, public.widget_snapshots
  from anon;
-- vapid_keys 連登入者也不給，只有 service role（Edge Function）能存取
revoke all on public.vapid_keys from anon, authenticated;
grant select on public.members to authenticated;
grant select, insert on public.posts to authenticated;
grant select, insert, update, delete on public.push_subscriptions to authenticated;
-- pairs 與 widget_snapshots 不 grant 給 authenticated，只能走 RPC。

-- ---------- RPC：建立配對 ----------
-- p_code_hash 是配對碼的 SHA-256（hex），配對碼本身不送出。
create or replace function public.create_pair(p_code_hash text, p_role text)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_pair_id uuid;
begin
  if auth.uid() is null then
    raise exception 'not_signed_in';
  end if;
  if p_role not in ('桃園', '台中') then
    raise exception 'invalid_role';
  end if;
  if p_code_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'invalid_code_hash';
  end if;

  insert into public.pairs (code_hash) values (p_code_hash)
  returning id into v_pair_id;

  insert into public.members (pair_id, user_id, role)
  values (v_pair_id, auth.uid(), p_role);

  return v_pair_id;
exception
  when unique_violation then
    raise exception 'code_already_used';
end;
$$;

-- ---------- RPC：用配對碼加入 ----------
create or replace function public.join_pair(p_code_hash text, p_role text)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_pair_id uuid;
  v_count   int;
  v_my_role text;
begin
  if auth.uid() is null then
    raise exception 'not_signed_in';
  end if;
  if p_role not in ('桃園', '台中') then
    raise exception 'invalid_role';
  end if;

  select id into v_pair_id
  from public.pairs where code_hash = p_code_hash
  for update;                       -- 鎖住，避免兩人同時加入的競態
  if v_pair_id is null then
    raise exception 'pair_not_found';
  end if;

  -- 自己已經是成員：同角色直接回傳（重開 app 時的冪等處理）
  select role into v_my_role from public.members
  where pair_id = v_pair_id and user_id = auth.uid();
  if v_my_role is not null then
    if v_my_role = p_role then
      return v_pair_id;
    else
      raise exception 'already_member_other_role';
    end if;
  end if;

  select count(*) into v_count from public.members where pair_id = v_pair_id;
  if v_count >= 2 then
    raise exception 'pair_full';
  end if;
  if exists (select 1 from public.members
             where pair_id = v_pair_id and role = p_role) then
    raise exception 'role_taken';
  end if;

  insert into public.members (pair_id, user_id, role)
  values (v_pair_id, auth.uid(), p_role);

  return v_pair_id;
end;
$$;

-- ---------- RPC：啟用我的小工具（產生/更換 token） ----------
-- token 本身只顯示給使用者貼進 Scriptable，伺服器只存 SHA-256 hash。
create or replace function public.set_widget_token(p_pair_id uuid, p_token_hash text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_role text;
begin
  select role into v_role from public.members
  where pair_id = p_pair_id and user_id = auth.uid();
  if v_role is null then
    raise exception 'not_a_member';
  end if;
  if p_token_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'invalid_token_hash';
  end if;

  insert into public.widget_snapshots (pair_id, role, token_hash, enabled, updated_at)
  values (p_pair_id, v_role, p_token_hash, true, now())
  on conflict (pair_id, role) do update
    set token_hash = excluded.token_hash,
        enabled = true,
        updated_at = now();
  return true;
end;
$$;

-- ---------- RPC：停用我的小工具（清掉明文快照） ----------
create or replace function public.disable_widget(p_pair_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_role text;
begin
  select role into v_role from public.members
  where pair_id = p_pair_id and user_id = auth.uid();
  if v_role is null then
    raise exception 'not_a_member';
  end if;

  update public.widget_snapshots
  set enabled = false, token_hash = null,
      photo = null, note = null, countdown = null, updated_at = now()
  where pair_id = p_pair_id and role = v_role;
  return true;
end;
$$;

-- ---------- RPC：寫入小工具快照 ----------
-- 由傳送者把「自己最新照片縮圖/紙條/倒數」寫給對方角色的小工具，
-- 這樣對方不用打開 app，小工具下次刷新就能看到新的。
-- 只有對方已啟用小工具（enabled=true）時才寫入，沒啟用就什麼都不存。
-- 寫入身分用成員資格驗證；讀取（widget-latest）才用 token hash 驗證。
create or replace function public.upsert_widget_snapshot(
  p_pair_id uuid,
  p_target_role text,
  p_photo text,
  p_note text,
  p_countdown text
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_pair_member(p_pair_id) then
    raise exception 'not_a_member';
  end if;
  if p_target_role not in ('桃園', '台中') then
    raise exception 'invalid_role';
  end if;
  if p_photo is not null and length(p_photo) >= 200000 then
    raise exception 'photo_too_large';
  end if;

  update public.widget_snapshots
  set photo = p_photo,
      note = left(p_note, 300),
      countdown = left(p_countdown, 60),
      updated_at = now()
  where pair_id = p_pair_id
    and role = p_target_role
    and enabled = true;
  return found;   -- false = 對方還沒啟用小工具，沒有寫入任何明文
end;
$$;

-- ---------- RPC 權限：只給登入者 ----------
revoke execute on function public.is_pair_member(uuid) from public, anon;
revoke execute on function public.create_pair(text, text) from public, anon;
revoke execute on function public.join_pair(text, text) from public, anon;
revoke execute on function public.set_widget_token(uuid, text) from public, anon;
revoke execute on function public.disable_widget(uuid) from public, anon;
revoke execute on function public.upsert_widget_snapshot(uuid, text, text, text, text) from public, anon;
grant execute on function public.is_pair_member(uuid) to authenticated;
grant execute on function public.create_pair(text, text) to authenticated;
grant execute on function public.join_pair(text, text) to authenticated;
grant execute on function public.set_widget_token(uuid, text) to authenticated;
grant execute on function public.disable_widget(uuid) to authenticated;
grant execute on function public.upsert_widget_snapshot(uuid, text, text, text, text) to authenticated;

-- ---------- Realtime：posts 加入 publication（即時更新） ----------
do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public' and tablename = 'posts'
  ) then
    alter publication supabase_realtime add table public.posts;
  end if;
end;
$$;
