-- Kutumb shared family tree — run once in Supabase: Dashboard → SQL Editor → New query → paste → Run.
-- Afterwards put your Project URL and anon public key into index.html (SUPABASE_URL / SUPABASE_ANON_KEY).

create table if not exists people (
  id          text primary key,
  name        text not null,
  gender      text not null check (gender in ('M', 'F')),
  birth_year  int,
  photo       text,                 -- small 160×160 JPEG as a data URL (~8 KB)
  updated_at  timestamptz not null default now()
);

create table if not exists edges (
  t       text not null check (t in ('PAR', 'SPO', 'SIB')),   -- PAR: a's parent is b; SPO: spouses; SIB: siblings
  a       text not null references people (id) on delete cascade,
  b       text not null references people (id) on delete cascade,
  status  text,                                              -- married / divorced / widowed (SPO only)
  primary key (t, a, b)
);

-- Who may edit: one row per email address (lower case).
create table if not exists editors (email text primary key);

create or replace function is_editor() returns boolean
  language sql stable security definer set search_path = public
as $$ select exists (select 1 from editors where email = lower(auth.jwt() ->> 'email')) $$;

alter table people  enable row level security;
alter table edges   enable row level security;
alter table editors enable row level security;

-- READ: anyone with the link can view the tree.
-- To make it family-only later, change "using (true)" to "using (is_editor())" in both policies.
drop policy if exists "view people" on people;
drop policy if exists "view edges"  on edges;
create policy "view people" on people for select using (true);
create policy "view edges"  on edges  for select using (true);

-- WRITE: only signed-in editors.
drop policy if exists "edit people" on people;
drop policy if exists "edit edges"  on edges;
create policy "edit people" on people for all to authenticated using (is_editor()) with check (is_editor());
create policy "edit edges"  on edges  for all to authenticated using (is_editor()) with check (is_editor());

-- Signed-in users may check whether they themselves are an editor.
drop policy if exists "see own editor row" on editors;
create policy "see own editor row" on editors for select to authenticated using (email = lower(auth.jwt() ->> 'email'));

-- Table access for the API roles (newer projects grant nothing by default). The policies above still decide which rows.
grant select on people, edges to anon, authenticated;
grant insert, update, delete on people, edges to authenticated;
grant select on editors to authenticated;
grant execute on function is_editor() to anon, authenticated;

-- Live updates for everyone who has the page open.
do $$ begin
  alter publication supabase_realtime add table people, edges;
exception when duplicate_object then null; end $$;

-- ===== Edit-access requests, approved by the owner =====
alter table editors add column if not exists role text not null default 'editor';
alter table editors add column if not exists added_at timestamptz not null default now();
do $$ begin
  alter table editors add constraint editors_role_check check (role in ('owner', 'editor'));
exception when duplicate_object then null; end $$;

create table if not exists edit_requests (
  email      text primary key,
  note       text,
  created_at timestamptz not null default now()
);
alter table edit_requests enable row level security;

create or replace function is_owner() returns boolean
  language sql stable security definer set search_path = public
as $$ select exists (select 1 from editors where email = lower(auth.jwt() ->> 'email') and role = 'owner') $$;

-- Owner sees everyone; others see only their own row / request.
drop policy if exists "owner sees editors" on editors;
create policy "owner sees editors" on editors for select to authenticated using (is_owner());
drop policy if exists "see own or all requests" on edit_requests;
create policy "see own or all requests" on edit_requests for select to authenticated
  using (email = lower(auth.jwt() ->> 'email') or is_owner());

-- All changes go through these functions, which check who is calling.
create or replace function request_edit_access(note text default null) returns text
  language plpgsql security definer set search_path = public as $$
declare e text := lower(auth.jwt() ->> 'email');
begin
  if coalesce(e, '') = '' then raise exception 'Sign in first'; end if;
  if exists (select 1 from editors where email = e) then return 'already_editor'; end if;
  insert into edit_requests (email, note) values (e, left(nullif(trim(note), ''), 300))
    on conflict (email) do update set note = excluded.note, created_at = now();
  return 'requested';
end $$;

create or replace function approve_request(e text) returns void
  language plpgsql security definer set search_path = public as $$
begin
  if not is_owner() then raise exception 'Only the owner can approve editors'; end if;
  insert into editors (email) values (lower(trim(e))) on conflict do nothing;
  delete from edit_requests where email = lower(trim(e));
end $$;

create or replace function reject_request(e text) returns void
  language plpgsql security definer set search_path = public as $$
begin
  if not is_owner() then raise exception 'Only the owner can reject requests'; end if;
  delete from edit_requests where email = lower(trim(e));
end $$;

create or replace function add_editor(e text) returns void
  language plpgsql security definer set search_path = public as $$
begin
  if not is_owner() then raise exception 'Only the owner can add editors'; end if;
  if lower(trim(e)) !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'That does not look like an email address'; end if;
  insert into editors (email) values (lower(trim(e))) on conflict do nothing;
  delete from edit_requests where email = lower(trim(e));
end $$;

create or replace function remove_editor(e text) returns void
  language plpgsql security definer set search_path = public as $$
begin
  if not is_owner() then raise exception 'Only the owner can remove editors'; end if;
  delete from editors where email = lower(trim(e)) and role <> 'owner';
end $$;

revoke execute on function request_edit_access(text), approve_request(text), reject_request(text), add_editor(text), remove_editor(text), is_owner() from public, anon;
grant execute on function request_edit_access(text), approve_request(text), reject_request(text), add_editor(text), remove_editor(text), is_owner() to authenticated;
grant select on edit_requests to authenticated;

do $$ begin
  alter publication supabase_realtime add table edit_requests;
exception when duplicate_object then null; end $$;

-- ► Make yourself the owner (lower case). The owner approves everyone else from the page's Editors panel.
insert into editors (email, role) values ('YOUR-EMAIL@example.com', 'owner') on conflict (email) do update set role = 'owner';
