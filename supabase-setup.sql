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

-- ► Add yourself (and later anyone else who should edit). Use lower case.
insert into editors (email) values ('YOUR-EMAIL@example.com') on conflict do nothing;
