-- Kutumb shared family tree — run once in Supabase: Dashboard → SQL Editor → New query → paste → Run.
-- Afterwards put your Project URL and anon public key into index.html (SUPABASE_URL / SUPABASE_ANON_KEY).

create table if not exists people (
  id          text primary key,
  name        text not null,
  gender      text not null check (gender in ('M', 'F')),
  birth_year  int,
  birth_md    text check (birth_md ~ '^(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$'),   -- birthday 'MM-DD'
  photo       text,                 -- 600×600 WebP/JPEG as a data URL (~40–70 KB; older ones are 160×160)
  updated_at  timestamptz not null default now()
);

-- Added later: birthday (day + month). Safe to run on an existing database.
alter table people add column if not exists birth_md text
  check (birth_md ~ '^(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$');
-- Added later: pets (a row in people with kind = 'pet', linked to owners by PET edges).
alter table people add column if not exists kind text check (kind in ('pet'));
alter table people add column if not exists species text;

create table if not exists edges (
  t       text not null check (t in ('PAR', 'SPO', 'SIB', 'PET')),   -- PAR: a's parent is b; SPO: spouses; SIB: siblings; PET: a is b's pet
  a       text not null references people (id) on delete cascade,
  b       text not null references people (id) on delete cascade,
  status  text,                                              -- married / divorced / widowed (SPO only)
  primary key (t, a, b)
);
alter table edges drop constraint if exists edges_t_check;
alter table edges add constraint edges_t_check check (t in ('PAR', 'SPO', 'SIB', 'PET'));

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
-- ===== Open editing + version history (owner restores) =====
-- Anyone with the link may edit.
drop policy if exists "edit people" on people;
drop policy if exists "edit edges"  on edges;
drop policy if exists "anyone edits people" on people;
drop policy if exists "anyone edits edges"  on edges;
create policy "anyone edits people" on people for all to anon, authenticated using (true) with check (true);
create policy "anyone edits edges"  on edges  for all to anon, authenticated using (true) with check (true);
grant insert, update, delete on people, edges to anon, authenticated;

-- Photos are stored once, by content hash; versions only reference them.
create table if not exists photos (hash text primary key, data text not null);
alter table photos enable row level security;
drop policy if exists "view photos" on photos;
create policy "view photos" on photos for select using (true);
grant select on photos to anon, authenticated;

create table if not exists versions (
  id            bigint generated always as identity primary key,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  author        text,
  session       text,               -- hidden: lets one person's quick edits merge into one version
  summary       text,
  people_count  int,
  data          jsonb not null      -- {people:[{id,name,gender,by,bd,kind,sp,ph}], edges:[[t,a,b,status]]}
);
alter table versions enable row level security;
drop policy if exists "view versions" on versions;
create policy "view versions" on versions for select using (true);
revoke all on versions from anon, authenticated;
grant select (id, created_at, updated_at, author, summary, people_count, data) on versions to anon, authenticated;

create or replace function current_snapshot() returns jsonb
  language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'people', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'gender', gender, 'by', birth_year, 'bd', birth_md, 'kind', kind, 'sp', species,
                         'ph', case when photo is null then null else md5(photo) end) order by id) from people), '[]'::jsonb),
    'edges',  coalesce((select jsonb_agg(jsonb_build_array(t, a, b, status) order by t, a, b) from edges), '[]'::jsonb))
$$;

create or replace function save_version(p_summary text, p_author text, p_session text) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; last record; new_id bigint;
begin
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  snap := current_snapshot();
  select id, session, updated_at, summary, data into last from versions order by id desc limit 1;
  if last.id is not null and last.data = snap then return last.id; end if;           -- nothing changed
  if last.id is not null and last.session = p_session and p_session is not null
     and last.updated_at > now() - interval '5 minutes' then                         -- same person, still editing
    update versions set data = snap, updated_at = now(),
      people_count = jsonb_array_length(snap -> 'people'),
      summary = left(case when coalesce(last.summary, '') like '%' || p_summary || '%' then last.summary
                          else concat_ws('; ', nullif(last.summary, ''), p_summary) end, 400)
    where id = last.id;
    return last.id;
  end if;
  insert into versions (author, session, summary, people_count, data)
  values (left(coalesce(nullif(trim(p_author), ''), 'Someone'), 60), p_session, left(p_summary, 400),
          jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;

create or replace function restore_version(v bigint) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; new_id bigint;
begin
  if not is_owner() then raise exception 'Only the owner can restore a version'; end if;
  select data into snap from versions where id = v;
  if snap is null then raise exception 'Version % not found', v; end if;
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  delete from edges where true;
  delete from people where true;
  insert into people (id, name, gender, birth_year, birth_md, kind, species, photo)
    select x ->> 'id', x ->> 'name', x ->> 'gender', (x ->> 'by')::int, x ->> 'bd', x ->> 'kind', x ->> 'sp', ph.data
    from jsonb_array_elements(snap -> 'people') x left join photos ph on ph.hash = x ->> 'ph';
  insert into edges (t, a, b, status)
    select e ->> 0, e ->> 1, e ->> 2, e ->> 3 from jsonb_array_elements(snap -> 'edges') e;
  insert into versions (author, session, summary, people_count, data)
  values ('Owner', 'restore', 'Restored version #' || v, jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;

revoke execute on function current_snapshot(), save_version(text, text, text), restore_version(bigint) from public;
grant execute on function save_version(text, text, text) to anon, authenticated;
grant execute on function restore_version(bigint) to authenticated;

-- Starting point: today's tree becomes version 1.
-- (run once by hand) select save_version('Starting point', 'Owner', 'initial');

-- ===== Locked editing: sign in (Google), ask, owner approves =====
-- Anyone can still VIEW. Only people in `editors` can change the tree or save versions.
alter table edit_requests add column if not exists name text;
alter table editors add column if not exists name text;

drop policy if exists "anyone edits people" on people;
drop policy if exists "anyone edits edges"  on edges;
drop policy if exists "edit people" on people;
drop policy if exists "edit edges"  on edges;
create policy "edit people" on people for all to authenticated using (is_editor()) with check (is_editor());
create policy "edit edges"  on edges  for all to authenticated using (is_editor()) with check (is_editor());
revoke insert, update, delete on people, edges from anon;
grant insert, update, delete on people, edges to authenticated;

create or replace function request_edit_access(note text default null) returns text
  language plpgsql security definer set search_path = public as $$
declare e text := lower(auth.jwt() ->> 'email');
        n text := left(coalesce(auth.jwt() -> 'user_metadata' ->> 'full_name', auth.jwt() -> 'user_metadata' ->> 'name'), 80);
begin
  if coalesce(e, '') = '' then raise exception 'Sign in first'; end if;
  if exists (select 1 from editors where email = e) then return 'already_editor'; end if;
  insert into edit_requests (email, name, note) values (e, n, left(nullif(trim(note), ''), 300))
    on conflict (email) do update set name = excluded.name, note = excluded.note, created_at = now();
  return 'requested';
end $$;

create or replace function approve_request(e text) returns void
  language plpgsql security definer set search_path = public as $$
begin
  if not is_owner() then raise exception 'Only the owner can approve editors'; end if;
  insert into editors (email, name) select lower(trim(e)), (select name from edit_requests where email = lower(trim(e)))
    on conflict do nothing;
  delete from edit_requests where email = lower(trim(e));
end $$;

-- Saving a version is part of editing, so it needs an approved editor too.
create or replace function save_version(p_summary text, p_author text, p_session text) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; last record; new_id bigint;
begin
  if not is_editor() then raise exception 'Only approved editors can change the tree'; end if;
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  snap := current_snapshot();
  select id, session, updated_at, summary, data into last from versions order by id desc limit 1;
  if last.id is not null and last.data = snap then return last.id; end if;           -- nothing changed
  if last.id is not null and last.session = p_session and p_session is not null
     and last.updated_at > now() - interval '5 minutes' then                         -- same person, still editing
    update versions set data = snap, updated_at = now(),
      people_count = jsonb_array_length(snap -> 'people'),
      summary = left(case when coalesce(last.summary, '') like '%' || p_summary || '%' then last.summary
                          else concat_ws('; ', nullif(last.summary, ''), p_summary) end, 400)
    where id = last.id;
    return last.id;
  end if;
  insert into versions (author, session, summary, people_count, data)
  values (left(coalesce(nullif(trim(p_author), ''), 'Someone'), 60), p_session, left(p_summary, 400),
          jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;
revoke execute on function save_version(text, text, text) from public, anon;
grant execute on function save_version(text, text, text) to authenticated;

-- ===== Email the owner when someone asks for edit access =====
-- Sent by the database itself (pg_net -> Resend), so it works even if the visitor closes the page.
-- Needs a Resend API key stored in Vault under the name 'resend_api_key'
-- (Supabase dashboard -> SQL editor:  select vault.create_secret('re_xxx', 'resend_api_key');).
-- Without the key nothing is sent and requests still work as before.
create extension if not exists pg_net with schema extensions;

create or replace function notify_owner_of_request() returns trigger
  language plpgsql security definer set search_path = public, extensions as $$
declare k text; o text[];
begin
  select decrypted_secret into k from vault.decrypted_secrets where name = 'resend_api_key' limit 1;
  select array_agg(email) into o from editors where role = 'owner';
  if k is null or o is null then return new; end if;
  perform net.http_post(
    url     := 'https://api.resend.com/emails',
    headers := jsonb_build_object('Authorization', 'Bearer ' || k, 'Content-Type', 'application/json'),
    body    := jsonb_build_object(
      'from',    'Kutumb <onboarding@resend.dev>',
      'to',      to_jsonb(o),
      'subject', 'Kutumb: ' || new.email || ' wants to edit the family tree',
      'text',    new.email || E' asked for edit access to the family tree.\n\n'
                 || 'Their note: ' || coalesce(new.note, '(no note)') || E'\n\n'
                 || E'To approve or reject, open the tree, sign in and tap 👥 Editors:\n'
                 || 'https://aarushsinghkushwaha0-star.github.io/family-tree/'));
  return new;
exception when others then
  return new;   -- never let a mail problem block the request
end $$;
revoke execute on function notify_owner_of_request() from public, anon, authenticated;

drop trigger if exists edit_request_mail on edit_requests;
create trigger edit_request_mail after insert or update of created_at on edit_requests
  for each row execute function notify_owner_of_request();

-- ===== Profile fields (added later): where someone lives, and a short line about them =====
alter table people add column if not exists place text check (char_length(place) <= 80);
alter table people add column if not exists about text check (char_length(about) <= 160);

create or replace function current_snapshot() returns jsonb
  language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'people', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'gender', gender, 'by', birth_year, 'bd', birth_md, 'kind', kind, 'sp', species,
                         'pl', place, 'ab', about,
                         'ph', case when photo is null then null else md5(photo) end) order by id) from people), '[]'::jsonb),
    'edges',  coalesce((select jsonb_agg(jsonb_build_array(t, a, b, status) order by t, a, b) from edges), '[]'::jsonb))
$$;

create or replace function restore_version(v bigint) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; new_id bigint;
begin
  if not is_owner() then raise exception 'Only the owner can restore a version'; end if;
  select data into snap from versions where id = v;
  if snap is null then raise exception 'Version % not found', v; end if;
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  delete from edges where true;
  delete from people where true;
  insert into people (id, name, gender, birth_year, birth_md, kind, species, place, about, photo)
    select x ->> 'id', x ->> 'name', x ->> 'gender', (x ->> 'by')::int, x ->> 'bd', x ->> 'kind', x ->> 'sp', x ->> 'pl', x ->> 'ab', ph.data
    from jsonb_array_elements(snap -> 'people') x left join photos ph on ph.hash = x ->> 'ph';
  insert into edges (t, a, b, status)
    select e ->> 0, e ->> 1, e ->> 2, e ->> 3 from jsonb_array_elements(snap -> 'edges') e;
  insert into versions (author, session, summary, people_count, data)
  values ('Owner', 'restore', 'Restored version #' || v, jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;
revoke execute on function current_snapshot(), restore_version(bigint) from public;
grant execute on function restore_version(bigint) to authenticated;

-- ===== "Late" marker (added later): shows "Lt." before the name =====
alter table people add column if not exists late boolean;

create or replace function current_snapshot() returns jsonb
  language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'people', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'gender', gender, 'by', birth_year, 'bd', birth_md, 'kind', kind, 'sp', species,
                         'pl', place, 'ab', about, 'lt', late,
                         'ph', case when photo is null then null else md5(photo) end) order by id) from people), '[]'::jsonb),
    'edges',  coalesce((select jsonb_agg(jsonb_build_array(t, a, b, status) order by t, a, b) from edges), '[]'::jsonb))
$$;

create or replace function restore_version(v bigint) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; new_id bigint;
begin
  if not is_owner() then raise exception 'Only the owner can restore a version'; end if;
  select data into snap from versions where id = v;
  if snap is null then raise exception 'Version % not found', v; end if;
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  delete from edges where true;
  delete from people where true;
  insert into people (id, name, gender, birth_year, birth_md, kind, species, place, about, late, photo)
    select x ->> 'id', x ->> 'name', x ->> 'gender', (x ->> 'by')::int, x ->> 'bd', x ->> 'kind', x ->> 'sp', x ->> 'pl', x ->> 'ab', (x ->> 'lt')::boolean, ph.data
    from jsonb_array_elements(snap -> 'people') x left join photos ph on ph.hash = x ->> 'ph';
  insert into edges (t, a, b, status)
    select e ->> 0, e ->> 1, e ->> 2, e ->> 3 from jsonb_array_elements(snap -> 'edges') e;
  insert into versions (author, session, summary, people_count, data)
  values ('Owner', 'restore', 'Restored version #' || v, jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;
revoke execute on function current_snapshot(), restore_version(bigint) from public;
grant execute on function restore_version(bigint) to authenticated;

-- ===== Nicknames (added later): comma-separated, searchable =====
alter table people add column if not exists nick text check (char_length(nick) <= 80);

create or replace function current_snapshot() returns jsonb
  language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'people', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'gender', gender, 'by', birth_year, 'bd', birth_md, 'kind', kind, 'sp', species,
                         'pl', place, 'ab', about, 'lt', late, 'nk', nick,
                         'ph', case when photo is null then null else md5(photo) end) order by id) from people), '[]'::jsonb),
    'edges',  coalesce((select jsonb_agg(jsonb_build_array(t, a, b, status) order by t, a, b) from edges), '[]'::jsonb))
$$;

create or replace function restore_version(v bigint) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; new_id bigint;
begin
  if not is_owner() then raise exception 'Only the owner can restore a version'; end if;
  select data into snap from versions where id = v;
  if snap is null then raise exception 'Version % not found', v; end if;
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  delete from edges where true;
  delete from people where true;
  insert into people (id, name, gender, birth_year, birth_md, kind, species, place, about, late, nick, photo)
    select x ->> 'id', x ->> 'name', x ->> 'gender', (x ->> 'by')::int, x ->> 'bd', x ->> 'kind', x ->> 'sp', x ->> 'pl', x ->> 'ab', (x ->> 'lt')::boolean, x ->> 'nk', ph.data
    from jsonb_array_elements(snap -> 'people') x left join photos ph on ph.hash = x ->> 'ph';
  insert into edges (t, a, b, status)
    select e ->> 0, e ->> 1, e ->> 2, e ->> 3 from jsonb_array_elements(snap -> 'edges') e;
  insert into versions (author, session, summary, people_count, data)
  values ('Owner', 'restore', 'Restored version #' || v, jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;
revoke execute on function current_snapshot(), restore_version(bigint) from public;
grant execute on function restore_version(bigint) to authenticated;

-- ===== Village (added later): ancestral village / gaon, searchable =====
alter table people add column if not exists village text check (char_length(village) <= 80);

create or replace function current_snapshot() returns jsonb
  language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'people', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'gender', gender, 'by', birth_year, 'bd', birth_md, 'kind', kind, 'sp', species,
                         'pl', place, 'ab', about, 'lt', late, 'nk', nick, 'vg', village,
                         'ph', case when photo is null then null else md5(photo) end) order by id) from people), '[]'::jsonb),
    'edges',  coalesce((select jsonb_agg(jsonb_build_array(t, a, b, status) order by t, a, b) from edges), '[]'::jsonb))
$$;

create or replace function restore_version(v bigint) returns bigint
  language plpgsql security definer set search_path = public as $$
declare snap jsonb; new_id bigint;
begin
  if not is_owner() then raise exception 'Only the owner can restore a version'; end if;
  select data into snap from versions where id = v;
  if snap is null then raise exception 'Version % not found', v; end if;
  insert into photos (hash, data) select md5(photo), photo from people where photo is not null on conflict do nothing;
  delete from edges where true;
  delete from people where true;
  insert into people (id, name, gender, birth_year, birth_md, kind, species, place, about, late, nick, village, photo)
    select x ->> 'id', x ->> 'name', x ->> 'gender', (x ->> 'by')::int, x ->> 'bd', x ->> 'kind', x ->> 'sp', x ->> 'pl', x ->> 'ab', (x ->> 'lt')::boolean, x ->> 'nk', x ->> 'vg', ph.data
    from jsonb_array_elements(snap -> 'people') x left join photos ph on ph.hash = x ->> 'ph';
  insert into edges (t, a, b, status)
    select e ->> 0, e ->> 1, e ->> 2, e ->> 3 from jsonb_array_elements(snap -> 'edges') e;
  insert into versions (author, session, summary, people_count, data)
  values ('Owner', 'restore', 'Restored version #' || v, jsonb_array_length(snap -> 'people'), snap)
  returning id into new_id;
  return new_id;
end $$;
revoke execute on function current_snapshot(), restore_version(bigint) from public;
grant execute on function restore_version(bigint) to authenticated;
