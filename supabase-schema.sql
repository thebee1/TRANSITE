-- WestPort Transit - schema principal
-- Executer ce fichier dans SQL Editor d'un nouveau projet Supabase.

begin;

create extension if not exists pgcrypto;

create table if not exists public.erp_workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null
    check (char_length(btrim(name)) between 1 and 120),
  company_email text not null default ''
    check (
      company_email = ''
      or company_email ~* '^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$'
    ),
  logo_url text not null default ''
    check (
      logo_url = ''
      or logo_url ~* '^data:image/(png|jpeg|webp);base64,'
      or logo_url ~* '^https?://'
    ),
  payload jsonb not null default '{}'::jsonb
    check (jsonb_typeof(payload) = 'object'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.erp_workspaces
  add column if not exists logo_url text not null default '';

alter table public.erp_workspaces
  drop constraint if exists erp_workspaces_logo_url_check;

alter table public.erp_workspaces
  add constraint erp_workspaces_logo_url_check
  check (
    logo_url = ''
    or logo_url ~* '^data:image/(png|jpeg|webp);base64,'
    or logo_url ~* '^https?://'
  );

create table if not exists public.erp_memberships (
  user_id uuid primary key references auth.users(id) on delete cascade,
  workspace_id uuid not null
    references public.erp_workspaces(id) on delete cascade,
  role text not null check (role in ('admin', 'member')),
  created_at timestamptz not null default now(),
  unique (workspace_id, user_id)
);

create index if not exists erp_memberships_workspace_idx
  on public.erp_memberships (workspace_id);

create or replace function public.set_erp_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = pg_catalog.now();
  return new;
end;
$$;

drop trigger if exists erp_workspaces_set_updated_at on public.erp_workspaces;
create trigger erp_workspaces_set_updated_at
before update on public.erp_workspaces
for each row execute function public.set_erp_updated_at();

create or replace function public.is_erp_workspace_member(p_workspace_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.erp_memberships m
    where m.workspace_id = p_workspace_id
      and m.user_id = auth.uid()
  );
$$;

create or replace function public.is_erp_workspace_admin(p_workspace_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.erp_memberships m
    where m.workspace_id = p_workspace_id
      and m.user_id = auth.uid()
      and m.role = 'admin'
  );
$$;

revoke all on function public.is_erp_workspace_member(uuid) from public, anon;
revoke all on function public.is_erp_workspace_admin(uuid) from public, anon;
grant execute on function public.is_erp_workspace_member(uuid) to authenticated;
grant execute on function public.is_erp_workspace_admin(uuid) to authenticated;

alter table public.erp_workspaces enable row level security;
alter table public.erp_memberships enable row level security;

drop policy if exists members_read_own_workspace on public.erp_workspaces;
drop policy if exists members_update_own_workspace on public.erp_workspaces;

do $$
begin
  if to_regclass('public.erp_members') is not null then
    execute 'drop policy if exists members_read_own_members on public.erp_members';
  end if;
end;
$$;

drop policy if exists erp_workspaces_read_member on public.erp_workspaces;
create policy erp_workspaces_read_member
  on public.erp_workspaces
  for select
  to authenticated
  using (public.is_erp_workspace_member(id));

drop policy if exists erp_workspaces_update_member on public.erp_workspaces;
create policy erp_workspaces_update_member
  on public.erp_workspaces
  for update
  to authenticated
  using (public.is_erp_workspace_member(id))
  with check (public.is_erp_workspace_member(id));

drop policy if exists erp_memberships_read_self on public.erp_memberships;
create policy erp_memberships_read_self
  on public.erp_memberships
  for select
  to authenticated
  using (user_id = auth.uid());

revoke all on public.erp_workspaces from anon, authenticated;
grant select on public.erp_workspaces to authenticated;
grant update (payload, updated_at) on public.erp_workspaces to authenticated;
grant select, update on public.erp_workspaces to service_role;

revoke all on public.erp_memberships from anon, authenticated;
grant select on public.erp_memberships to authenticated;
grant select, insert on public.erp_memberships to service_role;

create or replace function public.get_erp_members()
returns table (
  member_id uuid,
  email text,
  role text,
  created_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_workspace_id uuid;
begin
  select m.workspace_id
    into v_workspace_id
  from public.erp_memberships m
  where m.user_id = auth.uid()
    and m.role = 'admin';

  if v_workspace_id is null then
    raise exception 'Acces reserve a l''admin de l''entreprise.'
      using errcode = '42501';
  end if;

  return query
    select m.user_id, u.email::text, m.role, m.created_at
    from public.erp_memberships m
    join auth.users u on u.id = m.user_id
    where m.workspace_id = v_workspace_id
    order by m.created_at, u.email;
end;
$$;

create or replace function public.update_erp_company_email(p_email text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_workspace_id uuid;
  v_email text := lower(btrim(coalesce(p_email, '')));
begin
  select m.workspace_id
    into v_workspace_id
  from public.erp_memberships m
  where m.user_id = auth.uid()
    and m.role = 'admin';

  if v_workspace_id is null then
    raise exception 'Acces reserve a l''admin de l''entreprise.'
      using errcode = '42501';
  end if;

  if v_email <> ''
     and (
       char_length(v_email) > 254
       or v_email !~ '^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$'
     ) then
    raise exception 'Adresse e-mail d''entreprise invalide.'
      using errcode = '22023';
  end if;

  update public.erp_workspaces
  set company_email = v_email
  where id = v_workspace_id;
end;
$$;

create or replace function public.create_erp_workspace(
  p_user_id uuid,
  p_name text,
  p_company_email text,
  p_logo_url text
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_workspace_id uuid;
  v_name text := btrim(coalesce(p_name, ''));
  v_email text := lower(btrim(coalesce(p_company_email, '')));
  v_logo_url text := coalesce(p_logo_url, '');
begin
  if p_user_id is null or char_length(v_name) not between 1 and 120 then
    raise exception 'Nom d''entreprise ou compte admin invalide.'
      using errcode = '22023';
  end if;

  if v_email <> ''
     and (
       char_length(v_email) > 254
       or v_email !~ '^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$'
     ) then
    raise exception 'Adresse e-mail d''entreprise invalide.'
      using errcode = '22023';
  end if;

  if char_length(v_logo_url) > 1000000
     or (
       v_logo_url <> ''
       and v_logo_url !~* '^data:image/(png|jpeg|webp);base64,'
       and v_logo_url !~* '^https?://'
     ) then
    raise exception 'Logo d''entreprise invalide.'
      using errcode = '22023';
  end if;

  if not exists (
    select 1
    from auth.users u
    where u.id = p_user_id
  ) then
    raise exception 'Compte admin introuvable.'
      using errcode = '22023';
  end if;

  if exists (
    select 1
    from public.erp_memberships m
    where m.user_id = p_user_id
  ) then
    raise exception 'Ce compte est deja associe a une entreprise.'
      using errcode = '23505';
  end if;

  insert into public.erp_workspaces (name, company_email, logo_url)
  values (v_name, v_email, v_logo_url)
  returning id into v_workspace_id;

  insert into public.erp_memberships (user_id, workspace_id, role)
  values (p_user_id, v_workspace_id, 'admin');

  return v_workspace_id;
end;
$$;

create or replace function public.create_erp_workspace(
  p_user_id uuid,
  p_name text,
  p_company_email text
)
returns uuid
language sql
security definer
set search_path = ''
as $$
  select public.create_erp_workspace(p_user_id, p_name, p_company_email, '');
$$;

revoke all on function public.get_erp_members() from public, anon;
revoke all on function public.update_erp_company_email(text) from public, anon;
revoke all on function public.create_erp_workspace(uuid, text, text)
  from public, anon, authenticated;
revoke all on function public.create_erp_workspace(uuid, text, text, text)
  from public, anon, authenticated;

grant execute on function public.get_erp_members() to authenticated;
grant execute on function public.update_erp_company_email(text) to authenticated;
grant execute on function public.create_erp_workspace(uuid, text, text)
  to service_role;
grant execute on function public.create_erp_workspace(uuid, text, text, text)
  to service_role;

commit;
