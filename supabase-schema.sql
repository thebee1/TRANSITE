-- WestPort Transit — schéma principal
-- Exécuter dans Supabase > SQL Editor avant supabase-messaging-migration.sql.

create table if not exists public.erp_workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(btrim(name)) between 1 and 120),
  company_email text not null default '',
  payload jsonb not null default '{}'::jsonb
    check (jsonb_typeof(payload) = 'object'),
  updated_at timestamptz not null default now()
);

create table if not exists public.erp_memberships (
  user_id uuid primary key references auth.users(id) on delete cascade,
  workspace_id uuid not null references public.erp_workspaces(id) on delete cascade,
  role text not null check (role in ('admin', 'member')),
  created_at timestamptz not null default now(),
  unique (workspace_id, user_id)
);

create index if not exists erp_memberships_workspace_id_idx
  on public.erp_memberships(workspace_id);

create or replace function public.is_erp_workspace_member(p_workspace_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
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
set search_path = pg_catalog, public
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

drop policy if exists erp_workspaces_member_read on public.erp_workspaces;
create policy erp_workspaces_member_read
  on public.erp_workspaces for select to authenticated
  using (public.is_erp_workspace_member(id));

drop policy if exists erp_workspaces_member_update on public.erp_workspaces;
create policy erp_workspaces_member_update
  on public.erp_workspaces for update to authenticated
  using (public.is_erp_workspace_member(id))
  with check (public.is_erp_workspace_member(id));

drop policy if exists erp_memberships_self_read on public.erp_memberships;
create policy erp_memberships_self_read
  on public.erp_memberships for select to authenticated
  using (user_id = auth.uid());

revoke all on public.erp_workspaces from anon, authenticated;
grant select on public.erp_workspaces to authenticated;
grant update (payload, updated_at) on public.erp_workspaces to authenticated;

revoke all on public.erp_memberships from anon, authenticated;
grant select on public.erp_memberships to authenticated;

create or replace function public.get_erp_members()
returns table (
  member_id uuid,
  email text,
  role text,
  created_at timestamptz
)
language plpgsql
security definer
set search_path = pg_catalog, public, auth
as $$
declare
  v_workspace_id uuid;
begin
  select m.workspace_id into v_workspace_id
  from public.erp_memberships m
  where m.user_id = auth.uid()
    and m.role = 'admin';

  if v_workspace_id is null then
    raise exception 'Accès réservé à l’admin de l’entreprise.';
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
set search_path = pg_catalog, public, auth
as $$
declare
  v_workspace_id uuid;
  v_email text := lower(btrim(coalesce(p_email, '')));
begin
  select m.workspace_id into v_workspace_id
  from public.erp_memberships m
  where m.user_id = auth.uid()
    and m.role = 'admin';

  if v_workspace_id is null then
    raise exception 'Accès réservé à l’admin de l’entreprise.';
  end if;

  if char_length(v_email) > 254
     or v_email !~ '^[^@[:space:]]+@[^@[:space:]]+[.][^@[:space:]]+$' then
    raise exception 'Adresse e-mail d’entreprise invalide.';
  end if;

  update public.erp_workspaces
  set company_email = v_email,
      updated_at = now()
  where id = v_workspace_id;
end;
$$;

revoke all on function public.get_erp_members() from public, anon;
revoke all on function public.update_erp_company_email(text) from public, anon;
grant execute on function public.get_erp_members() to authenticated;
grant execute on function public.update_erp_company_email(text) to authenticated;
