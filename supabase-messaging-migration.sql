-- WestPort Transit - messagerie realtime
-- Executer apres supabase-schema.sql dans le meme projet Supabase.

begin;

create table if not exists public.erp_messages (
  id text primary key
    check (char_length(btrim(id)) between 1 and 80),
  workspace_id uuid not null
    references public.erp_workspaces(id) on delete cascade,
  author text not null
    check (char_length(btrim(author)) between 1 and 254),
  content text not null
    check (char_length(content) between 1 and 4000),
  link text not null default ''
    check (char_length(link) <= 120),
  ts bigint not null check (ts >= 0),
  created_at timestamptz not null default now()
);

create index if not exists erp_messages_workspace_ts_idx
  on public.erp_messages (workspace_id, ts);

alter table public.erp_messages enable row level security;

drop policy if exists members_read_own_messages on public.erp_messages;
drop policy if exists members_insert_own_messages on public.erp_messages;

drop policy if exists erp_messages_read_member on public.erp_messages;
create policy erp_messages_read_member
  on public.erp_messages
  for select
  to authenticated
  using (public.is_erp_workspace_member(workspace_id));

drop policy if exists erp_messages_insert_member on public.erp_messages;
create policy erp_messages_insert_member
  on public.erp_messages
  for insert
  to authenticated
  with check (
    public.is_erp_workspace_member(workspace_id)
    and author = coalesce(auth.jwt() ->> 'email', 'Utilisateur')
  );

revoke all on public.erp_messages from anon, authenticated;
grant select, insert on public.erp_messages to authenticated;
grant select, insert on public.erp_messages to service_role;

do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'erp_workspaces'
  ) then
    alter publication supabase_realtime add table public.erp_workspaces;
  end if;

  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'erp_messages'
  ) then
    alter publication supabase_realtime add table public.erp_messages;
  end if;
end;
$$;

commit;
