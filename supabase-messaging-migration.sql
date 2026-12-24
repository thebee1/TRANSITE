-- WestPort Transit — messagerie temps réel
-- Exécuter après supabase-schema.sql.

create table if not exists public.erp_messages (
  id text primary key,
  workspace_id uuid not null references public.erp_workspaces(id) on delete cascade,
  author text not null,
  content text not null check (char_length(content) between 1 and 4000),
  link text not null default '',
  ts bigint not null check (ts >= 0),
  created_at timestamptz not null default now()
);

create index if not exists erp_messages_workspace_ts_idx
  on public.erp_messages(workspace_id, ts);

alter table public.erp_messages enable row level security;

drop policy if exists erp_messages_member_read on public.erp_messages;
create policy erp_messages_member_read
  on public.erp_messages for select to authenticated
  using (public.is_erp_workspace_member(workspace_id));

drop policy if exists erp_messages_member_insert on public.erp_messages;
create policy erp_messages_member_insert
  on public.erp_messages for insert to authenticated
  with check (
    public.is_erp_workspace_member(workspace_id)
    and author = coalesce(auth.jwt() ->> 'email', 'Utilisateur')
  );

revoke all on public.erp_messages from anon, authenticated;
grant select, insert on public.erp_messages to authenticated;

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'erp_workspaces'
  ) then
    alter publication supabase_realtime add table public.erp_workspaces;
  end if;

  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'erp_messages'
  ) then
    alter publication supabase_realtime add table public.erp_messages;
  end if;
end;
$$;
