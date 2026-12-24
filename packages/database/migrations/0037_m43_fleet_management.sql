-- Milestone 4.3: Multi-Device Fleet Management (groups, policies, scoped access grants)
-- Zero arbitrary remote command execution; all tables enforce FORCE ROW LEVEL SECURITY.

create table if not exists endpoint.device_groups (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  name text not null,
  description text,
  monitoring_interval_sec integer not null default 60 check (monitoring_interval_sec between 30 and 3600),
  offline_threshold_minutes integer not null default 15 check (offline_threshold_minutes between 5 and 1440),
  notify_min_severity text not null default 'medium' check (notify_min_severity in ('low', 'medium', 'high', 'critical')),
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organisation_id, name)
);

create table if not exists endpoint.device_group_members (
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  group_id uuid not null references endpoint.device_groups(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  added_at timestamptz not null default now(),
  primary key (group_id, device_id)
);

create table if not exists endpoint.device_access_grants (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  user_id text not null,
  permission text not null default 'read' check (permission in ('read', 'triage')),
  granted_by text not null,
  created_at timestamptz not null default now(),
  unique (organisation_id, device_id, user_id)
);

alter table endpoint.device_groups enable row level security;
alter table endpoint.device_groups force row level security;
drop policy if exists device_groups_tenant on endpoint.device_groups;
create policy device_groups_tenant on endpoint.device_groups
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table endpoint.device_group_members enable row level security;
alter table endpoint.device_group_members force row level security;
drop policy if exists device_group_members_tenant on endpoint.device_group_members;
create policy device_group_members_tenant on endpoint.device_group_members
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table endpoint.device_access_grants enable row level security;
alter table endpoint.device_access_grants force row level security;
drop policy if exists device_access_grants_tenant on endpoint.device_access_grants;
create policy device_access_grants_tenant on endpoint.device_access_grants
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on endpoint.device_groups, endpoint.device_group_members, endpoint.device_access_grants to sentinel_app;
