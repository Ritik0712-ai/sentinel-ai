-- Sentinel AI 3.0 (R3.2-R3.8): Unified Local-First Endpoint Security Schema
-- Separate device identities & credentials from application SDK credentials.
-- All tables enforce tenant isolation via FORCE ROW LEVEL SECURITY (core.current_org()).

create schema if not exists endpoint;
grant usage on schema endpoint to sentinel_app;

create table if not exists endpoint.devices (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  hostname text not null,
  display_name text not null,
  os_family text not null check (os_family in ('macos', 'linux', 'windows')),
  os_version text,
  kernel_version text,
  architecture text,
  hardware_model text,
  agent_version text,
  status text not null default 'active' check (status in ('active', 'paused', 'offline', 'revoked')),
  ownership_attested boolean not null default true,
  capabilities jsonb not null default '{}'::jsonb,
  blind_spots jsonb not null default '[]'::jsonb,
  last_heartbeat_at timestamptz,
  enrolled_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organisation_id, hostname)
);

-- Separate device credentials: ingestion-only, bound strictly to one device_id
create table if not exists endpoint.device_credentials (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  key_prefix text not null,
  key_digest text not null unique,
  capabilities text[] not null default array['device:ingest']::text[],
  status text not null default 'active' check (status in ('active', 'revoked')),
  expires_at timestamptz,
  revoked_at timestamptz,
  created_by text not null,
  created_at timestamptz not null default now()
);

create table if not exists endpoint.events (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  external_event_id text not null,
  schema_version text not null default '1.0',
  occurred_at timestamptz not null,
  received_at timestamptz not null default now(),
  event_type text not null,
  severity text not null default 'info' check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  summary text not null,
  payload jsonb not null default '{}'::jsonb,
  unique (device_id, external_event_id)
);

create table if not exists endpoint.port_baselines (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  protocol text not null check (protocol in ('tcp', 'udp')),
  port integer not null check (port between 1 and 65535),
  process_name text,
  bind_scope text not null default 'loopback' check (bind_scope in ('loopback', 'specific_interface', 'all_interfaces')),
  approved boolean not null default true,
  notes text,
  created_by text not null,
  created_at timestamptz not null default now(),
  unique (device_id, protocol, port)
);

create table if not exists endpoint.fim_baselines (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  file_path text not null,
  sha256_hash text not null,
  file_mode text,
  approved_by text not null,
  approved_at timestamptz not null default now(),
  unique (device_id, file_path)
);

create table if not exists endpoint.software_inventory (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  package_name text not null,
  installed_version text not null,
  ecosystem text not null default 'Homebrew',
  last_seen_at timestamptz not null default now(),
  unique (device_id, ecosystem, package_name)
);

create table if not exists endpoint.os_findings (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  category text not null check (category in ('config', 'vulnerability', 'port', 'process', 'fim', 'availability')),
  check_code text not null,
  advisory_id text,
  title text not null,
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  confidence text not null default 'medium' check (confidence in ('low', 'medium', 'high')),
  status text not null default 'open' check (status in ('open', 'acknowledged', 'resolved', 'false_positive')),
  evidence jsonb not null default '{}'::jsonb,
  remediation text,
  mitre_attack_ref text,
  feed_updated_at timestamptz,
  first_detected_at timestamptz not null default now(),
  last_observed_at timestamptz not null default now(),
  unique (device_id, category, check_code)
);

create table if not exists endpoint.response_proposals (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid not null references endpoint.devices(id) on delete cascade,
  finding_id uuid references endpoint.os_findings(id) on delete set null,
  action text not null check (action in (
    'review_service', 'review_process', 'review_firewall', 'update_package',
    'review_file', 'restore_baseline', 'lab_stop_test_process', 'lab_quarantine_test_file'
  )),
  target_ref text not null,
  dry_run_preview text not null,
  execution_mode text not null default 'recommendation_only' check (execution_mode in ('recommendation_only', 'synthetic_lab')),
  status text not null default 'pending_approval' check (status in ('pending_approval', 'approved', 'rejected', 'executed', 'rolled_back', 'recommendation_only')),
  proposer_kind text not null default 'human' check (proposer_kind in ('human', 'ai')),
  proposer_id text not null,
  approver_id text,
  rollback_note text,
  expires_at timestamptz not null default (now() + interval '15 minutes'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists ep_events_device_time_idx on endpoint.events (organisation_id, device_id, occurred_at desc);
create index if not exists ep_findings_org_status_idx on endpoint.os_findings (organisation_id, status, severity);
create index if not exists ep_devices_org_idx on endpoint.devices (organisation_id, status);

alter table endpoint.devices enable row level security; alter table endpoint.devices force row level security;
alter table endpoint.device_credentials enable row level security; alter table endpoint.device_credentials force row level security;
alter table endpoint.events enable row level security; alter table endpoint.events force row level security;
alter table endpoint.port_baselines enable row level security; alter table endpoint.port_baselines force row level security;
alter table endpoint.fim_baselines enable row level security; alter table endpoint.fim_baselines force row level security;
alter table endpoint.software_inventory enable row level security; alter table endpoint.software_inventory force row level security;
alter table endpoint.os_findings enable row level security; alter table endpoint.os_findings force row level security;
alter table endpoint.response_proposals enable row level security; alter table endpoint.response_proposals force row level security;

drop policy if exists ep_devices_tenant on endpoint.devices;
create policy ep_devices_tenant on endpoint.devices
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists ep_creds_tenant on endpoint.device_credentials;
create policy ep_creds_tenant on endpoint.device_credentials
  using (
    organisation_id = core.current_org()
    or key_digest = nullif(current_setting('app.device_credential_digest', true), '')
  )
  with check (organisation_id = core.current_org());

drop policy if exists ep_events_tenant on endpoint.events;
create policy ep_events_tenant on endpoint.events
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists ep_ports_tenant on endpoint.port_baselines;
create policy ep_ports_tenant on endpoint.port_baselines
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists ep_fim_tenant on endpoint.fim_baselines;
create policy ep_fim_tenant on endpoint.fim_baselines
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists ep_sw_tenant on endpoint.software_inventory;
create policy ep_sw_tenant on endpoint.software_inventory
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists ep_findings_tenant on endpoint.os_findings;
create policy ep_findings_tenant on endpoint.os_findings
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists ep_resp_tenant on endpoint.response_proposals;
create policy ep_resp_tenant on endpoint.response_proposals
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on
  endpoint.devices, endpoint.device_credentials, endpoint.events,
  endpoint.port_baselines, endpoint.fim_baselines, endpoint.software_inventory,
  endpoint.os_findings, endpoint.response_proposals
to sentinel_app;
