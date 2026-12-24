-- Milestone 4.1: Container Security (image vulnerabilities, SBOM, config assessment)
-- Never stores raw container environment variable values or secrets; no Docker socket access in API.

create table if not exists security.container_scans (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  image_ref text not null,
  container_name text,
  scanner_used text not null default 'config_only',
  trivy_available boolean not null default false,
  privileged boolean not null default false,
  runs_as_root boolean not null default false,
  host_network boolean not null default false,
  docker_sock_mounted boolean not null default false,
  sbom_count integer not null default 0,
  findings_count integer not null default 0,
  exposed_ports jsonb not null default '[]'::jsonb,
  env_key_names jsonb not null default '[]'::jsonb,
  triggered_by text not null,
  created_at timestamptz not null default now()
);

create table if not exists security.container_findings (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  scan_id uuid not null references security.container_scans(id) on delete cascade,
  image_ref text not null,
  category text not null check (category in ('config', 'vulnerability', 'exposure', 'secret_risk')),
  check_code text not null,
  title text not null,
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  status text not null default 'open' check (status in ('open', 'acknowledged', 'resolved', 'accepted_risk')),
  evidence text,
  remediation text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_container_scans_org on security.container_scans (organisation_id, created_at desc);
create index if not exists idx_container_findings_org on security.container_findings (organisation_id, status, severity);

alter table security.container_scans enable row level security;
alter table security.container_scans force row level security;
drop policy if exists container_scans_tenant on security.container_scans;
create policy container_scans_tenant on security.container_scans
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table security.container_findings enable row level security;
alter table security.container_findings force row level security;
drop policy if exists container_findings_tenant on security.container_findings;
create policy container_findings_tenant on security.container_findings
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on security.container_scans, security.container_findings to sentinel_app;
