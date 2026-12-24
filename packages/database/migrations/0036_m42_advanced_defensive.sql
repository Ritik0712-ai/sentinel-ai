-- Milestone 4.2: Advanced Endpoint & Network Security (optional defensive adapters)
-- Normalized metadata-only ingestion for osquery, native_auth, sysmon, yara, clamav, suricata.
-- Zero private file uploads, zero raw packet payloads, zero keylogging.

create table if not exists endpoint.scanner_health (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  source text not null check (source in ('osquery', 'native_auth', 'sysmon', 'yara', 'clamav', 'suricata')),
  status text not null default 'healthy' check (status in ('healthy', 'degraded', 'unavailable', 'stale')),
  signature_updated_at timestamptz,
  signature_freshness text not null default 'unknown' check (signature_freshness in ('fresh', 'stale', 'not_applicable', 'unknown')),
  events_ingested integer not null default 0,
  last_ingested_at timestamptz not null default now(),
  notes text,
  unique (organisation_id, source)
);

create table if not exists endpoint.defensive_events (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  source text not null check (source in ('osquery', 'native_auth', 'sysmon', 'yara', 'clamav', 'suricata')),
  host_label text not null,
  event_code text not null,
  title text not null,
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  confidence text not null default 'medium' check (confidence in ('low', 'medium', 'high')),
  mitre_attack_ref text,
  metadata jsonb not null default '{}'::jsonb,
  occurred_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table if not exists incidents.cross_source_correlations (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  host_label text not null,
  title text not null,
  sources jsonb not null default '[]'::jsonb,
  mitre_refs jsonb not null default '[]'::jsonb,
  timeline jsonb not null default '[]'::jsonb,
  severity text not null check (severity in ('low', 'medium', 'high', 'critical')),
  confidence text not null default 'medium' check (confidence in ('low', 'medium', 'high')),
  suppressed boolean not null default false,
  suppression_reason text,
  event_count integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_def_events_org_host on endpoint.defensive_events (organisation_id, host_label, occurred_at desc);
create index if not exists idx_cross_corr_org on incidents.cross_source_correlations (organisation_id, suppressed, created_at desc);

alter table endpoint.scanner_health enable row level security;
alter table endpoint.scanner_health force row level security;
drop policy if exists scanner_health_tenant on endpoint.scanner_health;
create policy scanner_health_tenant on endpoint.scanner_health
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table endpoint.defensive_events enable row level security;
alter table endpoint.defensive_events force row level security;
drop policy if exists def_events_tenant on endpoint.defensive_events;
create policy def_events_tenant on endpoint.defensive_events
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table incidents.cross_source_correlations enable row level security;
alter table incidents.cross_source_correlations force row level security;
drop policy if exists cross_corr_tenant on incidents.cross_source_correlations;
create policy cross_corr_tenant on incidents.cross_source_correlations
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on endpoint.scanner_health, endpoint.defensive_events, incidents.cross_source_correlations to sentinel_app;
