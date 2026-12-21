-- Sentinel AI 3.0: Custom Rule Studio, Suppressions, Triage Checklists,
-- Kill-Chain Correlation, Outbound Webhook Alert Channels, and Compliance Readiness.

create table if not exists incidents.custom_rules (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  application_id uuid,
  name text not null,
  description text,
  enabled boolean not null default true,
  rule_kind text not null default 'threshold' check (rule_kind in ('threshold', 'attribute_match', 'sequence')),
  event_type text not null,
  sequence_event_type text,
  threshold_count integer not null default 3 check (threshold_count between 1 and 10000),
  window_minutes integer not null default 15 check (window_minutes between 1 and 1440),
  attribute_key text,
  attribute_value text,
  severity text not null default 'medium' check (severity in ('low', 'medium', 'high', 'critical')),
  owasp_api_ref text,
  mitre_attack_ref text,
  version integer not null default 1,
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists incidents.suppression_windows (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  rule_id text not null,
  application_id uuid,
  actor_id text,
  reason text not null,
  expires_at timestamptz not null,
  created_by text not null,
  created_at timestamptz not null default now()
);

alter table incidents.incidents
  add column if not exists false_positive boolean not null default false,
  add column if not exists false_positive_reason text,
  add column if not exists kill_chain_stage text,
  add column if not exists triage_checklist jsonb not null default '[]'::jsonb;

create table if not exists operations.webhook_channels (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  name text not null,
  channel_type text not null check (channel_type in ('slack', 'discord', 'teams', 'generic')),
  webhook_url text not null,
  min_severity text not null default 'high' check (min_severity in ('low', 'medium', 'high', 'critical')),
  signing_secret_hash text,
  enabled boolean not null default true,
  last_sent_at timestamptz,
  last_status text,
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists custom_rules_org_idx on incidents.custom_rules (organisation_id, enabled);
create index if not exists suppression_windows_org_idx on incidents.suppression_windows (organisation_id, rule_id, expires_at);
create index if not exists webhook_channels_org_idx on operations.webhook_channels (organisation_id, enabled);

alter table incidents.custom_rules enable row level security;
alter table incidents.custom_rules force row level security;
alter table incidents.suppression_windows enable row level security;
alter table incidents.suppression_windows force row level security;
alter table operations.webhook_channels enable row level security;
alter table operations.webhook_channels force row level security;

drop policy if exists custom_rules_tenant on incidents.custom_rules;
create policy custom_rules_tenant on incidents.custom_rules
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists suppression_windows_tenant on incidents.suppression_windows;
create policy suppression_windows_tenant on incidents.suppression_windows
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists webhook_channels_tenant on operations.webhook_channels;
create policy webhook_channels_tenant on operations.webhook_channels
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on incidents.custom_rules, incidents.suppression_windows, operations.webhook_channels to sentinel_app;
