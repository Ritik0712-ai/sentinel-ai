-- Milestone 4.0: Cloud Security Posture Management (AWS & Azure read-only metadata)
-- All tables enforce tenant isolation via FORCE ROW LEVEL SECURITY (core.current_org()).

create table if not exists security.cloud_accounts (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  provider text not null check (provider in ('aws', 'azure')),
  account_identifier text not null,
  display_name text not null,
  default_region text not null default 'us-east-1',
  ownership_attested boolean not null default true,
  read_only_attested boolean not null default true,
  last_assessment_at timestamptz,
  last_score integer check (last_score is null or (last_score between 0 and 100)),
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organisation_id, provider, account_identifier)
);

create table if not exists security.cloud_assessments (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  account_id uuid not null references security.cloud_accounts(id) on delete cascade,
  provider text not null check (provider in ('aws', 'azure')),
  score integer check (score is null or (score between 0 and 100)),
  total_checks integer not null default 0,
  failed_checks integer not null default 0,
  drift_added_count integer not null default 0,
  drift_resolved_count integer not null default 0,
  snapshot_hash text not null,
  finding_keys jsonb not null default '[]'::jsonb,
  api_calls_estimated integer not null default 0,
  triggered_by text not null,
  created_at timestamptz not null default now()
);

create table if not exists security.cloud_findings (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  account_id uuid not null references security.cloud_accounts(id) on delete cascade,
  assessment_id uuid references security.cloud_assessments(id) on delete set null,
  provider text not null check (provider in ('aws', 'azure')),
  check_code text not null,
  resource_id text not null,
  resource_type text not null,
  title text not null,
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  status text not null default 'open' check (status in ('open', 'acknowledged', 'resolved', 'accepted_risk')),
  evidence text,
  remediation text not null,
  is_drift boolean not null default false,
  first_detected_at timestamptz not null default now(),
  last_observed_at timestamptz not null default now(),
  unique (organisation_id, account_id, check_code, resource_id)
);

create index if not exists idx_cloud_findings_org_status on security.cloud_findings (organisation_id, status, severity);
create index if not exists idx_cloud_assessments_acct on security.cloud_assessments (organisation_id, account_id, created_at desc);

alter table security.cloud_accounts enable row level security;
alter table security.cloud_accounts force row level security;
drop policy if exists cloud_accounts_tenant on security.cloud_accounts;
create policy cloud_accounts_tenant on security.cloud_accounts
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table security.cloud_assessments enable row level security;
alter table security.cloud_assessments force row level security;
drop policy if exists cloud_assessments_tenant on security.cloud_assessments;
create policy cloud_assessments_tenant on security.cloud_assessments
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table security.cloud_findings enable row level security;
alter table security.cloud_findings force row level security;
drop policy if exists cloud_findings_tenant on security.cloud_findings;
create policy cloud_findings_tenant on security.cloud_findings
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on security.cloud_accounts, security.cloud_assessments, security.cloud_findings to sentinel_app;
