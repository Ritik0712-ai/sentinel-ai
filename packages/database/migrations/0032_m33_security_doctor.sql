-- Milestone 3.3: Sentinel Security Doctor (deterministic scored host checks & guided remediation)
-- All tables enforce tenant isolation via FORCE ROW LEVEL SECURITY (core.current_org()).

create table if not exists endpoint.doctor_runs (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  device_id uuid references endpoint.devices(id) on delete set null,
  scope_label text not null default 'All enrolled devices',
  score integer check (score is null or (score between 0 and 100)),
  grade text check (grade is null or grade in ('A', 'B', 'C', 'D', 'F')),
  coverage_pct integer not null default 0 check (coverage_pct between 0 and 100),
  total_checks integer not null default 0,
  verified_checks integer not null default 0,
  passed_count integer not null default 0,
  failed_count integer not null default 0,
  unknown_count integer not null default 0,
  inaccessible_count integer not null default 0,
  unsupported_count integer not null default 0,
  stale_count integer not null default 0,
  limitations jsonb not null default '[]'::jsonb,
  scoring_methodology text not null default 'Score = round((passed / (passed + failed)) * 100). Unknown, inaccessible, unsupported, and stale checks are excluded from the denominator and reported as coverage gaps.',
  ai_explanation text,
  triggered_by text not null,
  created_at timestamptz not null default now()
);

create table if not exists endpoint.doctor_check_results (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  run_id uuid not null references endpoint.doctor_runs(id) on delete cascade,
  device_id uuid references endpoint.devices(id) on delete set null,
  device_name text not null default 'Workspace',
  check_code text not null,
  category text not null check (category in ('ports', 'firewall', 'encryption', 'os_security', 'vulnerabilities', 'processes', 'fim', 'agent_health')),
  title text not null,
  status text not null check (status in ('pass', 'fail', 'unknown', 'inaccessible', 'unsupported', 'stale')),
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  confidence text not null default 'medium' check (confidence in ('low', 'medium', 'high')),
  resolution_state text not null default 'open' check (resolution_state in ('open', 'acknowledged', 'dismissed', 'resolved', 'recurring')),
  dismissal_reason text,
  evidence jsonb not null default '{}'::jsonb,
  explanation text not null,
  recommended_remediation text not null,
  remediation_steps jsonb not null default '[]'::jsonb,
  expected_effect text not null,
  potential_consequences text not null,
  verification_instructions text not null,
  observed_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_doctor_runs_org_created on endpoint.doctor_runs (organisation_id, created_at desc);
create index if not exists idx_doctor_checks_run on endpoint.doctor_check_results (organisation_id, run_id);
create index if not exists idx_doctor_checks_code on endpoint.doctor_check_results (organisation_id, device_id, check_code, observed_at desc);

alter table endpoint.doctor_runs enable row level security;
alter table endpoint.doctor_runs force row level security;
drop policy if exists doctor_runs_tenant on endpoint.doctor_runs;
create policy doctor_runs_tenant on endpoint.doctor_runs
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table endpoint.doctor_check_results enable row level security;
alter table endpoint.doctor_check_results force row level security;
drop policy if exists doctor_check_results_tenant on endpoint.doctor_check_results;
create policy doctor_check_results_tenant on endpoint.doctor_check_results
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on endpoint.doctor_runs, endpoint.doctor_check_results to sentinel_app;
