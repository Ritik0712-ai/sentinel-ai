-- Milestone 3.5: GitHub & Software Supply Chain Security
-- Lockfile SBOM scan history/diffs and human-approved remediation PR proposals.

create table if not exists security.repository_scans (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  repository_id uuid not null references security.repositories(id) on delete cascade,
  scan_source text not null check (scan_source in ('lockfile', 'osv', 'cyclonedx', 'gitleaks', 'semgrep', 'github_actions')),
  lockfile_name text,
  commit_sha text,
  components_count integer not null default 0,
  total_findings integer not null default 0,
  new_findings_count integer not null default 0,
  existing_findings_count integer not null default 0,
  resolved_findings_count integer not null default 0,
  finding_fingerprints jsonb not null default '[]'::jsonb,
  diff_summary jsonb not null default '{}'::jsonb,
  triggered_by text not null,
  created_at timestamptz not null default now()
);

create table if not exists security.remediation_pr_proposals (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  repository_id uuid not null references security.repositories(id) on delete cascade,
  finding_id uuid references security.vulnerability_findings(id) on delete set null,
  title text not null,
  branch_name text not null,
  target_branch text not null default 'main',
  package_name text not null,
  from_version text not null,
  to_version text not null,
  patch_preview text not null,
  authorization_attested boolean not null default true,
  auto_merge_allowed boolean not null default false check (auto_merge_allowed = false),
  status text not null default 'pending_approval' check (status in ('pending_approval', 'approved_ready', 'rejected')),
  proposer_id text not null,
  approver_id text,
  decision_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_repo_scans_repo_created on security.repository_scans (organisation_id, repository_id, created_at desc);
create index if not exists idx_rem_pr_org_status on security.remediation_pr_proposals (organisation_id, status, created_at desc);

alter table security.repository_scans enable row level security;
alter table security.repository_scans force row level security;
drop policy if exists repo_scans_tenant on security.repository_scans;
create policy repo_scans_tenant on security.repository_scans
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

alter table security.remediation_pr_proposals enable row level security;
alter table security.remediation_pr_proposals force row level security;
drop policy if exists rem_pr_tenant on security.remediation_pr_proposals;
create policy rem_pr_tenant on security.remediation_pr_proposals
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on security.repository_scans, security.remediation_pr_proposals to sentinel_app;
