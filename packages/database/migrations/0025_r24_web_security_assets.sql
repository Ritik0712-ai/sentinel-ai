-- R2.4: Website Security Auditing & Central Asset Inventory
-- Requires explicit ownership verification before any external HTTP/TLS assessment.
-- All tables enforce tenant isolation with FORCE ROW LEVEL SECURITY.

create table if not exists security.web_assets (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  application_id uuid not null,
  hostname text not null,
  base_url text not null,
  verification_method text not null default 'http_well_known'
    check (verification_method in ('http_well_known', 'dns_txt')),
  verification_token text not null,
  verified_at timestamptz,
  last_audit_at timestamptz,
  last_audit_status text,
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organisation_id, hostname),
  foreign key (organisation_id, application_id) references core.applications(organisation_id, id) on delete cascade
);

create table if not exists security.web_audits (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  web_asset_id uuid not null references security.web_assets(id) on delete cascade,
  status text not null check (status in ('completed', 'failed')),
  http_status integer,
  https_enforced boolean not null default false,
  tls_valid boolean,
  tls_expires_at timestamptz,
  tls_days_remaining integer,
  summary jsonb not null default '{}'::jsonb,
  error_message text,
  triggered_by text not null,
  created_at timestamptz not null default now()
);

create table if not exists security.web_findings (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  web_asset_id uuid not null references security.web_assets(id) on delete cascade,
  audit_id uuid not null references security.web_audits(id) on delete cascade,
  check_code text not null,
  title text not null,
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  status text not null default 'open' check (status in ('open', 'resolved', 'accepted_risk')),
  evidence text,
  remediation text,
  created_at timestamptz not null default now()
);

create index if not exists web_assets_org_idx on security.web_assets (organisation_id, application_id);
create index if not exists web_audits_org_asset_idx on security.web_audits (organisation_id, web_asset_id, created_at desc);
create index if not exists web_findings_org_asset_idx on security.web_findings (organisation_id, web_asset_id, severity);

alter table security.web_assets enable row level security;
alter table security.web_assets force row level security;
alter table security.web_audits enable row level security;
alter table security.web_audits force row level security;
alter table security.web_findings enable row level security;
alter table security.web_findings force row level security;

drop policy if exists web_assets_tenant on security.web_assets;
create policy web_assets_tenant on security.web_assets
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists web_audits_tenant on security.web_audits;
create policy web_audits_tenant on security.web_audits
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists web_findings_tenant on security.web_findings;
create policy web_findings_tenant on security.web_findings
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on security.web_assets, security.web_audits, security.web_findings to sentinel_app;
