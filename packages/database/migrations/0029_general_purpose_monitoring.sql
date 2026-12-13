-- General-Purpose Application Monitoring Upgrade
-- Adds explicit TEST / STAGING / PRODUCTION monitoring modes, per-integration daily quotas,
-- low-risk sampling configuration, and per-integration retention windows.

alter table core.integrations
  add column if not exists monitoring_mode text not null default 'TEST'
    check (monitoring_mode in ('TEST', 'STAGING', 'PRODUCTION')),
  add column if not exists daily_event_quota integer not null default 5000
    check (daily_event_quota between 10 and 1000000),
  add column if not exists low_risk_sample_rate double precision not null default 1.0
    check (low_risk_sample_rate >= 0.0 and low_risk_sample_rate <= 1.0),
  add column if not exists retention_days integer not null default 30
    check (retention_days between 7 and 365);

create table if not exists operations.integration_usage_daily (
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  integration_id uuid not null references core.integrations(id) on delete cascade,
  period_start date not null,
  events_accepted integer not null default 0,
  primary key (organisation_id, integration_id, period_start)
);

alter table operations.integration_usage_daily enable row level security;
alter table operations.integration_usage_daily force row level security;

drop policy if exists integration_usage_daily_tenant on operations.integration_usage_daily;
create policy integration_usage_daily_tenant on operations.integration_usage_daily
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update on operations.integration_usage_daily to sentinel_app;
