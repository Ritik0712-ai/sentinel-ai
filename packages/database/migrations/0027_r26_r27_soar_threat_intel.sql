-- R2.6 (SOAR Adapters & Actions) + R2.7 (Threat Intelligence Catalog)

-- 1. Expand response_proposals action & target_type constraints if present
do $$
declare r record;
begin
  for r in
    select conname from pg_constraint
    where conrelid = 'governance.response_proposals'::regclass and contype = 'c'
      and (pg_get_constraintdef(oid) ilike '%session.revoke%' or pg_get_constraintdef(oid) ilike '%demo_session%')
  loop
    execute format('alter table governance.response_proposals drop constraint %I', r.conname);
  end loop;
end $$;

alter table governance.response_proposals
  add constraint response_proposals_action_r26_check
  check (action in ('session.revoke','account.suspend','api_key.revoke','share_link.revoke','access.restrict','notification.send'));

alter table governance.response_proposals
  add constraint response_proposals_target_type_r26_check
  check (target_type in ('demo_session','user_account','api_key','share_link','access_policy','notification_channel'));

-- 2. Scoped SOAR Response Adapters (HMAC-signed, replay-protected, rollback-aware)
create table if not exists governance.response_adapters (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  application_id uuid not null,
  name text not null,
  adapter_type text not null check (adapter_type in ('demo_local','webhook_hmac','notification_only')),
  supported_actions text[] not null default array['session.revoke']::text[],
  endpoint_url text,
  signing_secret_hash text,
  rollback_supported boolean not null default false,
  enabled boolean not null default true,
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (organisation_id, application_id) references core.applications(organisation_id, id) on delete cascade
);

create index if not exists response_adapters_org_idx on governance.response_adapters (organisation_id, application_id);

alter table governance.response_adapters enable row level security;
alter table governance.response_adapters force row level security;

drop policy if exists response_adapters_tenant on governance.response_adapters;
create policy response_adapters_tenant on governance.response_adapters
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on governance.response_adapters to sentinel_app;
grant select on governance.response_adapters to sentinel_response;

-- 3. R2.7 Public Threat Intelligence Catalog (CISA KEV, MITRE ATT&CK, OSV, GHSA)
-- Shared public advisory catalog (no tenant data; source-attributed & timestamped).
create table if not exists intelligence.threat_intel_entries (
  id uuid primary key default gen_random_uuid(),
  source text not null check (source in ('cisa_kev','mitre_attack','osv','ghsa')),
  external_id text not null,
  title text not null,
  severity text not null default 'high' check (severity in ('info','low','medium','high','critical')),
  description text,
  affected_product text,
  reference_url text,
  published_at timestamptz,
  fetched_at timestamptz not null default now(),
  unique (source, external_id)
);

create index if not exists threat_intel_source_idx on intelligence.threat_intel_entries (source, fetched_at desc);
create index if not exists threat_intel_ext_idx on intelligence.threat_intel_entries (external_id);

grant select, insert, update on intelligence.threat_intel_entries to sentinel_app;

-- Seed core MITRE ATT&CK application-security techniques referenced by Sentinel detection rules
insert into intelligence.threat_intel_entries (source, external_id, title, severity, description, affected_product, reference_url)
values
  ('mitre_attack', 'T1110', 'Brute Force', 'high', 'Adversaries may use brute force techniques to gain access to accounts when passwords are unknown.', 'Authentication Services', 'https://attack.mitre.org/techniques/T1110/'),
  ('mitre_attack', 'T1078', 'Valid Accounts', 'high', 'Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access or Persistence.', 'Identity & Session Systems', 'https://attack.mitre.org/techniques/T1078/'),
  ('mitre_attack', 'T1098', 'Account Manipulation', 'high', 'Adversaries may manipulate accounts to maintain or elevate access to victim systems.', 'IAM & RBAC', 'https://attack.mitre.org/techniques/T1098/'),
  ('mitre_attack', 'T1530', 'Data from Cloud Storage', 'high', 'Adversaries may access data objects from improperly secured cloud or application storage.', 'File Storage / StoreIt', 'https://attack.mitre.org/techniques/T1530/'),
  ('mitre_attack', 'T1485', 'Data Destruction', 'critical', 'Adversaries may destroy data and files on specific systems or in large numbers to interrupt availability.', 'Application Data Stores', 'https://attack.mitre.org/techniques/T1485/'),
  ('mitre_attack', 'T1499', 'Endpoint Denial of Service', 'medium', 'Adversaries may perform Endpoint DoS attacks to degrade or block availability of services to users.', 'Public APIs', 'https://attack.mitre.org/techniques/T1499/')
on conflict (source, external_id) do nothing;
