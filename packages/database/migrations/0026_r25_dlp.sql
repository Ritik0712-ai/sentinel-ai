-- R2.5: Application-Level Data Loss Prevention (Metadata-Only)
-- Never stores private file contents; governs resource sensitivity classifications
-- and configurable per-application thresholds for bulk downloads, exports, sharing, and deletions.

create table if not exists security.dlp_policies (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  application_id uuid not null,
  name text not null,
  enabled boolean not null default true,
  bulk_download_threshold integer not null default 10 check (bulk_download_threshold between 1 and 10000),
  bulk_export_threshold integer not null default 5 check (bulk_export_threshold between 1 and 10000),
  public_share_threshold integer not null default 3 check (public_share_threshold between 1 and 1000),
  destructive_delete_threshold integer not null default 5 check (destructive_delete_threshold between 1 and 1000),
  window_minutes integer not null default 15 check (window_minutes between 1 and 1440),
  alert_on_restricted_public_share boolean not null default true,
  created_by text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (organisation_id, application_id),
  foreign key (organisation_id, application_id) references core.applications(organisation_id, id) on delete cascade
);

create table if not exists security.dlp_classifications (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  application_id uuid not null,
  resource_pattern text not null,
  sensitivity text not null check (sensitivity in ('public', 'internal', 'confidential', 'restricted')),
  description text,
  created_by text not null,
  created_at timestamptz not null default now(),
  unique (organisation_id, application_id, resource_pattern),
  foreign key (organisation_id, application_id) references core.applications(organisation_id, id) on delete cascade
);

create index if not exists dlp_policies_org_idx on security.dlp_policies (organisation_id, application_id);
create index if not exists dlp_classifications_org_idx on security.dlp_classifications (organisation_id, application_id);

alter table security.dlp_policies enable row level security;
alter table security.dlp_policies force row level security;
alter table security.dlp_classifications enable row level security;
alter table security.dlp_classifications force row level security;

drop policy if exists dlp_policies_tenant on security.dlp_policies;
create policy dlp_policies_tenant on security.dlp_policies
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

drop policy if exists dlp_classifications_tenant on security.dlp_classifications;
create policy dlp_classifications_tenant on security.dlp_classifications
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert, update, delete on security.dlp_policies, security.dlp_classifications to sentinel_app;
