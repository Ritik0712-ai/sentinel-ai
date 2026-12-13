-- R2.9: Explainable Security Posture Snapshots
create table if not exists security.posture_snapshots (
  id uuid primary key default gen_random_uuid(),
  organisation_id uuid not null references core.organisations(id) on delete cascade,
  score integer not null check (score between 0 and 100),
  grade text not null,
  breakdown jsonb not null default '{}'::jsonb,
  recorded_at timestamptz not null default now()
);

create index if not exists posture_snapshots_org_idx on security.posture_snapshots (organisation_id, recorded_at desc);

alter table security.posture_snapshots enable row level security;
alter table security.posture_snapshots force row level security;

drop policy if exists posture_snapshots_tenant on security.posture_snapshots;
create policy posture_snapshots_tenant on security.posture_snapshots
  using (organisation_id = core.current_org())
  with check (organisation_id = core.current_org());

grant select, insert on security.posture_snapshots to sentinel_app;
