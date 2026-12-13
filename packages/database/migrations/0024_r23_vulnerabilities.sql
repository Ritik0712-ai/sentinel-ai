-- R2.3: Vulnerability management, authorised repositories, SBOM inventory, and secret-redacted findings.
CREATE SCHEMA IF NOT EXISTS security;
GRANT USAGE ON SCHEMA security TO sentinel_app;

CREATE TABLE IF NOT EXISTS security.repositories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 120),
  provider text NOT NULL DEFAULT 'github' CHECK (provider IN ('github','gitlab','bitbucket','local')),
  repo_url text NOT NULL CHECK (char_length(repo_url) BETWEEN 3 AND 500),
  default_branch text NOT NULL DEFAULT 'main' CHECK (char_length(default_branch) BETWEEN 1 AND 100),
  ownership_attested boolean NOT NULL DEFAULT true,
  last_scan_at timestamptz,
  last_scan_source text,
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  UNIQUE (organisation_id, repo_url),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id)
);

CREATE TABLE IF NOT EXISTS security.sbom_components (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  repository_id uuid NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
  version text NOT NULL CHECK (char_length(version) BETWEEN 1 AND 100),
  ecosystem text NOT NULL CHECK (char_length(ecosystem) BETWEEN 1 AND 60),
  purl text,
  license text,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, repository_id, ecosystem, name, version),
  FOREIGN KEY (organisation_id, repository_id) REFERENCES security.repositories (organisation_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security.vulnerability_findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  repository_id uuid NOT NULL,
  fingerprint text NOT NULL CHECK (char_length(fingerprint) BETWEEN 6 AND 200),
  advisory_id text,
  title text NOT NULL CHECK (char_length(title) BETWEEN 2 AND 300),
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  source text NOT NULL CHECK (source IN ('osv','cyclonedx','gitleaks','semgrep','misconfig','manual')),
  component_name text,
  installed_version text,
  fixed_version text,
  file_path text,
  evidence text,
  remediation text,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','mitigated','resolved','false_positive','accepted_risk')),
  is_kev boolean NOT NULL DEFAULT false,
  first_detected_at timestamptz NOT NULL DEFAULT now(),
  last_observed_at timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  UNIQUE (organisation_id, repository_id, fingerprint),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id),
  FOREIGN KEY (organisation_id, repository_id) REFERENCES security.repositories (organisation_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS vuln_org_status_sev_idx ON security.vulnerability_findings (organisation_id, status, severity, last_observed_at DESC);

ALTER TABLE security.repositories ENABLE ROW LEVEL SECURITY; ALTER TABLE security.repositories FORCE ROW LEVEL SECURITY;
ALTER TABLE security.sbom_components ENABLE ROW LEVEL SECURITY; ALTER TABLE security.sbom_components FORCE ROW LEVEL SECURITY;
ALTER TABLE security.vulnerability_findings ENABLE ROW LEVEL SECURITY; ALTER TABLE security.vulnerability_findings FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS repos_all ON security.repositories;
DROP POLICY IF EXISTS sbom_all ON security.sbom_components;
DROP POLICY IF EXISTS vuln_all ON security.vulnerability_findings;
CREATE POLICY repos_all ON security.repositories FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY sbom_all ON security.sbom_components FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY vuln_all ON security.vulnerability_findings FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

GRANT SELECT, INSERT, UPDATE, DELETE ON security.repositories, security.sbom_components, security.vulnerability_findings TO sentinel_app;
