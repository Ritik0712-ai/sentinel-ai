-- R2.2: OWASP API Top 10 & MITRE ATT&CK rule mappings, rules RULE-16..RULE-22, incident confidence/indicator, and statistical UEBA baselines.
ALTER TABLE incidents.detection_rules
  ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'authentication',
  ADD COLUMN IF NOT EXISTS owasp_api_ref text,
  ADD COLUMN IF NOT EXISTS mitre_attack_ref text;

UPDATE incidents.detection_rules SET category='authentication', owasp_api_ref='API2:2023 Broken Authentication', mitre_attack_ref='T1110 Brute Force' WHERE id='RULE-01';
UPDATE incidents.detection_rules SET category='authentication', owasp_api_ref='API2:2023 Broken Authentication', mitre_attack_ref='T1110.004 Credential Stuffing' WHERE id='RULE-02';
UPDATE incidents.detection_rules SET category='authentication', owasp_api_ref='API2:2023 Broken Authentication', mitre_attack_ref='T1078 Valid Accounts' WHERE id='RULE-03';
UPDATE incidents.detection_rules SET category='authorization', owasp_api_ref='API5:2023 Broken Function Level Authorization', mitre_attack_ref='T1098 Account Manipulation' WHERE id='RULE-04';
UPDATE incidents.detection_rules SET category='authorization', owasp_api_ref='API5:2023 Broken Function Level Authorization', mitre_attack_ref='T1098 Account Manipulation' WHERE id='RULE-05';
UPDATE incidents.detection_rules SET category='api_security', owasp_api_ref='API1:2023 Broken Object Level Authorization', mitre_attack_ref='T1087 Account Discovery' WHERE id='RULE-06';
UPDATE incidents.detection_rules SET category='api_security', owasp_api_ref='API4:2023 Unrestricted Resource Consumption', mitre_attack_ref='T1499 Endpoint Denial of Service' WHERE id='RULE-07';
UPDATE incidents.detection_rules SET category='api_security', owasp_api_ref='API4:2023 Unrestricted Resource Consumption', mitre_attack_ref='T1499 Endpoint Denial of Service' WHERE id='RULE-08';
UPDATE incidents.detection_rules SET category='dlp', owasp_api_ref='API1:2023 Broken Object Level Authorization', mitre_attack_ref='T1530 Data from Cloud Storage' WHERE id='RULE-09';
UPDATE incidents.detection_rules SET category='dlp', owasp_api_ref='API3:2023 Broken Object Property Level Authorization', mitre_attack_ref='T1567 Exfiltration Over Web Service' WHERE id='RULE-10';
UPDATE incidents.detection_rules SET category='administration', owasp_api_ref='API5:2023 Broken Function Level Authorization', mitre_attack_ref='T1562 Impair Defenses' WHERE id='RULE-11';
UPDATE incidents.detection_rules SET category='administration', owasp_api_ref='API8:2023 Security Misconfiguration', mitre_attack_ref='T1562.001 Disable or Modify Tools' WHERE id='RULE-12';
UPDATE incidents.detection_rules SET category='correlation', owasp_api_ref='API2:2023 Broken Authentication', mitre_attack_ref='T1078 Valid Accounts' WHERE id='RULE-13';
UPDATE incidents.detection_rules SET category='correlation', owasp_api_ref='API5:2023 Broken Function Level Authorization', mitre_attack_ref='T1098 Account Manipulation' WHERE id='RULE-14';
UPDATE incidents.detection_rules SET category='operations', owasp_api_ref='API9:2023 Improper Inventory Management', mitre_attack_ref='T1562.008 Impair Defenses' WHERE id='RULE-15';

INSERT INTO incidents.detection_rules (id, name, description, default_severity, default_threshold, window_minutes, category, owasp_api_ref, mitre_attack_ref) VALUES
  ('RULE-16', 'API abuse or suspicious pattern', 'Abnormal API volume or suspicious request pattern detected', 'high', 3, 10, 'api_security', 'API4:2023 Unrestricted Resource Consumption', 'T1190 Exploit Public-Facing Application'),
  ('RULE-17', 'Repeated restricted endpoint access', 'Repeated access attempts against restricted/admin API endpoints', 'high', 3, 10, 'api_security', 'API5:2023 Broken Function Level Authorization', 'T1046 Network Service Discovery'),
  ('RULE-18', 'Unexpected HTTP error spike', 'Application reported an unexpected HTTP 4xx/5xx error spike', 'medium', 2, 10, 'api_security', 'API8:2023 Security Misconfiguration', 'T1499 Endpoint Denial of Service'),
  ('RULE-19', 'Abnormal API resource consumption', 'Actor exceeded expected API compute, TTS, or storage consumption', 'high', 2, 15, 'api_security', 'API4:2023 Unrestricted Resource Consumption', 'T1496 Resource Hijacking'),
  ('RULE-20', 'Suspicious bulk file downloads', 'Actor downloaded >= threshold files or bytes within rolling window', 'high', 10, 15, 'dlp', 'API1:2023 Broken Object Level Authorization', 'T1530 Data from Cloud Storage'),
  ('RULE-21', 'Unusual public resource sharing', 'Sensitive or repeated public sharing link creation or visibility downgrade', 'high', 1, 15, 'dlp', 'API1:2023 Broken Object Level Authorization', 'T1537 Transfer Data to Cloud Account'),
  ('RULE-22', 'Suspicious destructive deletions', 'Multiple resource deletions by an actor within rolling window', 'high', 5, 10, 'dlp', 'API5:2023 Broken Function Level Authorization', 'T1485 Data Destruction')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE incidents.incidents
  ADD COLUMN IF NOT EXISTS confidence text NOT NULL DEFAULT 'medium' CHECK (confidence IN ('low','medium','high')),
  ADD COLUMN IF NOT EXISTS indicator_kind text NOT NULL DEFAULT 'suspicious_indicator' CHECK (indicator_kind IN ('suspicious_indicator','confirmed_attack'));

-- Lightweight per-application statistical UEBA baselines (never correlates identities across apps)
CREATE TABLE IF NOT EXISTS incidents.behaviour_baselines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  actor_id text NOT NULL,
  event_type text NOT NULL,
  sample_count integer NOT NULL DEFAULT 0 CHECK (sample_count >= 0),
  mean_hourly_rate double precision NOT NULL DEFAULT 0,
  m2 double precision NOT NULL DEFAULT 0,
  stddev_hourly_rate double precision NOT NULL DEFAULT 0,
  last_hourly_count integer NOT NULL DEFAULT 0,
  last_z_score double precision NOT NULL DEFAULT 0,
  is_anomalous boolean NOT NULL DEFAULT false,
  last_bucket text,
  last_observed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, application_id, environment_id, actor_id, event_type),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id),
  FOREIGN KEY (organisation_id, environment_id) REFERENCES core.environments (organisation_id, id)
);
CREATE INDEX IF NOT EXISTS ueba_org_anom_idx ON incidents.behaviour_baselines (organisation_id, is_anomalous, last_observed_at DESC);

ALTER TABLE incidents.behaviour_baselines ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents.behaviour_baselines FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ueba_all ON incidents.behaviour_baselines;
CREATE POLICY ueba_all ON incidents.behaviour_baselines FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
GRANT SELECT, INSERT, UPDATE ON incidents.behaviour_baselines TO sentinel_app;
