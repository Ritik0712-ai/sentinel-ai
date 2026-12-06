-- Allow worker claim (app.worker_claim='1') to update lease/status on claimed outbox rows; inserts remain strictly tenant-scoped.
DROP POLICY ob_all ON operations.job_outbox;
CREATE POLICY ob_sel ON operations.job_outbox FOR SELECT
  USING (organisation_id = core.current_org() OR current_setting('app.worker_claim', true) = '1');
CREATE POLICY ob_ins ON operations.job_outbox FOR INSERT
  WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ob_upd ON operations.job_outbox FOR UPDATE
  USING (organisation_id = core.current_org() OR current_setting('app.worker_claim', true) = '1')
  WITH CHECK (organisation_id = core.current_org() OR current_setting('app.worker_claim', true) = '1');
