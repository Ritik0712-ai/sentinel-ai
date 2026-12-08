-- 0015: Allow single-use recovery backup codes as a second-factor step-up provenance method alongside TOTP.
ALTER TABLE core.step_ups DROP CONSTRAINT IF EXISTS step_ups_method_check;
ALTER TABLE core.step_ups ADD CONSTRAINT step_ups_method_check CHECK (method IN ('totp','backup_code','password'));
