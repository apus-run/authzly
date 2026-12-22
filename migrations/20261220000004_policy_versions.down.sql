DROP TRIGGER authz_policy_version_insert ON authz_policy_state;
DROP FUNCTION authz_capture_policy_version();
DROP TABLE authz_policy_versions;
ALTER TABLE authz_audit_logs DROP COLUMN revision;
