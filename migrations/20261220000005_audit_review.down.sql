DROP TABLE authz_operation_logs;

ALTER TABLE authz_audit_logs
    DROP COLUMN sources,
    DROP COLUMN resource_raw_id,
    DROP COLUMN resource_kind,
    DROP COLUMN subject_raw_id,
    DROP COLUMN subject_kind,
    DROP COLUMN request_mode;
