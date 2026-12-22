-- Empty mode preserves ambiguity for historical decisions and pre-upgrade writers.
ALTER TABLE authz_audit_logs
    ADD COLUMN request_mode TEXT NOT NULL DEFAULT '' CHECK (request_mode IN ('', 'legacy', 'typed')),
    ADD COLUMN subject_kind TEXT NOT NULL DEFAULT '',
    ADD COLUMN subject_raw_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN resource_kind TEXT NOT NULL DEFAULT '',
    ADD COLUMN resource_raw_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN sources JSONB;

-- Keep administrative writes out of old readers' decision streams.
CREATE TABLE authz_operation_logs (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    operation TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    role_code TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    effect TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL CHECK (result IN ('success', 'failure', 'conflict')),
    revision BIGINT NOT NULL DEFAULT 0,
    source_revision BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_authz_operations_tenant_time ON authz_operation_logs(tenant_id, created_at DESC, id DESC);
CREATE INDEX idx_authz_operations_target ON authz_operation_logs(tenant_id, target, created_at DESC, id DESC);
