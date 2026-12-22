ALTER TABLE authz_audit_logs ADD COLUMN revision BIGINT NOT NULL DEFAULT 0;

CREATE TABLE authz_policy_versions (
    tenant_id TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL,
    policy_set JSONB NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('baseline','publish','rollback')),
    source_revision BIGINT NOT NULL DEFAULT 0,
    actor TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, revision),
    CHECK ((operation = 'rollback' AND source_revision > 0 AND source_revision < revision)
        OR (operation <> 'rollback' AND source_revision = 0))
);

-- Capture older writers too. Revision-only updates for roles do not fire this trigger.
CREATE FUNCTION authz_capture_policy_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO authz_policy_versions (tenant_id, revision, policy_set, operation)
    VALUES (NEW.tenant_id, NEW.revision, NEW.policy_set,
        CASE WHEN TG_OP = 'INSERT' THEN 'baseline' ELSE 'publish' END);
    RETURN NEW;
END;
$$;

CREATE TRIGGER authz_policy_version_insert
    AFTER INSERT OR UPDATE OF policy_set ON authz_policy_state
    FOR EACH ROW EXECUTE FUNCTION authz_capture_policy_version();

INSERT INTO authz_policy_versions (tenant_id, revision, policy_set, operation)
SELECT tenant_id, revision, policy_set, 'baseline' FROM authz_policy_state;
