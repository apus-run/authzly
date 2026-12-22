-- Milestone 1: Multi-tenant RBAC + ABAC (CEL) + Revision state + Audit schema

-- 1. Tenants
CREATE TABLE authz_tenants (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    decision_mode TEXT NOT NULL DEFAULT 'hybrid_deny_overrides'
                  CHECK (decision_mode IN ('hybrid_deny_overrides', 'rbac_then_abac')),
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'disabled')),
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. M2M Application credentials
CREATE TABLE authz_apps (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    key_id        TEXT NOT NULL UNIQUE,
    secret_hash   TEXT NOT NULL,
    hmac_key_id   TEXT NOT NULL,
    rate_limit    INT  NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'revoked')),
    expires_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_authz_apps_tenant ON authz_apps(tenant_id);

-- 3. Per-tenant monotonic policy revision state
CREATE TABLE authz_policy_state (
    tenant_id     TEXT PRIMARY KEY REFERENCES authz_tenants(id) ON DELETE CASCADE,
    revision      BIGINT NOT NULL DEFAULT 1,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. RBAC Roles
CREATE TABLE authz_roles (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    code        TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, code)
);

-- 5. RBAC Role inclusions (parent_role_id inherits all permissions of child_role_id)
CREATE TABLE authz_role_inclusions (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id      TEXT   NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    parent_role_id BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    child_role_id  BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, parent_role_id, child_role_id),
    CHECK (parent_role_id <> child_role_id)
);

CREATE OR REPLACE FUNCTION authz_role_inclusion_guard() RETURNS TRIGGER AS $$
DECLARE
    parent_tenant TEXT;
    child_tenant  TEXT;
    has_cycle     BOOLEAN;
BEGIN
    SELECT tenant_id INTO parent_tenant FROM authz_roles WHERE id = NEW.parent_role_id;
    SELECT tenant_id INTO child_tenant  FROM authz_roles WHERE id = NEW.child_role_id;
    IF parent_tenant IS DISTINCT FROM NEW.tenant_id OR child_tenant IS DISTINCT FROM NEW.tenant_id THEN
        RAISE EXCEPTION 'role inclusion must stay within the same tenant';
    END IF;

    WITH RECURSIVE reachable(role_id) AS (
        SELECT NEW.child_role_id
        UNION
        SELECT ri.child_role_id
        FROM authz_role_inclusions ri
        JOIN reachable r ON ri.parent_role_id = r.role_id
        WHERE ri.tenant_id = NEW.tenant_id
    )
    SELECT EXISTS (SELECT 1 FROM reachable WHERE role_id = NEW.parent_role_id) INTO has_cycle;

    IF has_cycle THEN
        RAISE EXCEPTION 'role inclusion cycle detected: parent=% child=%', NEW.parent_role_id, NEW.child_role_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_authz_role_inclusion_guard
BEFORE INSERT OR UPDATE ON authz_role_inclusions
FOR EACH ROW EXECUTE FUNCTION authz_role_inclusion_guard();

-- 6. RBAC Role policies
CREATE TABLE authz_role_policies (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT   NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    role_id    BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    resource   TEXT   NOT NULL,
    action     TEXT   NOT NULL,
    effect     TEXT   NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, role_id, resource, action, effect)
);

-- 7. Subject-Role bindings (with optional validity window)
CREATE TABLE authz_subject_roles (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT   NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    subject_id TEXT   NOT NULL,
    role_id    BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    valid_from TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, subject_id, role_id),
    CHECK (valid_from IS NULL OR expires_at IS NULL OR valid_from < expires_at)
);
CREATE INDEX idx_authz_subject_roles_lookup ON authz_subject_roles(tenant_id, subject_id);

-- 8. Subject direct permission overrides (deny > allow > role policies)
CREATE TABLE authz_subject_overrides (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    subject_id TEXT NOT NULL,
    resource   TEXT NOT NULL,
    action     TEXT NOT NULL,
    effect     TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    valid_from TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, subject_id, resource, action, effect),
    CHECK (valid_from IS NULL OR expires_at IS NULL OR valid_from < expires_at)
);
CREATE INDEX idx_authz_subject_overrides_lookup ON authz_subject_overrides(tenant_id, subject_id);

-- 9. ABAC Attribute schemas
CREATE TABLE authz_abac_schemas (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    resource_type   TEXT NOT NULL,
    subject_schema  JSONB NOT NULL DEFAULT '{}'::jsonb,
    resource_schema JSONB NOT NULL DEFAULT '{}'::jsonb,
    env_schema      JSONB NOT NULL DEFAULT '{}'::jsonb,
    version         INT  NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, resource_type)
);

-- 10. ABAC CEL policies
CREATE TABLE authz_abac_policies (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    resource    TEXT NOT NULL,
    action      TEXT NOT NULL,
    effect      TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    expression  TEXT NOT NULL,
    priority    INT  NOT NULL DEFAULT 100,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    version     INT  NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE INDEX idx_authz_abac_policies_scope ON authz_abac_policies(tenant_id, enabled, resource, action);

-- 11. Managed entity attributes (Pull storage for Push + Pull hybrid)
CREATE TABLE authz_attributes (
    tenant_id   TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('subject', 'resource')),
    entity_id   TEXT NOT NULL,
    attrs       JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, entity_type, entity_id)
);

-- 12. Async decision audit logs
CREATE TABLE authz_audit_logs (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id         TEXT NOT NULL,
    request_id        TEXT NOT NULL DEFAULT '',
    subject_id        TEXT NOT NULL,
    resource          TEXT NOT NULL,
    action            TEXT NOT NULL,
    allowed           BOOLEAN NOT NULL,
    effect            TEXT NOT NULL,
    reason            TEXT NOT NULL,
    matched_policy_id TEXT NOT NULL DEFAULT '',
    latency_us        INT  NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_authz_audit_tenant_time ON authz_audit_logs(tenant_id, created_at DESC);

-- Seed default tenant and initial policy state
INSERT INTO authz_tenants (id, name) VALUES ('default', 'Default Tenant') ON CONFLICT (id) DO NOTHING;
INSERT INTO authz_policy_state (tenant_id, revision) VALUES ('default', 1) ON CONFLICT (tenant_id) DO NOTHING;
