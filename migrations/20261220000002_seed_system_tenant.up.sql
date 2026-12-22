-- Milestone 3: Seed system tenant and platform_admin role for control-plane dogfooding

INSERT INTO authz_tenants (id, name, decision_mode, status)
VALUES ('system', 'System Tenant', 'hybrid_deny_overrides', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO authz_policy_state (tenant_id, revision)
VALUES ('system', 1)
ON CONFLICT (tenant_id) DO NOTHING;

INSERT INTO authz_roles (tenant_id, code, name, description)
VALUES ('system', 'platform_admin', 'Platform Administrator', 'Full control-plane administrative access')
ON CONFLICT (tenant_id, code) DO NOTHING;

INSERT INTO authz_role_policies (tenant_id, role_id, resource, action, effect)
SELECT 'system', r.id, '*', '*', 'allow'
FROM authz_roles r
WHERE r.tenant_id = 'system' AND r.code = 'platform_admin'
ON CONFLICT (tenant_id, role_id, resource, action, effect) DO NOTHING;
