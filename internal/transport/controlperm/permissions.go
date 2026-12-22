// Package controlperm maps registered transport operations to system-tenant permissions.
package controlperm

import (
	"net/http"
	"slices"
	"strings"

	"github.com/apus-run/authzly/core"
)

const (
	attributesPath     = "/api/v1/admin/attributes/:entity_type/:entity_id"
	overridesPath      = "/api/v1/admin/subject-overrides"
	bindingsPath       = "/api/v1/admin/subject-roles"
	rolePoliciesPath   = "/api/v1/admin/roles/:code/policies"
	inclusionsPath     = "/api/v1/admin/role-inclusions"
	readAction         = "read"
	writeAction        = "write"
	validatePolicySet  = "ValidatePolicySet"
	reviewPolicySet    = "ReviewPolicySet"
	policySetPath      = "/api/v1/admin/policy-set"
	validationAction   = "validate"
	listRolePolicies   = "ListRolePolicies"
	policyResource     = "control.policy"
	tenantResource     = "control.tenant"
	roleResource       = "control.role"
	inclusionResource  = "control.inclusion"
	grantResource      = "control.grant"
	assignmentResource = "control.assignment"
	overrideResource   = "control.override"
	abacResource       = "control.abac"
	appResource        = "control.app"
	attributeResource  = "control.attribute"
	schemaResource     = "control.schema"
	auditResource      = "control.audit"
)

type Permission struct {
	Resource string
	Action   string
}

func (p Permission) asCore() core.Permission {
	return core.Permission{Resource: p.Resource, Action: p.Action}
}

type route struct{ method, path string }

// Both HTTP variants of ListRolePolicies implement the same operation.
// Match the registered route template, never a caller-supplied URL.
var routes = map[route]struct {
	rpc        string
	permission Permission
}{
	{http.MethodGet, policySetPath}:                                 {"GetPolicySet", Permission{policyResource, readAction}},
	{http.MethodPut, policySetPath}:                                 {"ReplacePolicySet", Permission{policyResource, "publish"}},
	{http.MethodPost, "/api/v1/admin/policy-set/validate"}:          {validatePolicySet, Permission{policyResource, validationAction}},
	{http.MethodPost, policySetPath + "/review"}:                    {reviewPolicySet, Permission{policyResource, validationAction}},
	{http.MethodGet, "/api/v1/admin/policy-set/versions"}:           {"ListPolicyVersions", Permission{policyResource, readAction}},
	{http.MethodGet, "/api/v1/admin/policy-set/versions/:revision"}: {"GetPolicyVersion", Permission{policyResource, readAction}},
	{http.MethodPost, "/api/v1/admin/policy-set/rollback"}:          {"RollbackPolicySet", Permission{policyResource, "rollback"}},
	{http.MethodPost, "/api/v1/admin/tenants"}:                      {"CreateTenant", Permission{tenantResource, writeAction}},
	{http.MethodGet, "/api/v1/admin/tenants"}:                       {"ListTenants", Permission{tenantResource, readAction}},
	{http.MethodPatch, "/api/v1/admin/tenants/:id"}:                 {"UpdateTenant", Permission{tenantResource, writeAction}},
	{http.MethodPost, "/api/v1/admin/roles"}:                        {"CreateRole", Permission{roleResource, writeAction}},
	{http.MethodGet, "/api/v1/admin/roles"}:                         {"ListRoles", Permission{roleResource, readAction}},
	{http.MethodDelete, "/api/v1/admin/roles/:code"}:                {"DeleteRole", Permission{roleResource, writeAction}},
	{http.MethodPost, inclusionsPath}:                               {"AddRoleInclusion", Permission{inclusionResource, writeAction}},
	{http.MethodGet, inclusionsPath}:                                {"ListRoleInclusions", Permission{inclusionResource, readAction}},
	{http.MethodDelete, inclusionsPath}:                             {"RemoveRoleInclusion", Permission{inclusionResource, writeAction}},
	{http.MethodPost, rolePoliciesPath}:                             {"AddRolePolicy", Permission{grantResource, writeAction}},
	{http.MethodGet, rolePoliciesPath}:                              {listRolePolicies, Permission{grantResource, readAction}},
	{http.MethodGet, "/api/v1/admin/roles/policies"}:                {listRolePolicies, Permission{grantResource, readAction}},
	{http.MethodDelete, rolePoliciesPath}:                           {"RemoveRolePolicy", Permission{grantResource, writeAction}},
	{http.MethodPost, bindingsPath}:                                 {"AssignSubjectRole", Permission{assignmentResource, writeAction}},
	{http.MethodGet, bindingsPath}:                                  {"ListSubjectRoles", Permission{assignmentResource, readAction}},
	{http.MethodDelete, bindingsPath}:                               {"RevokeSubjectRole", Permission{assignmentResource, writeAction}},
	{http.MethodPost, overridesPath}:                                {"SetSubjectOverride", Permission{overrideResource, writeAction}},
	{http.MethodGet, overridesPath}:                                 {"ListSubjectOverrides", Permission{overrideResource, readAction}},
	{http.MethodDelete, overridesPath}:                              {"RemoveSubjectOverride", Permission{overrideResource, writeAction}},
	{http.MethodPost, "/api/v1/admin/abac-policies"}:                {"CreateABACPolicy", Permission{abacResource, writeAction}},
	{http.MethodGet, "/api/v1/admin/abac-policies"}:                 {"ListABACPolicies", Permission{abacResource, readAction}},
	{http.MethodPatch, "/api/v1/admin/abac-policies/:id"}:           {"UpdateABACPolicy", Permission{abacResource, writeAction}},
	{http.MethodDelete, "/api/v1/admin/abac-policies/:id"}:          {"DeleteABACPolicy", Permission{abacResource, writeAction}},
	{http.MethodPost, "/api/v1/admin/tenants/:tid/apps"}:            {"CreateApp", Permission{appResource, writeAction}},
	{http.MethodGet, "/api/v1/admin/tenants/:tid/apps"}:             {"ListApps", Permission{appResource, readAction}},
	{http.MethodDelete, "/api/v1/admin/tenants/:tid/apps/:key_id"}:  {"RevokeApp", Permission{appResource, writeAction}},
	{http.MethodGet, "/api/v1/admin/audit-logs"}:                    {"ListAuditLogs", Permission{auditResource, readAction}},
	{http.MethodGet, "/api/v1/admin/audit-logs/operations"}:         {"ListOperationLogs", Permission{auditResource, readAction}},
	{http.MethodPut, attributesPath}:                                {"UpsertAttributes", Permission{attributeResource, writeAction}},
	{http.MethodGet, attributesPath}:                                {"GetAttributes", Permission{attributeResource, readAction}},
	{http.MethodDelete, attributesPath}:                             {"DeleteAttributes", Permission{attributeResource, writeAction}},
	{http.MethodPut, "/api/v1/admin/abac-schemas/:resource_type"}:   {"UpsertABACSchema", Permission{schemaResource, writeAction}},
	{http.MethodGet, "/api/v1/admin/abac-schemas/:resource_type"}:   {"GetABACSchema", Permission{schemaResource, readAction}},
	{http.MethodGet, "/api/v1/admin/abac-schemas"}:                  {"ListABACSchemas", Permission{schemaResource, readAction}},
}

// Index the same table by RPC name once at startup.
var operations = func() map[string]Permission {
	out := make(map[string]Permission, len(routes))
	for _, binding := range routes {
		out[binding.rpc] = binding.permission
	}
	return out
}()

// HTTP and RPC return an empty permission for unknown operations.
// AuthorizeControlPlane rejects it before evaluating any wildcard grant.
func HTTP(method, path string, unified bool) Permission {
	binding, ok := routes[route{method, path}]
	if unified || !ok {
		return binding.permission
	}
	segment, _, _ := strings.Cut(strings.TrimPrefix(path, "/api/v1/admin/"), "/")
	action := strings.ToLower(method)
	if binding.rpc == validatePolicySet || binding.rpc == reviewPolicySet {
		action = "put"
	}
	return Permission{"control." + strings.ReplaceAll(segment, "-", "_"), action}
}

// Comparing against the live baseline also requires permission to read it.
func HTTPChecks(method, path string, unified bool) []core.Permission {
	required := []core.Permission{HTTP(method, path, unified).asCore()}
	if routes[route{method, path}].rpc == reviewPolicySet {
		required = append(required, HTTP(http.MethodGet, policySetPath, unified).asCore())
	}
	return required
}

func RPCChecks(method string, unified bool) []core.Permission {
	required := []core.Permission{RPC(method, unified).asCore()}
	if method == reviewPolicySet {
		required = append(required, RPC("GetPolicySet", unified).asCore())
	}
	return required
}

// HTTPOperations uses the exact same registered templates as the middleware.
// In legacy mode an HTTP operation and the corresponding RPC have different grants.
func HTTPOperations(unified bool) map[core.Permission][]string {
	// Group aliases once at registration. Each distinct permission needs one
	// decision even if several HTTP endpoints share it.
	out := make(map[core.Permission][]string)
	for r, binding := range routes {
		for _, p := range HTTPChecks(r.method, r.path, unified) {
			if !slices.Contains(out[p], binding.rpc) {
				out[p] = append(out[p], binding.rpc)
			}
		}
	}
	return out
}

func RPC(method string, unified bool) Permission {
	p, ok := operations[method]
	if unified || !ok {
		return p
	}
	return Permission{"control.grpc", method}
}
