package controlperm

import (
	"testing"

	"github.com/stretchr/testify/require"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
)

func TestOperationParity(t *testing.T) {
	t.Parallel()
	registered := map[string]bool{}
	for _, m := range authzv1.ControlService_ServiceDesc.Methods {
		registered[m.MethodName] = true
	}
	for route, binding := range routes {
		op := binding.rpc
		method, path := route.method, route.path
		require.True(t, registered[op], route)
		p := HTTP(method, path, true)
		require.NotEmpty(t, p.Resource, route)
		require.NotEmpty(t, p.Action, route)
		require.Equal(t, p, RPC(op, true), route)
		require.Equal(t, HTTPChecks(method, path, true), RPCChecks(op, true), route)
		require.Equal(t, Permission{"control.grpc", op}, RPC(op, false))
	}
	for _, unified := range []bool{false, true} {
		require.Empty(t, HTTP("DELETE", "/api/v1/admin/policy-set", unified))
		require.Empty(t, RPC("Unregistered", unified))
	}
}

func TestPermissions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, path, resource, action, legacyResource, verb string
	}{
		{"validate", "POST", "policy-set/validate", "control.policy", "validate", "control.policy_set", "put"},
		{"review", "POST", "policy-set/review", "control.policy", "validate", "control.policy_set", "put"},
		{"operations", "GET", "audit-logs/operations", "control.audit", "read", "control.audit_logs", "get"},
		{"publish", "PUT", "policy-set", "control.policy", "publish", "control.policy_set", "put"},
		{"rollback", "POST", "policy-set/rollback", "control.policy", "rollback", "control.policy_set", "post"},
		{"history", "GET", "policy-set/versions/:revision", "control.policy", "read", "control.policy_set", "get"},
		{"role rules", "GET", "roles/:code/policies", "control.grant", "read", "control.roles", "get"},
		{"matrix", "GET", "roles/policies", "control.grant", "read", "control.roles", "get"},
		{"revoke app", "DELETE", "tenants/:tid/apps/:key_id", "control.app", "write", "control.tenants", "delete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := "/api/v1/admin/" + tc.path
			require.Equal(t, Permission{tc.resource, tc.action}, HTTP(tc.method, path, true))
			require.Equal(t, Permission{tc.legacyResource, tc.verb}, HTTP(tc.method, path, false))
		})
	}
}

func BenchmarkControlPermission(b *testing.B) {
	for _, tc := range []struct {
		name    string
		unified bool
	}{{"legacy", false}, {"unified", true}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if HTTP("POST", "/api/v1/admin/policy-set/validate", tc.unified).Action == "" {
					b.Fatal("missing permission")
				}
			}
		})
	}
}

// Every visible operation must map to exactly its middleware checks, even
// when legacy HTTP and RPC naming differ or two routes share a handler.
func TestHTTPOperations(t *testing.T) {
	t.Parallel()
	for _, unified := range []bool{false, true} {
		seen := make(map[string][]core.Permission)
		for p, names := range HTTPOperations(unified) {
			for _, name := range names {
				require.NotContains(t, seen[name], p)
				seen[name] = append(seen[name], p)
			}
		}
		require.Len(t, seen, len(operations))
		for r, b := range routes {
			require.ElementsMatch(t, HTTPChecks(r.method, r.path, unified), seen[b.rpc])
		}
	}
}
