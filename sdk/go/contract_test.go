package authzsdk_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
	authzsdk "github.com/apus-run/authzly/sdk/go"
)

// runAuthorizerContractSuite verifies identical RBAC + ABAC + Role-as-Attribute + Explain + Simulate
// semantics across both Embedded (*core.Engine) and Standalone/Remote (*authzsdk.Client) modes.
func runAuthorizerContractSuite(t *testing.T, authz core.Authorizer) {
	t.Helper()
	ctx := context.Background()

	typed := core.NewRequest("acme", core.Subject{Kind: "user", ID: "alice"}, core.Resource{Kind: "article", ID: "one"}, "read")
	decision, typedErr := authz.Check(ctx, typed)
	require.NoError(t, typedErr)
	require.True(t, decision.Allowed)
	require.Equal(t, "typed-allow", decision.MatchedPolicyID)
	other := typed
	other.SubjectKind = "service"
	results, batchErr := authz.BatchCheck(ctx, []core.Request{other, typed})
	require.NoError(t, batchErr)
	require.False(t, results[0].Allowed)
	require.True(t, results[1].Allowed)
	valid, simErr := authz.Simulate(ctx, `resource.kind == "article" && subject.id == "alice"`, typed)
	require.NoError(t, simErr)
	require.True(t, valid)

	// 1. RBAC allow via inherited role
	d, err := authz.Check(ctx, core.Request{
		TenantID: "acme",
		Subject:  "alice",
		Resource: "doc",
		Action:   "read",
		Explain:  true,
	})
	require.NoError(t, err)
	require.True(t, d.Allowed)
	require.Equal(t, core.EffectAllow, d.Effect)
	require.NotEmpty(t, d.Trace)

	// 2. ABAC Role-as-Attribute + owner match
	d, err = authz.Check(ctx, core.Request{
		TenantID:      "acme",
		Subject:       "alice",
		Resource:      "doc",
		Action:        "edit",
		ResourceAttrs: map[string]any{"owner": "alice"},
	})
	require.NoError(t, err)
	require.True(t, d.Allowed)
	require.Equal(t, "abac-owner-edit", d.MatchedPolicyID)

	// 3. Default deny when neither RBAC nor ABAC matches
	d, err = authz.Check(ctx, core.Request{
		TenantID:      "acme",
		Subject:       "bob",
		Resource:      "doc",
		Action:        "delete",
		ResourceAttrs: map[string]any{"owner": "alice"},
	})
	require.NoError(t, err)
	require.False(t, d.Allowed)
	require.Equal(t, core.EffectDeny, d.Effect)

	// 4. BatchCheck preserves order
	batch, err := authz.BatchCheck(ctx, []core.Request{
		{TenantID: "acme", Subject: "alice", Resource: "doc", Action: "read"},
		{TenantID: "acme", Subject: "bob", Resource: "doc", Action: "delete"},
	})
	require.NoError(t, err)
	require.Len(t, batch, 2)
	require.True(t, batch[0].Allowed)
	require.False(t, batch[1].Allowed)

	// 5. Simulate ad-hoc CEL expression
	matched, err := authz.Simulate(ctx, `resource.tier == "gold" && subject.id == "alice"`, core.Request{
		TenantID:      "acme",
		Subject:       "alice",
		Resource:      "doc",
		Action:        "read",
		ResourceAttrs: map[string]any{"tier": "gold"},
	})
	require.NoError(t, err)
	require.True(t, matched)

	// 6. PermissionLister returns expanded roles and effective permissions
	lister, ok := authz.(core.PermissionLister)
	require.True(t, ok)
	perms, err := lister.ListSubjectPermissions(ctx, "acme", "alice")
	require.NoError(t, err)
	require.Contains(t, perms.Roles, "editor")
	require.Contains(t, perms.Roles, "viewer")
	require.NotEmpty(t, perms.Permissions)
}

func TestAuthorizerContract_EmbeddedAndRemoteSDK(t *testing.T) {
	t.Parallel()

	// Embedded *core.Engine setup
	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.RBAC().AddRoleInheritance("acme", "role:editor", "role:viewer"))
	require.NoError(t, eng.RBAC().AddPolicy("acme", "role:viewer", "doc", "read"))
	require.NoError(t, eng.RBAC().AddRoleForUser("acme", "alice", "role:editor"))
	require.NoError(t, eng.ABAC().AddPolicy(abac.Policy{
		ID:         "abac-owner-edit",
		Tenant:     "acme",
		Resource:   "doc",
		Action:     "edit",
		Effect:     abac.EffectAllow,
		Expression: `"editor" in subject.roles && resource.owner == subject.id`,
		Priority:   10,
	}))

	set := policy.Set{Resources: []policy.ResourceType{{Kind: "article", Actions: []string{"read"}}}, Policies: []policy.Policy{{
		ID: "typed-allow", Enabled: true, Effect: policy.Allow, Subjects: []policy.Selector{{Kind: "user", ID: "alice"}}, Resources: []policy.Selector{{Kind: "article", ID: "one"}}, Actions: []string{"read"},
	}}}
	require.NoError(t, eng.ReplacePolicySet("acme", set))
	t.Run("embedded_core_engine", func(t *testing.T) {
		t.Parallel()
		runAuthorizerContractSuite(t, eng)
	})

	// Remote *authzsdk.Client over in-memory bufconn gRPC server
	mem := repo.NewMemoryStore()
	mem.UpsertTenant(domain.Tenant{ID: "acme", Name: "Acme", Status: domain.TenantStatusActive})
	_, err = mem.AddRoleInclusion("acme", "editor", "viewer")
	require.NoError(t, err)
	_, err = mem.AddRolePolicy("acme", domain.RolePolicyRule{RoleCode: "viewer", Resource: "doc", Action: "read", Effect: domain.EffectAllow})
	require.NoError(t, err)
	_, err = mem.AddSubjectRole("acme", domain.SubjectRoleBinding{SubjectID: "alice", RoleCode: "editor"})
	require.NoError(t, err)
	_, err = mem.AddABACPolicy("acme", domain.ABACPolicy{
		ID:         "abac-owner-edit",
		TenantID:   "acme",
		Name:       "owner-edit",
		Resource:   "doc",
		Action:     "edit",
		Effect:     domain.EffectAllow,
		Expression: `"editor" in subject.roles && resource.owner == subject.id`,
		Priority:   10,
		Enabled:    true,
	})
	require.NoError(t, err)

	store := repo.NewMemoryPolicyAdminStore(mem)
	_, rev, err := store.GetPolicySet(t.Context(), "acme")
	require.NoError(t, err)
	_, err = store.ReplacePolicySet(t.Context(), "acme", rev, set)
	require.NoError(t, err)
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)

	dial := serveTestGRPC(t, svc.NewService(mgr))
	client, err := authzsdk.New(
		authzsdk.WithTarget("passthrough:///bufnet"),
		authzsdk.WithTenant("acme"),
		authzsdk.WithCacheTTL(time.Hour),
		authzsdk.WithInsecure(),
		authzsdk.WithDialOptions(dial),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	t.Run("remote_grpc_sdk", func(t *testing.T) {
		t.Parallel()
		runAuthorizerContractSuite(t, client)

		// An old caller still passing a long cache TTL must observe a committed revocation.
		req := core.Request{TenantID: "acme", Subject: "alice", Resource: "doc", Action: "read"}
		before, checkErr := client.Check(t.Context(), req)
		require.NoError(t, checkErr)
		require.True(t, before.Allowed)
		revoked, revokeErr := store.RevokeSubjectRole(t.Context(), "acme", "alice", "editor")
		require.NoError(t, revokeErr)
		require.Greater(t, revoked, before.Revision)
		after, checkErr := client.Check(t.Context(), req)
		require.NoError(t, checkErr)
		batch, batchErr := client.BatchCheck(t.Context(), []core.Request{req})
		require.NoError(t, batchErr)
		require.Len(t, batch, 1)
		req.Explain = true
		explained, checkErr := client.Check(t.Context(), req)
		require.NoError(t, checkErr)
		for _, decision := range []core.Decision{after, batch[0], explained} {
			require.False(t, decision.Allowed)
			require.Equal(t, revoked, decision.Revision)
		}
	})
}

func serveTestGRPC(t *testing.T, service *svc.Service) grpc.DialOption {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	grpcServer := grpc.NewServer()
	authzgrpc.NewHandler(service).RegisterServices(grpcServer)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(func() {
		grpcServer.GracefulStop()
		_ = lis.Close()
	})

	return grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	})
}
