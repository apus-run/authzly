package grpc_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
)

func TestControlGRPC_EndToEndLifecycle(t *testing.T) {
	ctx := context.Background()
	memStore := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(memStore)
	require.NoError(t, err)
	ctrlSvc, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(memStore), cache.NoopNotifier{}, mgr.Invalidate)
	require.NoError(t, err)

	dataHandler := authzgrpc.NewHandler(svc.NewService(mgr))
	ctrlHandler := authzgrpc.NewControlHandler(ctrlSvc)

	_, err = ctrlHandler.CreateTenant(ctx, &authzv1.CreateTenantRequest{Id: "t1", Name: "Tenant 1"})
	require.NoError(t, err)
	_, err = ctrlHandler.CreateRole(ctx, &authzv1.CreateRoleRequest{TenantId: "t1", Code: "admin", Name: "Admin"})
	require.NoError(t, err)
	_, err = ctrlHandler.CreateRole(ctx, &authzv1.CreateRoleRequest{TenantId: "t1", Code: "viewer", Name: "Viewer"})
	require.NoError(t, err)
	_, err = ctrlHandler.AddRoleInclusion(ctx, &authzv1.AddRoleInclusionRequest{TenantId: "t1", ParentRoleCode: "admin", ChildRoleCode: "viewer"})
	require.NoError(t, err)

	// Cycle rejected with AlreadyExists
	_, err = ctrlHandler.AddRoleInclusion(ctx, &authzv1.AddRoleInclusionRequest{TenantId: "t1", ParentRoleCode: "viewer", ChildRoleCode: "admin"})
	require.Equal(t, codes.AlreadyExists, status.Code(err))

	_, err = ctrlHandler.AddRolePolicy(ctx, &authzv1.AddRolePolicyRequest{TenantId: "t1", RoleCode: "viewer", Resource: "order", Action: "read", Effect: "allow"})
	require.NoError(t, err)
	_, err = ctrlHandler.AssignSubjectRole(ctx, &authzv1.AssignSubjectRoleRequest{TenantId: "t1", SubjectId: "u1", RoleCode: "admin"})
	require.NoError(t, err)

	// Invalid CEL rejected with InvalidArgument
	_, err = ctrlHandler.CreateABACPolicy(ctx, &authzv1.CreateABACPolicyRequest{
		Id: "bad", TenantId: "t1", Name: "bad", Resource: "order", Action: "delete", Effect: "allow", Expression: "not_bool",
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// Check with explain=true
	checkResp, err := dataHandler.Check(ctx, &authzv1.CheckRequest{
		TenantId: "t1", Subject: "u1", Resource: "order", Action: "read", Explain: true,
	})
	require.NoError(t, err)
	require.True(t, checkResp.GetAllowed())
	require.NotEmpty(t, checkResp.GetTrace())

	// ListSubjectPermissions
	permResp, err := dataHandler.ListSubjectPermissions(ctx, &authzv1.ListSubjectPermissionsRequest{
		TenantId: "t1", Subject: "u1",
	})
	require.NoError(t, err)
	require.Equal(t, []string{"admin", "viewer"}, permResp.GetRoles())
	require.Len(t, permResp.GetPermissions(), 1)
}

func TestPolicySetGRPC(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(mem), cache.NoopNotifier{}, mgr.Invalidate)
	require.NoError(t, err)
	h := authzgrpc.NewControlHandler(ctrl)
	req := &authzv1.ReplacePolicySetRequest{Revision: 1, PolicySet: &authzv1.PolicySet{
		Resources: []*authzv1.ResourceType{{Kind: "doc", Actions: []string{"read"}, SubjectSchema: map[string]*authzv1.AttributeField{"dept": {Type: "string", Enum: []string{"sales"}}}}},
		Policies:  []*authzv1.Policy{{Id: "read", Effect: "allow", Enabled: true, Subjects: []*authzv1.Selector{{Kind: "service", Id: "bot"}}, Resources: []*authzv1.Selector{{Kind: "doc", Id: "*"}}, Actions: []string{"read"}, Condition: `resource.id == "42"`}},
	}}
	draft := &authzv1.ValidatePolicySetRequest{Revision: req.Revision, PolicySet: req.PolicySet}
	validated, err := h.ValidatePolicySet(ctx, draft)
	require.NoError(t, err)
	require.Equal(t, int64(1), validated.GetRevision())
	saved, err := h.ReplacePolicySet(ctx, req)
	require.NoError(t, err)
	require.Equal(t, int64(2), saved.GetRevision())
	_, err = h.ValidatePolicySet(ctx, draft)
	require.Equal(t, codes.AlreadyExists, status.Code(err))
	_, err = h.ValidatePolicySet(ctx, &authzv1.ValidatePolicySetRequest{})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	out, err := h.GetPolicySet(ctx, &authzv1.GetPolicySetRequest{})
	require.NoError(t, err)
	require.Equal(t, "sales", out.GetPolicySet().GetResources()[0].GetSubjectSchema()["dept"].GetEnum()[0])
	require.Equal(t, "read", out.GetPolicySet().GetPolicies()[0].GetId())
	data := authzgrpc.NewHandler(svc.NewService(mgr))
	d, err := data.Check(ctx, &authzv1.CheckRequest{SubjectKind: "service", Subject: "bot", ResourceKind: "doc", Resource: "42", Action: "read"})
	require.NoError(t, err)
	require.True(t, d.GetAllowed())
	_, err = h.ReplacePolicySet(ctx, req)
	require.Equal(t, codes.AlreadyExists, status.Code(err))
	_, err = h.ReplacePolicySet(ctx, &authzv1.ReplacePolicySetRequest{Revision: 2, PolicySet: &authzv1.PolicySet{}})
	require.NoError(t, err)
}

func TestPolicyHistoryGRPC(t *testing.T) {
	ctx := t.Context()
	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(mem), cache.NoopNotifier{}, mgr.Invalidate)
	require.NoError(t, err)
	h := authzgrpc.NewControlHandler(ctrl)
	_, err = h.ReplacePolicySet(ctx, &authzv1.ReplacePolicySetRequest{Revision: 1, PolicySet: &authzv1.PolicySet{}})
	require.NoError(t, err)
	request := &authzv1.RollbackPolicySetRequest{Revision: 2, TargetRevision: 1}
	result, err := h.RollbackPolicySet(ctx, request)
	require.NoError(t, err)
	require.Equal(t, int64(3), result.GetRevision())
	_, err = h.RollbackPolicySet(ctx, request)
	require.Equal(t, codes.AlreadyExists, status.Code(err))
	out, err := h.GetPolicyVersion(ctx, &authzv1.GetPolicyVersionRequest{Revision: 3})
	require.NoError(t, err)
	require.NotNil(t, out.GetPolicySet())
	require.Equal(t, "rollback", out.GetVersion().GetOperation())
	require.Equal(t, int64(1), out.GetVersion().GetSourceRevision())
	page, err := h.ListPolicyVersions(ctx, &authzv1.ListPolicyVersionsRequest{Before: 3, Limit: 1})
	require.NoError(t, err)
	require.Len(t, page.GetVersions(), 1)
	require.Equal(t, int64(2), page.GetVersions()[0].GetRevision())
	_, err = h.GetPolicyVersion(ctx, &authzv1.GetPolicyVersionRequest{Revision: 9})
	require.Equal(t, codes.NotFound, status.Code(err))
}
