package grpc_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/internal/svc"
	authzgrpc "github.com/apus-run/authzly/internal/transport/grpc"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func TestReviewAndAuditGRPC(t *testing.T) {
	t.Parallel()
	ctx := reqctx.WithCaller(reqctx.WithRequestID(t.Context(), "review"), reqctx.Caller{KeyID: "ops", TenantID: "default"})
	mem := repo.NewMemoryStore()
	mgr, err := cache.NewTenantManager(mem)
	require.NoError(t, err)
	audit := repo.NewMemoryAuditStore()
	sink := svc.NewAuditCollector(audit, svc.AuditCollectorConfig{BufferSize: 4})
	control, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(mem), nil, mgr.Invalidate, svc.WithAuditStore(audit), svc.WithOperationRecorder(sink))
	require.NoError(t, err)
	h := authzgrpc.NewControlHandler(control)
	raw, err := os.ReadFile("../../../examples/policies/policy.json")
	require.NoError(t, err)
	doc := &authzv1.ReplacePolicySetRequest{}
	require.NoError(t, protojson.Unmarshal(raw, doc))
	published, err := h.ReplacePolicySet(ctx, doc)
	require.NoError(t, err)
	raw, err = os.ReadFile("../../../examples/policies/tests.json")
	require.NoError(t, err)
	suite := &authzv1.ScenarioSuite{}
	require.NoError(t, protojson.Unmarshal(raw, suite))
	doc.PolicySet.Policies[0].Condition = ""
	review := &authzv1.ReviewPolicySetRequest{Revision: published.GetRevision(), PolicySet: doc.PolicySet, Scenarios: suite}
	result, err := h.ReviewPolicySet(ctx, review)
	require.NoError(t, err)
	require.EqualValues(t, 3, result.GetScenarioCount())
	require.EqualValues(t, 1, result.GetFailed())
	require.EqualValues(t, 1, result.GetChanged())
	require.Equal(t, "deny", result.Results[1].Before.Effect)
	require.Equal(t, "allow", result.Results[1].After.Effect)
	require.False(t, result.Results[1].Passed)
	review.Revision--
	_, err = h.ReviewPolicySet(ctx, review)
	require.Equal(t, codes.AlreadyExists, status.Code(err))
	review.Revision++
	review.Scenarios.Cases[1].Allow = nil
	_, err = h.ReviewPolicySet(ctx, review)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	data := authzgrpc.NewHandler(svc.NewService(mgr, svc.WithAuditRecorder(sink)))
	_, err = data.Check(ctx, &authzv1.CheckRequest{Subject: "user:alice", Resource: "doc:42", Action: "read", Explain: true})
	require.NoError(t, err)
	sink.Shutdown()
	records, err := h.ListAuditLogs(ctx, &authzv1.ListAuditLogsRequest{RequestId: "review", RequestMode: "legacy"})
	require.NoError(t, err)
	require.Len(t, records.Logs, 1)
	require.Equal(t, "user:alice", records.Logs[0].SubjectRawId)
	require.Equal(t, "doc:42", records.Logs[0].ResourceRawId)
	require.Equal(t, "no_match", records.Logs[0].Sources[0].Outcome)
	ops, err := h.ListOperationLogs(ctx, &authzv1.ListOperationLogsRequest{Actor: "app:ops", RequestId: "review"})
	require.NoError(t, err)
	require.Len(t, ops.Logs, 1)
	require.Equal(t, "ReplacePolicySet", ops.Logs[0].Operation)
	require.Equal(t, published.Revision, ops.Logs[0].Revision)
	_, err = h.ListOperationLogs(ctx, &authzv1.ListOperationLogsRequest{TenantId: "other"})
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestEnforcedPublicationGRPC(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	gate, err := scenario.LoadGate([]scenario.Fixture{{Tenant: "default", File: "../../../examples/policies/tests.json"}})
	require.NoError(t, err)
	ctrl, err := svc.NewControlService(repo.NewMemoryPolicyAdminStore(repo.NewMemoryStore()), nil, nil, svc.WithRegressionGate(gate))
	require.NoError(t, err)
	h := authzgrpc.NewControlHandler(ctrl)
	raw, err := os.ReadFile("../../../examples/policies/policy.json")
	require.NoError(t, err)
	doc := &authzv1.ReplacePolicySetRequest{}
	require.NoError(t, protojson.Unmarshal(raw, doc))
	published, err := h.ReplacePolicySet(ctx, doc)
	require.NoError(t, err)
	doc.Revision = published.GetRevision()
	doc.PolicySet.Policies[0].Condition = ""
	_, err = h.ReplacePolicySet(ctx, doc)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = h.RollbackPolicySet(ctx, &authzv1.RollbackPolicySetRequest{TenantId: "default", Revision: doc.Revision, TargetRevision: 1})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRequiredAuditGRPC(t *testing.T) {
	t.Parallel()
	mgr, err := cache.NewTenantManager(repo.NewMemoryStore())
	require.NoError(t, err)
	sink := svc.NewAuditCollector(nil, svc.AuditCollectorConfig{Required: true})
	h := authzgrpc.NewHandler(svc.NewService(mgr, svc.WithAuditRecorder(sink)))
	req := &authzv1.CheckRequest{TenantId: "default", Subject: "alice", Resource: "doc", Action: "read"}
	d, err := h.Check(t.Context(), req)
	require.Nil(t, d)
	require.Equal(t, codes.Unavailable, status.Code(err))
	batch, err := h.BatchCheck(t.Context(), &authzv1.BatchCheckRequest{Items: []*authzv1.CheckRequest{req, req}})
	require.Nil(t, batch)
	require.Equal(t, codes.Unavailable, status.Code(err))
}
