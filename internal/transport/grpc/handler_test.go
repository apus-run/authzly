package grpc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/internal/svc"
)

func TestHandler_GRPC(t *testing.T) {
	t.Parallel()

	eng, err := core.NewEngine()
	require.NoError(t, err)
	require.NoError(t, eng.RBAC().AddRoleForUser("acme", "alice", "viewer"))
	require.NoError(t, eng.RBAC().AddPolicy("acme", "viewer", "doc", "read"))
	require.NoError(t, eng.ABAC().AddPolicy(abac.Policy{
		ID:         "deny-secret",
		Tenant:     "acme",
		Resource:   "doc",
		Action:     "read",
		Effect:     abac.EffectDeny,
		Expression: `has(resource.classification) && resource.classification == "secret"`,
	}))

	h := NewHandler(svc.NewService(eng))

	// RBAC allow.
	resp, err := h.Check(context.Background(), &authzv1.CheckRequest{
		TenantId: "acme",
		Subject:  "alice",
		Resource: "doc",
		Action:   "read",
	})
	require.NoError(t, err)
	require.True(t, resp.GetAllowed())
	require.Equal(t, authzv1.DecisionEffect_DECISION_EFFECT_ALLOW, resp.GetEffect())

	// ABAC explicit deny override.
	attrs, err := structpb.NewStruct(map[string]any{"classification": "secret"})
	require.NoError(t, err)
	resp, err = h.Check(context.Background(), &authzv1.CheckRequest{
		TenantId:      "acme",
		Subject:       "alice",
		Resource:      "doc",
		Action:        "read",
		ResourceAttrs: attrs,
	})
	require.NoError(t, err)
	require.False(t, resp.GetAllowed())
	require.Equal(t, authzv1.DecisionEffect_DECISION_EFFECT_DENY, resp.GetEffect())
	require.Equal(t, "deny-secret", resp.GetMatchedPolicyId())

	// Invalid request returns InvalidArgument.
	_, err = h.Check(context.Background(), &authzv1.CheckRequest{Resource: "doc", Action: "read"})
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// Simulate returns evaluation outcome cleanly.
	sim, err := h.Simulate(context.Background(), &authzv1.SimulateRequest{
		Expression: `resource.classification == "secret"`,
		Input:      &authzv1.CheckRequest{ResourceAttrs: attrs},
	})
	require.NoError(t, err)
	require.True(t, sim.GetMatched())
	require.Empty(t, sim.GetError())
}
