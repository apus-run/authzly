package authzsdk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
)

// A previous server version accepts unknown protobuf fields but checks only the old IDs.
type legacyRPC struct{ authzv1.AuthzServiceClient }

func (legacyRPC) Check(context.Context, *authzv1.CheckRequest, ...grpc.CallOption) (*authzv1.CheckResponse, error) {
	return &authzv1.CheckResponse{Allowed: true, Effect: authzv1.DecisionEffect_DECISION_EFFECT_ALLOW}, nil
}

func (legacyRPC) BatchCheck(context.Context, *authzv1.BatchCheckRequest, ...grpc.CallOption) (*authzv1.BatchCheckResponse, error) {
	return &authzv1.BatchCheckResponse{Results: []*authzv1.CheckResponse{{Allowed: true}}}, nil
}

func (legacyRPC) Simulate(context.Context, *authzv1.SimulateRequest, ...grpc.CallOption) (*authzv1.SimulateResponse, error) {
	return &authzv1.SimulateResponse{Matched: true}, nil
}

func TestLegacyServerDoesNotGrantTypedRequests(t *testing.T) {
	t.Parallel()
	client := &Client{rpc: legacyRPC{}}
	request := core.Request{Subject: "a", Resource: "42", Action: "read"}
	d, err := client.Check(t.Context(), request)
	require.NoError(t, err)
	require.True(t, d.Allowed)
	require.Zero(t, d.Revision)
	request.SubjectKind = "user"
	request.ResourceKind = "doc"
	d, err = client.Check(t.Context(), request)
	require.ErrorIs(t, err, ErrTypedUnsupported)
	require.False(t, d.Allowed)
	_, err = client.BatchCheck(t.Context(), []core.Request{request})
	require.ErrorIs(t, err, ErrTypedUnsupported)
	_, err = client.Simulate(t.Context(), "true", request)
	require.ErrorIs(t, err, ErrTypedUnsupported)
}

func TestPartialKindsNeverReachLegacyServer(t *testing.T) {
	t.Parallel()
	client := &Client{rpc: legacyRPC{}}
	req := core.Request{SubjectKind: "user", Subject: "alice", Resource: "doc:42", Action: "read"}
	d, err := client.Check(t.Context(), req)
	require.ErrorIs(t, err, core.ErrInvalidInput)
	require.False(t, d.Allowed)
	batch, err := client.BatchCheck(t.Context(), []core.Request{req})
	require.ErrorIs(t, err, core.ErrInvalidInput)
	require.Nil(t, batch)
	matched, err := client.Simulate(t.Context(), "true", req)
	require.ErrorIs(t, err, core.ErrInvalidInput)
	require.False(t, matched)
}

func TestDecisionMetadata(t *testing.T) {
	resp := &authzv1.CheckResponse{Revision: 93, Trace: []string{"decision: deny"}, MatchedPolicyId: "stop", Effect: authzv1.DecisionEffect_DECISION_EFFECT_DENY}
	d := fromProtoDecision(resp)
	require.Equal(t, int64(93), d.Revision)
	require.Equal(t, resp.Trace, d.Trace)
	require.Equal(t, "stop", d.MatchedPolicyID)
	require.False(t, d.Allowed)
}
