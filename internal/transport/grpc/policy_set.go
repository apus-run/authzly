package grpc

import (
	"context"
	"encoding/json"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/scenario"
)

func (h *ControlHandler) GetPolicySet(ctx context.Context, req *authzv1.GetPolicySetRequest) (*authzv1.GetPolicySetResponse, error) {
	set, rev, err := h.svc.GetPolicySet(ctx, req.GetTenantId())
	if err != nil {
		return nil, mapError(err)
	}
	out, err := encodePolicySet(set)
	if err != nil {
		return nil, err
	}
	return &authzv1.GetPolicySetResponse{PolicySet: out, Revision: rev}, nil
}

func encodePolicySet(set policy.Set) (*authzv1.PolicySet, error) {
	raw, err := json.Marshal(set)
	out := &authzv1.PolicySet{}
	if err != nil || protojson.Unmarshal(raw, out) != nil {
		return nil, status.Error(codes.Internal, "cannot encode policy set")
	}
	return out, nil
}

func decodePolicySet(input *authzv1.PolicySet) (policy.Set, error) {
	if input == nil {
		return policy.Set{}, status.Error(codes.InvalidArgument, "policy_set required")
	}
	// Use the same field names and RFC 3339 timestamps as the HTTP and storage documents.
	opts := protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}
	raw, err := opts.Marshal(input)
	var set policy.Set
	if err != nil || json.Unmarshal(raw, &set) != nil {
		return policy.Set{}, status.Error(codes.InvalidArgument, "invalid policy set")
	}
	return set, nil
}

func (h *ControlHandler) ValidatePolicySet(ctx context.Context, req *authzv1.ValidatePolicySetRequest) (*authzv1.ValidatePolicySetResponse, error) {
	set, err := decodePolicySet(req.GetPolicySet())
	if err != nil {
		return nil, err
	}
	if checkErr := h.svc.ValidatePolicySet(ctx, req.GetTenantId(), req.GetRevision(), set); checkErr != nil {
		return nil, mapError(checkErr)
	}
	return &authzv1.ValidatePolicySetResponse{Revision: req.GetRevision()}, nil
}

func (h *ControlHandler) ReplacePolicySet(ctx context.Context, req *authzv1.ReplacePolicySetRequest) (*authzv1.ReplacePolicySetResponse, error) {
	set, err := decodePolicySet(req.GetPolicySet())
	if err != nil {
		return nil, err
	}
	rev, err := h.svc.ReplacePolicySet(ctx, req.GetTenantId(), req.GetRevision(), set)
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.ReplacePolicySetResponse{Revision: rev}, nil
}

func encodeVersion(v domain.PolicyVersion) *authzv1.PolicyVersion {
	return &authzv1.PolicyVersion{TenantId: v.TenantID, Revision: v.Revision, Operation: v.Operation, SourceRevision: v.SourceRevision, Actor: v.Actor, RequestId: v.RequestID, CreatedAt: timestamppb.New(v.CreatedAt)}
}

func (h *ControlHandler) ListPolicyVersions(ctx context.Context, req *authzv1.ListPolicyVersionsRequest) (*authzv1.ListPolicyVersionsResponse, error) {
	versions, err := h.svc.ListPolicyVersions(ctx, req.GetTenantId(), req.GetBefore(), int(req.GetLimit()))
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.PolicyVersion, len(versions))
	for i, v := range versions {
		out[i] = encodeVersion(v)
	}
	return &authzv1.ListPolicyVersionsResponse{Versions: out}, nil
}

func (h *ControlHandler) GetPolicyVersion(ctx context.Context, req *authzv1.GetPolicyVersionRequest) (*authzv1.GetPolicyVersionResponse, error) {
	release, err := h.svc.GetPolicyVersion(ctx, req.GetTenantId(), req.GetRevision())
	if err != nil {
		return nil, mapError(err)
	}
	set, err := encodePolicySet(release.Set)
	if err != nil {
		return nil, err
	}
	return &authzv1.GetPolicyVersionResponse{Version: encodeVersion(release.PolicyVersion), PolicySet: set}, nil
}

func (h *ControlHandler) RollbackPolicySet(ctx context.Context, req *authzv1.RollbackPolicySetRequest) (*authzv1.RollbackPolicySetResponse, error) {
	rev, err := h.svc.RollbackPolicySet(ctx, req.GetTenantId(), req.GetRevision(), req.GetTargetRevision())
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.RollbackPolicySetResponse{Revision: rev}, nil
}

func (h *ControlHandler) ReviewPolicySet(ctx context.Context, req *authzv1.ReviewPolicySetRequest) (*authzv1.ReviewPolicySetResponse, error) {
	set, err := decodePolicySet(req.GetPolicySet())
	if err != nil {
		return nil, err
	}
	opts := protojson.MarshalOptions{UseProtoNames: true}
	raw, err := opts.Marshal(req.GetScenarios())
	var suite scenario.Suite
	if err != nil || json.Unmarshal(raw, &suite) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid scenario suite")
	}
	report, err := h.svc.ReviewPolicySet(ctx, req.GetTenantId(), req.GetRevision(), set, suite)
	if err != nil {
		return nil, mapError(err)
	}
	results := make([]*authzv1.ScenarioResult, len(report.Results))
	for i, r := range report.Results {
		results[i] = &authzv1.ScenarioResult{
			Name: r.Name, Changed: r.Changed, Passed: r.Passed,
			Before: &authzv1.ScenarioOutcome{Effect: r.Before.Effect, MatchedPolicyId: r.Before.Matched},
			After:  &authzv1.ScenarioOutcome{Effect: r.After.Effect, MatchedPolicyId: r.After.Matched},
		}
	}
	return &authzv1.ReviewPolicySetResponse{
		TenantId: report.TenantID, Revision: report.Revision,
		EvaluatedAt: timestamppb.New(report.EvaluatedAt), ScenarioCount: int32(report.Count), Changed: int32(report.Changed), Failed: int32(report.Failed), Results: results,
	}, nil
}
