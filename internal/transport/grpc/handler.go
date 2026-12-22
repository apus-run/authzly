// Package grpc implements the authz.v1.AuthzService and authz.v1.ControlService gRPC servers.
package grpc

import (
	"context"
	"errors"

	"github.com/apus-run/gala/pkg/errcode"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/svc"
)

type Handler struct {
	authzv1.UnimplementedAuthzServiceServer
	svc *svc.Service
}

func NewHandler(service *svc.Service) *Handler {
	return &Handler{svc: service}
}

// RegisterServices attaches AuthzService onto the gRPC server.
func (h *Handler) RegisterServices(registrar grpc.ServiceRegistrar) {
	authzv1.RegisterAuthzServiceServer(registrar, h)
}

func (h *Handler) Check(ctx context.Context, req *authzv1.CheckRequest) (*authzv1.CheckResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	input := fromProtoRequest(req)
	d, err := h.svc.Check(ctx, input)
	if err != nil {
		return nil, mapError(err)
	}
	return toProtoResponse(d, input.IsTyped()), nil
}

func (h *Handler) BatchCheck(ctx context.Context, req *authzv1.BatchCheckRequest) (*authzv1.BatchCheckResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	items := make([]core.Request, 0, len(req.GetItems()))
	for _, item := range req.GetItems() {
		items = append(items, fromProtoRequest(item))
	}
	decisions, err := h.svc.BatchCheck(ctx, items)
	if err != nil {
		return nil, mapError(err)
	}
	results := make([]*authzv1.CheckResponse, 0, len(decisions))
	for i, d := range decisions {
		results = append(results, toProtoResponse(d, items[i].IsTyped()))
	}
	return &authzv1.BatchCheckResponse{Results: results}, nil
}

func (h *Handler) Simulate(ctx context.Context, req *authzv1.SimulateRequest) (*authzv1.SimulateResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	input := fromProtoRequest(req.GetInput())
	matched, err := h.svc.Simulate(ctx, req.GetExpression(), input)
	if err != nil {
		if mapped := mapError(err); status.Code(mapped) != codes.InvalidArgument {
			return nil, mapped
		}
		return &authzv1.SimulateResponse{Matched: false, Error: err.Error()}, nil
	}
	return &authzv1.SimulateResponse{Matched: matched, Typed: input.IsTyped()}, nil
}

func (h *Handler) ListSubjectPermissions(ctx context.Context, req *authzv1.ListSubjectPermissionsRequest) (*authzv1.ListSubjectPermissionsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	res, err := h.svc.ListSubjectPermissions(ctx, req.GetTenantId(), req.GetSubject())
	if err != nil {
		return nil, mapError(err)
	}
	perms := make([]*authzv1.SubjectPermission, 0, len(res.Permissions))
	for _, p := range res.Permissions {
		perms = append(perms, &authzv1.SubjectPermission{
			Resource: p.Resource,
			Action:   p.Action,
			Effect:   p.Effect,
			Source:   p.Source,
		})
	}
	return &authzv1.ListSubjectPermissionsResponse{
		TenantId:    res.TenantID,
		Subject:     res.Subject,
		Roles:       res.Roles,
		Permissions: perms,
	}, nil
}

func fromProtoRequest(req *authzv1.CheckRequest) core.Request {
	if req == nil {
		return core.Request{}
	}
	return core.Request{
		TenantID:      req.GetTenantId(),
		SubjectKind:   req.GetSubjectKind(),
		ResourceKind:  req.GetResourceKind(),
		Subject:       req.GetSubject(),
		Resource:      req.GetResource(),
		Action:        req.GetAction(),
		SubjectAttrs:  structToMap(req.GetSubjectAttrs()),
		ResourceAttrs: structToMap(req.GetResourceAttrs()),
		ContextAttrs:  structToMap(req.GetContextAttrs()),
		Explain:       req.GetExplain(),
	}
}

func structToMap(s *structpb.Struct) map[string]any {
	if s == nil {
		return nil
	}
	return s.AsMap()
}

func toProtoResponse(d core.Decision, typed bool) *authzv1.CheckResponse {
	effect := authzv1.DecisionEffect_DECISION_EFFECT_DENY
	if d.Effect == core.EffectAllow {
		effect = authzv1.DecisionEffect_DECISION_EFFECT_ALLOW
	}
	return &authzv1.CheckResponse{
		Typed:           typed,
		Allowed:         d.Allowed,
		Effect:          effect,
		Reason:          d.Reason,
		Revision:        d.Revision,
		MatchedPolicyId: d.MatchedPolicyID,
		EvaluatedRules:  int32(d.EvaluatedRules),
		Trace:           d.Trace,
		Sources:         protoSources(d.Sources),
	}
}

func protoSources(sources []core.Source) []*authzv1.DecisionSource {
	if len(sources) == 0 {
		return nil
	}
	out := make([]*authzv1.DecisionSource, len(sources))
	for i := range sources {
		s := &sources[i]
		out[i] = &authzv1.DecisionSource{
			Layer: s.Layer, Kind: s.Kind, Outcome: s.Outcome, Effect: s.Effect,
			PolicyId: s.PolicyID, Principal: s.Principal, RolePath: s.RolePath, Resource: s.Resource, Action: s.Action,
		}
	}
	return out
}

func mapError(err error) error {
	var appErr *errcode.AppError
	if errors.As(err, &appErr) {
		switch appErr.HTTPStatus() {
		case 400:
			return status.Error(codes.InvalidArgument, appErr.Message())
		case 401:
			return status.Error(codes.Unauthenticated, appErr.Message())
		case 403:
			return status.Error(codes.PermissionDenied, appErr.Message())
		case 404:
			return status.Error(codes.NotFound, appErr.Message())
		case 409:
			return status.Error(codes.AlreadyExists, appErr.Message())
		case 429:
			return status.Error(codes.ResourceExhausted, appErr.Message())
		case 501:
			return status.Error(codes.Unimplemented, appErr.Message())
		case 503:
			return status.Error(codes.Unavailable, appErr.Message())
		}
	}
	return status.Error(codes.Internal, "authorization operation failed")
}
