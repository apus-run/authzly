package grpc

import (
	"context"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	authzv1 "github.com/apus-run/authzly/api/gen/proto/authz/v1"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/svc"
)

// ControlHandler implements authz.v1.ControlService.
type ControlHandler struct {
	authzv1.UnimplementedControlServiceServer
	svc *svc.ControlService
}

// NewControlHandler creates a gRPC control-plane handler.
func NewControlHandler(service *svc.ControlService) *ControlHandler {
	return &ControlHandler{svc: service}
}

// RegisterServices attaches ControlService onto the gRPC server.
func (h *ControlHandler) RegisterServices(registrar grpc.ServiceRegistrar) {
	authzv1.RegisterControlServiceServer(registrar, h)
}

func (h *ControlHandler) CreateTenant(ctx context.Context, req *authzv1.CreateTenantRequest) (*authzv1.CreateTenantResponse, error) {
	t, rev, err := h.svc.CreateTenant(ctx, domain.Tenant{
		ID:           req.GetId(),
		Name:         req.GetName(),
		DecisionMode: domain.DecisionMode(req.GetDecisionMode()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.CreateTenantResponse{Tenant: toProtoTenant(t), Revision: rev}, nil
}

func (h *ControlHandler) ListTenants(ctx context.Context, _ *authzv1.ListTenantsRequest) (*authzv1.ListTenantsResponse, error) {
	rows, err := h.svc.ListTenants(ctx)
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.Tenant, 0, len(rows))
	for _, r := range rows {
		out = append(out, toProtoTenant(r))
	}
	return &authzv1.ListTenantsResponse{Tenants: out}, nil
}

func (h *ControlHandler) UpdateTenant(ctx context.Context, req *authzv1.UpdateTenantRequest) (*authzv1.UpdateTenantResponse, error) {
	t, rev, err := h.svc.UpdateTenant(ctx, domain.Tenant{
		ID:           req.GetId(),
		Name:         req.GetName(),
		DecisionMode: domain.DecisionMode(req.GetDecisionMode()),
		Status:       domain.TenantStatus(req.GetStatus()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.UpdateTenantResponse{Tenant: toProtoTenant(t), Revision: rev}, nil
}

func (h *ControlHandler) CreateRole(ctx context.Context, req *authzv1.CreateRoleRequest) (*authzv1.CreateRoleResponse, error) {
	r, rev, err := h.svc.CreateRole(ctx, domain.Role{
		TenantID:    req.GetTenantId(),
		Code:        req.GetCode(),
		Name:        req.GetName(),
		Description: req.GetDescription(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.CreateRoleResponse{Role: toProtoRole(r), Revision: rev}, nil
}

func (h *ControlHandler) ListRoles(ctx context.Context, req *authzv1.ListRolesRequest) (*authzv1.ListRolesResponse, error) {
	rows, err := h.svc.ListRoles(ctx, req.GetTenantId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.Role, 0, len(rows))
	for _, r := range rows {
		out = append(out, toProtoRole(r))
	}
	return &authzv1.ListRolesResponse{Roles: out}, nil
}

func (h *ControlHandler) DeleteRole(ctx context.Context, req *authzv1.DeleteRoleRequest) (*authzv1.DeleteRoleResponse, error) {
	rev, err := h.svc.DeleteRole(ctx, req.GetTenantId(), req.GetCode())
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.DeleteRoleResponse{Revision: rev}, nil
}

func (h *ControlHandler) AddRoleInclusion(ctx context.Context, req *authzv1.AddRoleInclusionRequest) (*authzv1.AddRoleInclusionResponse, error) {
	rev, err := h.svc.AddRoleInclusion(ctx, req.GetTenantId(), req.GetParentRoleCode(), req.GetChildRoleCode())
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.AddRoleInclusionResponse{Revision: rev}, nil
}

func (h *ControlHandler) ListRoleInclusions(ctx context.Context, req *authzv1.ListRoleInclusionsRequest) (*authzv1.ListRoleInclusionsResponse, error) {
	rows, err := h.svc.ListRoleInclusions(ctx, req.GetTenantId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.RoleInclusion, 0, len(rows))
	for _, r := range rows {
		out = append(out, &authzv1.RoleInclusion{
			TenantId:       req.GetTenantId(),
			ParentRoleCode: r.ParentRoleCode,
			ChildRoleCode:  r.ChildRoleCode,
		})
	}
	return &authzv1.ListRoleInclusionsResponse{Inclusions: out}, nil
}

func (h *ControlHandler) RemoveRoleInclusion(ctx context.Context, req *authzv1.RemoveRoleInclusionRequest) (*authzv1.RemoveRoleInclusionResponse, error) {
	rev, err := h.svc.RemoveRoleInclusion(ctx, req.GetTenantId(), req.GetParentRoleCode(), req.GetChildRoleCode())
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.RemoveRoleInclusionResponse{Revision: rev}, nil
}

func (h *ControlHandler) AddRolePolicy(ctx context.Context, req *authzv1.AddRolePolicyRequest) (*authzv1.AddRolePolicyResponse, error) {
	rev, err := h.svc.AddRolePolicy(ctx, req.GetTenantId(), domain.RolePolicyRule{
		RoleCode: req.GetRoleCode(),
		Resource: req.GetResource(),
		Action:   req.GetAction(),
		Effect:   domain.Effect(req.GetEffect()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.AddRolePolicyResponse{Revision: rev}, nil
}

func (h *ControlHandler) ListRolePolicies(ctx context.Context, req *authzv1.ListRolePoliciesRequest) (*authzv1.ListRolePoliciesResponse, error) {
	rows, err := h.svc.ListRolePolicies(ctx, req.GetTenantId(), req.GetRoleCode())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.RolePolicy, 0, len(rows))
	for _, r := range rows {
		out = append(out, &authzv1.RolePolicy{
			TenantId: req.GetTenantId(),
			RoleCode: r.RoleCode,
			Resource: r.Resource,
			Action:   r.Action,
			Effect:   string(r.Effect),
		})
	}
	return &authzv1.ListRolePoliciesResponse{Policies: out}, nil
}

func (h *ControlHandler) RemoveRolePolicy(ctx context.Context, req *authzv1.RemoveRolePolicyRequest) (*authzv1.RemoveRolePolicyResponse, error) {
	rev, err := h.svc.RemoveRolePolicy(ctx, req.GetTenantId(), domain.RolePolicyRule{
		RoleCode: req.GetRoleCode(),
		Resource: req.GetResource(),
		Action:   req.GetAction(),
		Effect:   domain.Effect(req.GetEffect()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.RemoveRolePolicyResponse{Revision: rev}, nil
}

func (h *ControlHandler) AssignSubjectRole(ctx context.Context, req *authzv1.AssignSubjectRoleRequest) (*authzv1.AssignSubjectRoleResponse, error) {
	rev, err := h.svc.AssignSubjectRole(ctx, req.GetTenantId(), domain.SubjectRoleBinding{
		SubjectID: req.GetSubjectId(),
		RoleCode:  req.GetRoleCode(),
		ValidFrom: fromProtoTime(req.GetValidFrom()),
		ExpiresAt: fromProtoTime(req.GetExpiresAt()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.AssignSubjectRoleResponse{Revision: rev}, nil
}

func (h *ControlHandler) ListSubjectRoles(ctx context.Context, req *authzv1.ListSubjectRolesRequest) (*authzv1.ListSubjectRolesResponse, error) {
	rows, err := h.svc.ListSubjectRoles(ctx, req.GetTenantId(), req.GetSubjectId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.SubjectRole, 0, len(rows))
	for _, r := range rows {
		out = append(out, &authzv1.SubjectRole{
			TenantId:  req.GetTenantId(),
			SubjectId: r.SubjectID,
			RoleCode:  r.RoleCode,
			ValidFrom: toProtoTime(r.ValidFrom),
			ExpiresAt: toProtoTime(r.ExpiresAt),
		})
	}
	return &authzv1.ListSubjectRolesResponse{Bindings: out}, nil
}

func (h *ControlHandler) RevokeSubjectRole(ctx context.Context, req *authzv1.RevokeSubjectRoleRequest) (*authzv1.RevokeSubjectRoleResponse, error) {
	rev, err := h.svc.RevokeSubjectRole(ctx, req.GetTenantId(), req.GetSubjectId(), req.GetRoleCode())
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.RevokeSubjectRoleResponse{Revision: rev}, nil
}

func (h *ControlHandler) SetSubjectOverride(ctx context.Context, req *authzv1.SetSubjectOverrideRequest) (*authzv1.SetSubjectOverrideResponse, error) {
	rev, err := h.svc.SetSubjectOverride(ctx, req.GetTenantId(), domain.SubjectOverrideRule{
		SubjectID: req.GetSubjectId(),
		Resource:  req.GetResource(),
		Action:    req.GetAction(),
		Effect:    domain.Effect(req.GetEffect()),
		ValidFrom: fromProtoTime(req.GetValidFrom()),
		ExpiresAt: fromProtoTime(req.GetExpiresAt()),
		Reason:    req.GetReason(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.SetSubjectOverrideResponse{Revision: rev}, nil
}

func (h *ControlHandler) ListSubjectOverrides(ctx context.Context, req *authzv1.ListSubjectOverridesRequest) (*authzv1.ListSubjectOverridesResponse, error) {
	rows, err := h.svc.ListSubjectOverrides(ctx, req.GetTenantId(), req.GetSubjectId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.SubjectOverride, 0, len(rows))
	for _, r := range rows {
		out = append(out, &authzv1.SubjectOverride{
			TenantId:  req.GetTenantId(),
			SubjectId: r.SubjectID,
			Resource:  r.Resource,
			Action:    r.Action,
			Effect:    string(r.Effect),
			ValidFrom: toProtoTime(r.ValidFrom),
			ExpiresAt: toProtoTime(r.ExpiresAt),
			Reason:    r.Reason,
		})
	}
	return &authzv1.ListSubjectOverridesResponse{Overrides: out}, nil
}

func (h *ControlHandler) RemoveSubjectOverride(ctx context.Context, req *authzv1.RemoveSubjectOverrideRequest) (*authzv1.RemoveSubjectOverrideResponse, error) {
	rev, err := h.svc.RemoveSubjectOverride(ctx, req.GetTenantId(), req.GetSubjectId(), req.GetResource(), req.GetAction(), domain.Effect(req.GetEffect()))
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.RemoveSubjectOverrideResponse{Revision: rev}, nil
}

func (h *ControlHandler) CreateABACPolicy(ctx context.Context, req *authzv1.CreateABACPolicyRequest) (*authzv1.CreateABACPolicyResponse, error) {
	p, rev, err := h.svc.CreateABACPolicy(ctx, domain.ABACPolicy{
		ID:          req.GetId(),
		TenantID:    req.GetTenantId(),
		Name:        req.GetName(),
		Description: req.GetDescription(),
		Resource:    req.GetResource(),
		Action:      req.GetAction(),
		Effect:      domain.Effect(req.GetEffect()),
		Expression:  req.GetExpression(),
		Priority:    int(req.GetPriority()),
		Enabled:     req.GetEnabled(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.CreateABACPolicyResponse{Policy: toProtoABACPolicy(&p), Revision: rev}, nil
}

func (h *ControlHandler) ListABACPolicies(ctx context.Context, req *authzv1.ListABACPoliciesRequest) (*authzv1.ListABACPoliciesResponse, error) {
	rows, err := h.svc.ListABACPolicies(ctx, req.GetTenantId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.ABACPolicy, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoABACPolicy(&rows[i]))
	}
	return &authzv1.ListABACPoliciesResponse{Policies: out}, nil
}

func (h *ControlHandler) UpdateABACPolicy(ctx context.Context, req *authzv1.UpdateABACPolicyRequest) (*authzv1.UpdateABACPolicyResponse, error) {
	p, rev, err := h.svc.UpdateABACPolicy(ctx, domain.ABACPolicy{
		ID:          req.GetId(),
		TenantID:    req.GetTenantId(),
		Name:        req.GetName(),
		Description: req.GetDescription(),
		Resource:    req.GetResource(),
		Action:      req.GetAction(),
		Effect:      domain.Effect(req.GetEffect()),
		Expression:  req.GetExpression(),
		Priority:    int(req.GetPriority()),
		Enabled:     req.GetEnabled(),
	})
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.UpdateABACPolicyResponse{Policy: toProtoABACPolicy(&p), Revision: rev}, nil
}

func (h *ControlHandler) DeleteABACPolicy(ctx context.Context, req *authzv1.DeleteABACPolicyRequest) (*authzv1.DeleteABACPolicyResponse, error) {
	rev, err := h.svc.DeleteABACPolicy(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.DeleteABACPolicyResponse{Revision: rev}, nil
}

func toProtoTenant(t domain.Tenant) *authzv1.Tenant {
	return &authzv1.Tenant{
		Id:           t.ID,
		Name:         t.Name,
		DecisionMode: string(t.DecisionMode),
		Status:       string(t.Status),
	}
}

func toProtoRole(r domain.Role) *authzv1.Role {
	return &authzv1.Role{
		TenantId:    r.TenantID,
		Code:        r.Code,
		Name:        r.Name,
		Description: r.Description,
	}
}

func toProtoABACPolicy(p *domain.ABACPolicy) *authzv1.ABACPolicy {
	return &authzv1.ABACPolicy{
		Id:          p.ID,
		TenantId:    p.TenantID,
		Name:        p.Name,
		Description: p.Description,
		Resource:    p.Resource,
		Action:      p.Action,
		Effect:      string(p.Effect),
		Expression:  p.Expression,
		Priority:    int32(p.Priority),
		Enabled:     p.Enabled,
		Version:     int32(p.Version),
	}
}

func fromProtoTime(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	t := ts.AsTime().UTC()
	return &t
}

func toProtoTime(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func (h *ControlHandler) CreateApp(ctx context.Context, req *authzv1.CreateAppRequest) (*authzv1.CreateAppResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	app, rawKey, err := h.svc.CreateApp(ctx, req.GetTenantId(), req.GetName(), int(req.GetRateLimit()), fromProtoTime(req.GetExpiresAt()))
	if err != nil {
		return nil, mapError(err)
	}
	return &authzv1.CreateAppResponse{
		App:    toProtoApp(app),
		ApiKey: rawKey,
	}, nil
}

func (h *ControlHandler) ListApps(ctx context.Context, req *authzv1.ListAppsRequest) (*authzv1.ListAppsResponse, error) {
	rows, err := h.svc.ListApps(ctx, req.GetTenantId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.App, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoApp(rows[i]))
	}
	return &authzv1.ListAppsResponse{Apps: out}, nil
}

func (h *ControlHandler) RevokeApp(ctx context.Context, req *authzv1.RevokeAppRequest) (*authzv1.RevokeAppResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if err := h.svc.RevokeApp(ctx, req.GetTenantId(), req.GetKeyId()); err != nil {
		return nil, mapError(err)
	}
	return &authzv1.RevokeAppResponse{}, nil
}

func (h *ControlHandler) ListAuditLogs(ctx context.Context, req *authzv1.ListAuditLogsRequest) (*authzv1.ListAuditLogsResponse, error) {
	filter := domain.AuditLogFilter{
		RequestID: req.GetRequestId(), RequestMode: req.GetRequestMode(),
		TenantID:  req.GetTenantId(),
		SubjectID: req.GetSubjectId(),
		Effect:    req.GetEffect(),
		From:      fromProtoTime(req.GetFrom()),
		To:        fromProtoTime(req.GetTo()),
		Limit:     int(req.GetLimit()),
		Offset:    int(req.GetOffset()),
	}
	rows, err := h.svc.ListAuditLogs(ctx, filter)
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.AuditLog, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, &authzv1.AuditLog{
			RequestMode: r.RequestMode, SubjectKind: r.SubjectKind, SubjectRawId: r.SubjectRawID,
			ResourceKind: r.ResourceKind, ResourceRawId: r.ResourceRawID, Sources: protoSources(r.Sources),
			Id:              r.ID,
			TenantId:        r.TenantID,
			RequestId:       r.RequestID,
			SubjectId:       r.SubjectID,
			Resource:        r.Resource,
			Action:          r.Action,
			Allowed:         r.Allowed,
			Effect:          r.Effect,
			Reason:          r.Reason,
			Revision:        r.Revision,
			MatchedPolicyId: r.MatchedPolicyID,
			LatencyUs:       int32(r.LatencyUS),
			CreatedAt:       timestamppb.New(r.CreatedAt),
		})
	}
	return &authzv1.ListAuditLogsResponse{Logs: out}, nil
}

func toProtoApp(a domain.App) *authzv1.App {
	p := &authzv1.App{
		Id:        a.ID,
		TenantId:  a.TenantID,
		Name:      a.Name,
		KeyId:     a.KeyID,
		RateLimit: int32(a.RateLimit),
		Status:    string(a.Status),
	}
	if a.ExpiresAt != nil {
		p.ExpiresAt = timestamppb.New(*a.ExpiresAt)
	}
	if !a.CreatedAt.IsZero() {
		p.CreatedAt = timestamppb.New(a.CreatedAt)
	}
	return p
}

func (h *ControlHandler) UpsertAttributes(ctx context.Context, req *authzv1.UpsertAttributesRequest) (*authzv1.UpsertAttributesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	out, err := h.svc.UpsertAttributes(ctx, domain.AttributeSet{
		TenantID:   req.GetTenantId(),
		EntityType: domain.EntityType(req.GetEntityType()),
		EntityID:   req.GetEntityId(),
		Attrs:      structToMap(req.GetAttrs()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	p, err := toProtoAttributeSet(out)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encode attributes: %v", err)
	}
	return &authzv1.UpsertAttributesResponse{Attributes: p}, nil
}

func (h *ControlHandler) GetAttributes(ctx context.Context, req *authzv1.GetAttributesRequest) (*authzv1.GetAttributesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	out, err := h.svc.GetAttributes(ctx, req.GetTenantId(), domain.EntityType(req.GetEntityType()), req.GetEntityId())
	if err != nil {
		return nil, mapError(err)
	}
	p, err := toProtoAttributeSet(out)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encode attributes: %v", err)
	}
	return &authzv1.GetAttributesResponse{Attributes: p}, nil
}

func (h *ControlHandler) DeleteAttributes(ctx context.Context, req *authzv1.DeleteAttributesRequest) (*authzv1.DeleteAttributesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if err := h.svc.DeleteAttributes(ctx, req.GetTenantId(), domain.EntityType(req.GetEntityType()), req.GetEntityId()); err != nil {
		return nil, mapError(err)
	}
	return &authzv1.DeleteAttributesResponse{}, nil
}

func (h *ControlHandler) UpsertABACSchema(ctx context.Context, req *authzv1.UpsertABACSchemaRequest) (*authzv1.UpsertABACSchemaResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	out, err := h.svc.UpsertABACSchema(ctx, domain.ABACSchema{
		TenantID:       req.GetTenantId(),
		ResourceType:   req.GetResourceType(),
		SubjectSchema:  structToMap(req.GetSubjectSchema()),
		ResourceSchema: structToMap(req.GetResourceSchema()),
		EnvSchema:      structToMap(req.GetEnvSchema()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	p, err := toProtoABACSchema(out)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encode abac schema: %v", err)
	}
	return &authzv1.UpsertABACSchemaResponse{Schema: p}, nil
}

func (h *ControlHandler) GetABACSchema(ctx context.Context, req *authzv1.GetABACSchemaRequest) (*authzv1.GetABACSchemaResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	out, err := h.svc.GetABACSchema(ctx, req.GetTenantId(), req.GetResourceType())
	if err != nil {
		return nil, mapError(err)
	}
	p, err := toProtoABACSchema(out)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encode abac schema: %v", err)
	}
	return &authzv1.GetABACSchemaResponse{Schema: p}, nil
}

func (h *ControlHandler) ListABACSchemas(ctx context.Context, req *authzv1.ListABACSchemasRequest) (*authzv1.ListABACSchemasResponse, error) {
	rows, err := h.svc.ListABACSchemas(ctx, req.GetTenantId())
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.ABACSchema, 0, len(rows))
	for _, r := range rows {
		p, err := toProtoABACSchema(r)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "encode abac schema: %v", err)
		}
		out = append(out, p)
	}
	return &authzv1.ListABACSchemasResponse{Schemas: out}, nil
}

func mapToStruct(m map[string]any) (*structpb.Struct, error) {
	if len(m) == 0 {
		return structpb.NewStruct(map[string]any{})
	}
	return structpb.NewStruct(m)
}

func toProtoAttributeSet(a domain.AttributeSet) (*authzv1.AttributeSet, error) {
	st, err := mapToStruct(a.Attrs)
	if err != nil {
		return nil, err
	}
	p := &authzv1.AttributeSet{
		TenantId:   a.TenantID,
		EntityType: string(a.EntityType),
		EntityId:   a.EntityID,
		Attrs:      st,
	}
	if !a.UpdatedAt.IsZero() {
		p.UpdatedAt = timestamppb.New(a.UpdatedAt)
	}
	return p, nil
}

func toProtoABACSchema(s domain.ABACSchema) (*authzv1.ABACSchema, error) {
	subj, err := mapToStruct(s.SubjectSchema)
	if err != nil {
		return nil, err
	}
	res, err := mapToStruct(s.ResourceSchema)
	if err != nil {
		return nil, err
	}
	env, err := mapToStruct(s.EnvSchema)
	if err != nil {
		return nil, err
	}
	p := &authzv1.ABACSchema{
		Id:             s.ID,
		TenantId:       s.TenantID,
		ResourceType:   s.ResourceType,
		SubjectSchema:  subj,
		ResourceSchema: res,
		EnvSchema:      env,
		Version:        int32(s.Version),
	}
	if !s.CreatedAt.IsZero() {
		p.CreatedAt = timestamppb.New(s.CreatedAt)
	}
	if !s.UpdatedAt.IsZero() {
		p.UpdatedAt = timestamppb.New(s.UpdatedAt)
	}
	return p, nil
}

func (h *ControlHandler) ListOperationLogs(ctx context.Context, req *authzv1.ListOperationLogsRequest) (*authzv1.ListOperationLogsResponse, error) {
	rows, err := h.svc.ListOperationLogs(ctx, domain.AuditLogFilter{
		TenantID: req.GetTenantId(), RequestID: req.GetRequestId(), Actor: req.GetActor(), Operation: req.GetOperation(), Target: req.GetTarget(),
		From: fromProtoTime(req.GetFrom()), To: fromProtoTime(req.GetTo()), Limit: int(req.GetLimit()), Offset: int(req.GetOffset()),
	})
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*authzv1.OperationLog, len(rows))
	for i := range rows {
		r := &rows[i]
		out[i] = &authzv1.OperationLog{
			Id: r.ID, TenantId: r.TenantID, RequestId: r.RequestID, Actor: r.Actor, Operation: r.Operation,
			Target: r.Target, RoleCode: r.RoleCode, Resource: r.Resource, Action: r.Action, Effect: r.Effect, Result: r.Result,
			Revision: r.Revision, SourceRevision: r.SourceRevision, CreatedAt: timestamppb.New(r.CreatedAt),
		}
	}
	return &authzv1.ListOperationLogsResponse{Logs: out}, nil
}
