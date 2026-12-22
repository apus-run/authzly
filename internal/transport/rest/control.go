package rest

import (
	"strconv"
	"time"

	"github.com/apus-run/gala/components/ginx"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/internal/transport/controlperm"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/httpx"
)

const revisionKey = "revision"

// ControlHandler exposes /api/v1/admin/* control-plane HTTP endpoints.
type ControlHandler struct {
	svc *svc.ControlService
}

// NewControlHandler creates a REST control-plane handler.
func NewControlHandler(service *svc.ControlService) *ControlHandler {
	return &ControlHandler{svc: service}
}

// RegisterAccess exposes only the caller's own HTTP capabilities. Real operations
// still pass through both middleware checks on every request.
func (h *ControlHandler) RegisterAccess(r gin.IRouter, auth *svc.Authenticator) {
	ops := controlperm.HTTPOperations(auth != nil && auth.UnifiedControl)
	r.GET("/api/v1/authz/control-access", AuthMiddleware(auth), ginx.Handle(func(ctx *ginx.Context) {
		ctx.Header("Cache-Control", "no-store")
		access, err := h.svc.ControlAccess(ctx.GetContext(), auth, ctx.Context.Query("tenant_id"), ops)
		if err != nil {
			_ = ctx.Error(err)
			return
		}
		httpx.JSONOK(ctx, "OK", access)
	}))
}

// RegisterRoutes mounts all control-plane routes under /api/v1/admin.
func (h *ControlHandler) RegisterRoutes(r gin.IRouter, middlewares ...gin.HandlerFunc) {
	admin := r.Group("/api/v1/admin", middlewares...)
	admin.GET("/policy-set", ginx.Handle(h.GetPolicySet))
	admin.PUT("/policy-set", ginx.Handle(h.ReplacePolicySet))
	admin.POST("/policy-set/validate", ginx.Handle(h.ValidatePolicySet))
	admin.POST("/policy-set/review", ginx.Handle(h.ReviewPolicySet))
	admin.GET("/policy-set/versions", ginx.Handle(h.ListPolicyVersions))
	admin.GET("/policy-set/versions/:revision", ginx.Handle(h.GetPolicyVersion))
	admin.POST("/policy-set/rollback", ginx.Handle(h.RollbackPolicySet))

	admin.POST("/tenants", ginx.Handle(h.CreateTenant))
	admin.GET("/tenants", ginx.Handle(h.ListTenants))
	admin.PATCH("/tenants/:id", ginx.Handle(h.UpdateTenant))

	admin.POST("/roles", ginx.Handle(h.CreateRole))
	admin.GET("/roles", ginx.Handle(h.ListRoles))
	admin.DELETE("/roles/:code", ginx.Handle(h.DeleteRole))

	admin.POST("/role-inclusions", ginx.Handle(h.AddRoleInclusion))
	admin.GET("/role-inclusions", ginx.Handle(h.ListRoleInclusions))
	admin.DELETE("/role-inclusions", ginx.Handle(h.RemoveRoleInclusion))

	admin.POST("/roles/:code/policies", ginx.Handle(h.AddRolePolicy))
	admin.GET("/roles/:code/policies", ginx.Handle(h.ListRolePolicies))
	admin.GET("/roles/policies", ginx.Handle(h.ListRolePolicies))
	admin.DELETE("/roles/:code/policies", ginx.Handle(h.RemoveRolePolicy))

	admin.POST("/subject-roles", ginx.Handle(h.AssignSubjectRole))
	admin.GET("/subject-roles", ginx.Handle(h.ListSubjectRoles))
	admin.DELETE("/subject-roles", ginx.Handle(h.RevokeSubjectRole))

	admin.POST("/subject-overrides", ginx.Handle(h.SetSubjectOverride))
	admin.GET("/subject-overrides", ginx.Handle(h.ListSubjectOverrides))
	admin.DELETE("/subject-overrides", ginx.Handle(h.RemoveSubjectOverride))

	admin.POST("/abac-policies", ginx.Handle(h.CreateABACPolicy))
	admin.GET("/abac-policies", ginx.Handle(h.ListABACPolicies))
	admin.PATCH("/abac-policies/:id", ginx.Handle(h.UpdateABACPolicy))
	admin.DELETE("/abac-policies/:id", ginx.Handle(h.DeleteABACPolicy))

	admin.POST("/tenants/:tid/apps", ginx.Handle(h.CreateApp))
	admin.GET("/tenants/:tid/apps", ginx.Handle(h.ListApps))
	admin.DELETE("/tenants/:tid/apps/:key_id", ginx.Handle(h.RevokeApp))

	admin.GET("/audit-logs", ginx.Handle(h.ListAuditLogs))
	admin.GET("/audit-logs/operations", ginx.Handle(h.ListOperationLogs))

	admin.PUT("/attributes/:entity_type/:entity_id", ginx.Handle(h.UpsertAttributes))
	admin.GET("/attributes/:entity_type/:entity_id", ginx.Handle(h.GetAttributes))
	admin.DELETE("/attributes/:entity_type/:entity_id", ginx.Handle(h.DeleteAttributes))

	admin.PUT("/abac-schemas/:resource_type", ginx.Handle(h.UpsertABACSchema))
	admin.GET("/abac-schemas/:resource_type", ginx.Handle(h.GetABACSchema))
	admin.GET("/abac-schemas", ginx.Handle(h.ListABACSchemas))
}

func (h *ControlHandler) CreateTenant(ctx *ginx.Context) {
	var body struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		DecisionMode string `json:"decision_mode"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	t, rev, err := h.svc.CreateTenant(ctx.GetContext(), domain.Tenant{
		ID:           body.ID,
		Name:         body.Name,
		DecisionMode: domain.DecisionMode(body.DecisionMode),
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"tenant": t, revisionKey: rev})
}

func (h *ControlHandler) ListTenants(ctx *ginx.Context) {
	rows, err := h.svc.ListTenants(ctx.GetContext())
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"tenants": rows})
}

func (h *ControlHandler) UpdateTenant(ctx *ginx.Context) {
	var body struct {
		Name         string `json:"name"`
		DecisionMode string `json:"decision_mode"`
		Status       string `json:"status"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	t, rev, err := h.svc.UpdateTenant(ctx.GetContext(), domain.Tenant{
		ID:           ctx.Context.Param("id"),
		Name:         body.Name,
		DecisionMode: domain.DecisionMode(body.DecisionMode),
		Status:       domain.TenantStatus(body.Status),
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"tenant": t, revisionKey: rev})
}

func (h *ControlHandler) CreateRole(ctx *ginx.Context) {
	var body struct {
		TenantID    string `json:"tenant_id"`
		Code        string `json:"code"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	role, rev, err := h.svc.CreateRole(ctx.GetContext(), domain.Role{
		TenantID:    body.TenantID,
		Code:        body.Code,
		Name:        body.Name,
		Description: body.Description,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"role": role, revisionKey: rev})
}

func (h *ControlHandler) ListRoles(ctx *ginx.Context) {
	rows, err := h.svc.ListRoles(ctx.GetContext(), ctx.Context.Query("tenant_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"roles": rows})
}

func (h *ControlHandler) DeleteRole(ctx *ginx.Context) {
	rev, err := h.svc.DeleteRole(ctx.GetContext(), ctx.Context.Query("tenant_id"), ctx.Context.Param("code"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) AddRoleInclusion(ctx *ginx.Context) {
	var body struct {
		TenantID       string `json:"tenant_id"`
		ParentRoleCode string `json:"parent_role_code"`
		ChildRoleCode  string `json:"child_role_code"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.AddRoleInclusion(ctx.GetContext(), body.TenantID, body.ParentRoleCode, body.ChildRoleCode)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) ListRoleInclusions(ctx *ginx.Context) {
	rows, err := h.svc.ListRoleInclusions(ctx.GetContext(), ctx.Context.Query("tenant_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"inclusions": rows})
}

func (h *ControlHandler) RemoveRoleInclusion(ctx *ginx.Context) {
	var body struct {
		TenantID       string `json:"tenant_id"`
		ParentRoleCode string `json:"parent_role_code"`
		ChildRoleCode  string `json:"child_role_code"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.RemoveRoleInclusion(ctx.GetContext(), body.TenantID, body.ParentRoleCode, body.ChildRoleCode)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) AddRolePolicy(ctx *ginx.Context) {
	var body struct {
		TenantID string `json:"tenant_id"`
		Resource string `json:"resource"`
		Action   string `json:"action"`
		Effect   string `json:"effect"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.AddRolePolicy(ctx.GetContext(), body.TenantID, domain.RolePolicyRule{
		RoleCode: ctx.Context.Param("code"),
		Resource: body.Resource,
		Action:   body.Action,
		Effect:   domain.Effect(body.Effect),
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) ListRolePolicies(ctx *ginx.Context) {
	rows, err := h.svc.ListRolePolicies(ctx.GetContext(), ctx.Context.Query("tenant_id"), ctx.Context.Param("code"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"policies": rows})
}

func (h *ControlHandler) RemoveRolePolicy(ctx *ginx.Context) {
	var body struct {
		TenantID string `json:"tenant_id"`
		Resource string `json:"resource"`
		Action   string `json:"action"`
		Effect   string `json:"effect"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.RemoveRolePolicy(ctx.GetContext(), body.TenantID, domain.RolePolicyRule{
		RoleCode: ctx.Context.Param("code"),
		Resource: body.Resource,
		Action:   body.Action,
		Effect:   domain.Effect(body.Effect),
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) AssignSubjectRole(ctx *ginx.Context) {
	var body struct {
		TenantID  string     `json:"tenant_id"`
		SubjectID string     `json:"subject_id"`
		RoleCode  string     `json:"role_code"`
		ValidFrom *time.Time `json:"valid_from"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.AssignSubjectRole(ctx.GetContext(), body.TenantID, domain.SubjectRoleBinding{
		SubjectID: body.SubjectID,
		RoleCode:  body.RoleCode,
		ValidFrom: body.ValidFrom,
		ExpiresAt: body.ExpiresAt,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) ListSubjectRoles(ctx *ginx.Context) {
	rows, err := h.svc.ListSubjectRoles(ctx.GetContext(), ctx.Context.Query("tenant_id"), ctx.Context.Query("subject_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"bindings": rows})
}

func (h *ControlHandler) RevokeSubjectRole(ctx *ginx.Context) {
	var body struct {
		TenantID  string `json:"tenant_id"`
		SubjectID string `json:"subject_id"`
		RoleCode  string `json:"role_code"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.RevokeSubjectRole(ctx.GetContext(), body.TenantID, body.SubjectID, body.RoleCode)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) SetSubjectOverride(ctx *ginx.Context) {
	var body struct {
		TenantID  string     `json:"tenant_id"`
		SubjectID string     `json:"subject_id"`
		Resource  string     `json:"resource"`
		Action    string     `json:"action"`
		Effect    string     `json:"effect"`
		ValidFrom *time.Time `json:"valid_from"`
		ExpiresAt *time.Time `json:"expires_at"`
		Reason    string     `json:"reason"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.SetSubjectOverride(ctx.GetContext(), body.TenantID, domain.SubjectOverrideRule{
		SubjectID: body.SubjectID,
		Resource:  body.Resource,
		Action:    body.Action,
		Effect:    domain.Effect(body.Effect),
		ValidFrom: body.ValidFrom,
		ExpiresAt: body.ExpiresAt,
		Reason:    body.Reason,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) ListSubjectOverrides(ctx *ginx.Context) {
	rows, err := h.svc.ListSubjectOverrides(ctx.GetContext(), ctx.Context.Query("tenant_id"), ctx.Context.Query("subject_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"overrides": rows})
}

func (h *ControlHandler) RemoveSubjectOverride(ctx *ginx.Context) {
	var body struct {
		TenantID  string `json:"tenant_id"`
		SubjectID string `json:"subject_id"`
		Resource  string `json:"resource"`
		Action    string `json:"action"`
		Effect    string `json:"effect"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	rev, err := h.svc.RemoveSubjectOverride(ctx.GetContext(), body.TenantID, body.SubjectID, body.Resource, body.Action, domain.Effect(body.Effect))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) CreateABACPolicy(ctx *ginx.Context) {
	var body struct {
		ID          string `json:"id"`
		TenantID    string `json:"tenant_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Resource    string `json:"resource"`
		Action      string `json:"action"`
		Effect      string `json:"effect"`
		Expression  string `json:"expression"`
		Priority    int    `json:"priority"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	policy, rev, err := h.svc.CreateABACPolicy(ctx.GetContext(), domain.ABACPolicy{
		ID:          body.ID,
		TenantID:    body.TenantID,
		Name:        body.Name,
		Description: body.Description,
		Resource:    body.Resource,
		Action:      body.Action,
		Effect:      domain.Effect(body.Effect),
		Expression:  body.Expression,
		Priority:    body.Priority,
		Enabled:     enabled,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"policy": policy, revisionKey: rev})
}

func (h *ControlHandler) ListABACPolicies(ctx *ginx.Context) {
	rows, err := h.svc.ListABACPolicies(ctx.GetContext(), ctx.Context.Query("tenant_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"policies": rows})
}

func (h *ControlHandler) UpdateABACPolicy(ctx *ginx.Context) {
	var body struct {
		TenantID    string `json:"tenant_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Resource    string `json:"resource"`
		Action      string `json:"action"`
		Effect      string `json:"effect"`
		Expression  string `json:"expression"`
		Priority    int    `json:"priority"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	policy, rev, err := h.svc.UpdateABACPolicy(ctx.GetContext(), domain.ABACPolicy{
		ID:          ctx.Context.Param("id"),
		TenantID:    body.TenantID,
		Name:        body.Name,
		Description: body.Description,
		Resource:    body.Resource,
		Action:      body.Action,
		Effect:      domain.Effect(body.Effect),
		Expression:  body.Expression,
		Priority:    body.Priority,
		Enabled:     enabled,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"policy": policy, revisionKey: rev})
}

func (h *ControlHandler) DeleteABACPolicy(ctx *ginx.Context) {
	rev, err := h.svc.DeleteABACPolicy(ctx.GetContext(), ctx.Context.Query("tenant_id"), ctx.Context.Param("id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func (h *ControlHandler) CreateApp(ctx *ginx.Context) {
	var body struct {
		Name      string     `json:"name"`
		RateLimit int        `json:"rate_limit"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	app, rawKey, err := h.svc.CreateApp(ctx.GetContext(), ctx.Context.Param("tid"), body.Name, body.RateLimit, body.ExpiresAt)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	ctx.Header("Cache-Control", "no-store")
	httpx.JSONOK(ctx, "OK", gin.H{"app": app, "api_key": rawKey})
}

func (h *ControlHandler) ListApps(ctx *ginx.Context) {
	rows, err := h.svc.ListApps(ctx.GetContext(), ctx.Context.Param("tid"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"apps": rows})
}

func (h *ControlHandler) RevokeApp(ctx *ginx.Context) {
	if err := h.svc.RevokeApp(ctx.GetContext(), ctx.Context.Param("tid"), ctx.Context.Param("key_id")); err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"revoked": true})
}

func auditFilter(ctx *ginx.Context) (domain.AuditLogFilter, error) {
	c := ctx.Context
	f := domain.AuditLogFilter{TenantID: c.Query("tenant_id"), RequestID: c.Query("request_id")}
	for name, target := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		if raw := c.Query(name); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil {
				return f, errno.ErrInvalidArgument.WithMessage(name + " must be an integer")
			}
			*target = value
		}
	}
	for name, target := range map[string]**time.Time{"from": &f.From, "to": &f.To} {
		if raw := c.Query(name); raw != "" {
			ts, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return f, errno.ErrInvalidArgument.WithMessage(name + " must be RFC3339 timestamp")
			}
			*target = &ts
		}
	}
	return f, nil
}

func (h *ControlHandler) ListAuditLogs(ctx *ginx.Context) {
	f, err := auditFilter(ctx)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	f.SubjectID = ctx.Context.Query("subject_id")
	f.RequestMode = ctx.Context.Query("request_mode")
	f.Effect = ctx.Context.Query("effect")
	rows, err := h.svc.ListAuditLogs(ctx.GetContext(), f)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"logs": rows})
}

func (h *ControlHandler) ListOperationLogs(ctx *ginx.Context) {
	f, err := auditFilter(ctx)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	f.Actor = ctx.Context.Query("actor")
	f.Target = ctx.Context.Query("target")
	f.Operation = ctx.Context.Query("operation")
	rows, err := h.svc.ListOperationLogs(ctx.GetContext(), f)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"logs": rows})
}

func (h *ControlHandler) UpsertAttributes(ctx *ginx.Context) {
	var body struct {
		TenantID string         `json:"tenant_id"`
		Attrs    map[string]any `json:"attrs"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	tenantID := body.TenantID
	if tenantID == "" {
		tenantID = ctx.Context.Query("tenant_id")
	}
	out, err := h.svc.UpsertAttributes(ctx.GetContext(), domain.AttributeSet{
		TenantID:   tenantID,
		EntityType: domain.EntityType(ctx.Context.Param("entity_type")),
		EntityID:   ctx.Context.Param("entity_id"),
		Attrs:      body.Attrs,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"attributes": out})
}

func (h *ControlHandler) GetAttributes(ctx *ginx.Context) {
	out, err := h.svc.GetAttributes(
		ctx.GetContext(),
		ctx.Context.Query("tenant_id"),
		domain.EntityType(ctx.Context.Param("entity_type")),
		ctx.Context.Param("entity_id"),
	)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"attributes": out})
}

func (h *ControlHandler) DeleteAttributes(ctx *ginx.Context) {
	err := h.svc.DeleteAttributes(
		ctx.GetContext(),
		ctx.Context.Query("tenant_id"),
		domain.EntityType(ctx.Context.Param("entity_type")),
		ctx.Context.Param("entity_id"),
	)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"deleted": true})
}

func (h *ControlHandler) UpsertABACSchema(ctx *ginx.Context) {
	var body struct {
		TenantID       string         `json:"tenant_id"`
		SubjectSchema  map[string]any `json:"subject_schema"`
		ResourceSchema map[string]any `json:"resource_schema"`
		EnvSchema      map[string]any `json:"env_schema"`
	}
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	tenantID := body.TenantID
	if tenantID == "" {
		tenantID = ctx.Context.Query("tenant_id")
	}
	out, err := h.svc.UpsertABACSchema(ctx.GetContext(), domain.ABACSchema{
		TenantID:       tenantID,
		ResourceType:   ctx.Context.Param("resource_type"),
		SubjectSchema:  body.SubjectSchema,
		ResourceSchema: body.ResourceSchema,
		EnvSchema:      body.EnvSchema,
	})
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"schema": out})
}

func (h *ControlHandler) GetABACSchema(ctx *ginx.Context) {
	out, err := h.svc.GetABACSchema(
		ctx.GetContext(),
		ctx.Context.Query("tenant_id"),
		ctx.Context.Param("resource_type"),
	)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"schema": out})
}

func (h *ControlHandler) ListABACSchemas(ctx *ginx.Context) {
	rows, err := h.svc.ListABACSchemas(ctx.GetContext(), ctx.Context.Query("tenant_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"schemas": rows})
}
