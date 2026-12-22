// Package rest exposes HTTP JSON endpoints for authorization evaluation, simulation, and control-plane management.
package rest

import (
	"github.com/apus-run/gala/components/ginx"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/svc"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/httpx"
)

type Handler struct {
	svc *svc.Service
}

func NewHandler(service *svc.Service) *Handler {
	return &Handler{svc: service}
}

func (h *Handler) RegisterRoutes(r gin.IRouter, middlewares ...gin.HandlerFunc) {
	group := r.Group("/api/v1/authz", middlewares...)
	group.POST("/check", ginx.Handle(h.Check))
	group.POST("/batch-check", ginx.Handle(h.BatchCheck))
	group.POST("/simulate", ginx.Handle(h.Simulate))
	group.GET("/subjects/:id/permissions", ginx.Handle(h.ListSubjectPermissions))
}

type checkReq struct {
	SubjectKind   string         `json:"subject_kind"`
	ResourceKind  string         `json:"resource_kind"`
	TenantID      string         `json:"tenant_id"`
	Subject       string         `json:"subject"`
	Resource      string         `json:"resource"`
	Action        string         `json:"action"`
	SubjectAttrs  map[string]any `json:"subject_attrs"`
	ResourceAttrs map[string]any `json:"resource_attrs"`
	ContextAttrs  map[string]any `json:"context_attrs"`
	Explain       bool           `json:"explain"`
}

type checkDecision struct {
	Revision        int64         `json:"revision,omitempty"`
	Typed           bool          `json:"typed,omitempty"`
	Allowed         bool          `json:"allowed"`
	Effect          string        `json:"effect"`
	Reason          string        `json:"reason"`
	MatchedPolicyID string        `json:"matched_policy_id,omitempty"`
	EvaluatedRules  int           `json:"evaluated_rules"`
	Trace           []string      `json:"trace,omitempty"`
	Sources         []core.Source `json:"sources,omitempty"`
}

type batchCheckReq struct {
	Items []checkReq `json:"items"`
}

type simulateReq struct {
	Expression string   `json:"expression"`
	Input      checkReq `json:"input"`
}

func (h *Handler) Check(ctx *ginx.Context) {
	var body checkReq
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	input := toDomainRequest(body)
	decision, err := h.svc.Check(ctx.GetContext(), input)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", toDecisionDTO(decision, input.IsTyped()))
}

func (h *Handler) BatchCheck(ctx *ginx.Context) {
	var body batchCheckReq
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	items := make([]core.Request, 0, len(body.Items))
	for i := range body.Items {
		items = append(items, toDomainRequest(body.Items[i]))
	}
	decisions, err := h.svc.BatchCheck(ctx.GetContext(), items)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	results := make([]checkDecision, 0, len(decisions))
	for i, d := range decisions {
		results = append(results, toDecisionDTO(d, items[i].IsTyped()))
	}
	httpx.JSONOK(ctx, "OK", gin.H{"results": results})
}

func (h *Handler) Simulate(ctx *ginx.Context) {
	var body simulateReq
	if err := ctx.ShouldBindJSON(&body); err != nil {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid JSON body").Wrap(err))
		return
	}
	input := toDomainRequest(body.Input)
	matched, err := h.svc.Simulate(ctx.GetContext(), body.Expression, input)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	out := gin.H{"matched": matched}
	if input.IsTyped() {
		out["typed"] = true
	}
	httpx.JSONOK(ctx, "OK", out)
}

func (h *Handler) ListSubjectPermissions(ctx *ginx.Context) {
	subject := ctx.Context.Param("id")
	tenantID := ctx.Context.Query("tenant_id")
	res, err := h.svc.ListSubjectPermissions(ctx.GetContext(), tenantID, subject)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	perms := make([]gin.H, 0, len(res.Permissions))
	for _, p := range res.Permissions {
		perms = append(perms, gin.H{
			"resource": p.Resource,
			"action":   p.Action,
			"effect":   p.Effect,
			"source":   p.Source,
		})
	}
	httpx.JSONOK(ctx, "OK", gin.H{
		"tenant_id":   res.TenantID,
		"subject":     res.Subject,
		"roles":       res.Roles,
		"permissions": perms,
	})
}

func toDomainRequest(in checkReq) core.Request {
	return core.Request{
		TenantID:      in.TenantID,
		SubjectKind:   in.SubjectKind,
		ResourceKind:  in.ResourceKind,
		Subject:       in.Subject,
		Resource:      in.Resource,
		Action:        in.Action,
		SubjectAttrs:  in.SubjectAttrs,
		ResourceAttrs: in.ResourceAttrs,
		ContextAttrs:  in.ContextAttrs,
		Explain:       in.Explain,
	}
}

func toDecisionDTO(d core.Decision, typed bool) checkDecision {
	return checkDecision{
		Typed:           typed,
		Allowed:         d.Allowed,
		Effect:          string(d.Effect),
		Reason:          d.Reason,
		Revision:        d.Revision,
		MatchedPolicyID: d.MatchedPolicyID,
		EvaluatedRules:  d.EvaluatedRules,
		Trace:           d.Trace,
		Sources:         d.Sources,
	}
}
