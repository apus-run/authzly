package rest

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/apus-run/gala/components/ginx"
	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/httpx"
)

func (h *ControlHandler) GetPolicySet(ctx *ginx.Context) {
	set, rev, err := h.svc.GetPolicySet(ctx.GetContext(), ctx.Context.Query("tenant_id"))
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev, "policy_set": set})
}

type policyDocument struct {
	TenantID string     `json:"tenant_id"`
	Revision int64      `json:"revision"`
	Set      policy.Set `json:"policy_set"`
}

func (h *ControlHandler) ValidatePolicySet(ctx *ginx.Context) {
	var body policyDocument
	if !decodePolicyDocument(ctx.Request.Body, &body) {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid policy set document"))
		return
	}
	if err := h.svc.ValidatePolicySet(ctx.GetContext(), body.TenantID, body.Revision, body.Set); err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: body.Revision})
}

func (h *ControlHandler) ReviewPolicySet(ctx *ginx.Context) {
	var body struct {
		policyDocument
		Scenarios scenario.Suite `json:"scenarios"`
	}
	const maxReviewBytes = 4 << 20
	if !decodePolicyDocument(http.MaxBytesReader(ctx.Writer, ctx.Request.Body, maxReviewBytes), &body) {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid policy review document (maximum 4 MiB)"))
		return
	}
	report, err := h.svc.ReviewPolicySet(ctx.GetContext(), body.TenantID, body.Revision, body.Set, body.Scenarios)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", report)
}

func (h *ControlHandler) ReplacePolicySet(ctx *ginx.Context) {
	var body policyDocument
	if !decodePolicyDocument(ctx.Request.Body, &body) {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid policy set document"))
		return
	}
	rev, err := h.svc.ReplacePolicySet(ctx.GetContext(), body.TenantID, body.Revision, body.Set)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}

func decodePolicyDocument(body io.Reader, dst any) bool {
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && errors.Is(dec.Decode(new(any)), io.EOF)
}

func (h *ControlHandler) ListPolicyVersions(ctx *ginx.Context) {
	c := ctx.Context
	before, err := strconv.ParseInt(c.DefaultQuery("before", "0"), 10, 64)
	limit, limitErr := strconv.Atoi(c.DefaultQuery("limit", "20"))
	if err != nil || limitErr != nil || limit < 1 {
		_ = ctx.Error(errno.ErrInvalidArgument.WithMessage("invalid before or limit"))
		return
	}
	versions, err := h.svc.ListPolicyVersions(ctx.GetContext(), c.Query("tenant_id"), before, limit)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"versions": versions})
}

func (h *ControlHandler) GetPolicyVersion(ctx *ginx.Context) {
	rev, err := strconv.ParseInt(ctx.Context.Param("revision"), 10, 64)
	if err != nil {
		_ = ctx.Error(errno.ErrInvalidArgument.WithMessage("invalid revision"))
		return
	}
	release, err := h.svc.GetPolicyVersion(ctx.GetContext(), ctx.Context.Query("tenant_id"), rev)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{"version": release.PolicyVersion, "policy_set": release.Set})
}

func (h *ControlHandler) RollbackPolicySet(ctx *ginx.Context) {
	var body struct {
		Tenant   string `json:"tenant_id"`
		Revision int64  `json:"revision"`
		Target   int64  `json:"target_revision"`
	}
	if !decodePolicyDocument(ctx.Request.Body, &body) {
		_ = ctx.Error(errno.ErrBadRequest.WithMessage("invalid rollback document"))
		return
	}
	rev, err := h.svc.RollbackPolicySet(ctx.GetContext(), body.Tenant, body.Revision, body.Target)
	if err != nil {
		_ = ctx.Error(err)
		return
	}
	httpx.JSONOK(ctx, "OK", gin.H{revisionKey: rev})
}
