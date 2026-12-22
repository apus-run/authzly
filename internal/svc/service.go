// Package svc orchestrates authorization check, batch-check, simulation, and control-plane use cases.
package svc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

const maxBatchSize = 100

// ServiceOption configures optional Service collaborators.
type ServiceOption func(*Service)

// WithAuditRecorder attaches a recorder to record Check and BatchCheck decisions.
func WithAuditRecorder(recorder AuditRecorder) ServiceOption {
	return func(s *Service) {
		s.audit = recorder
		s.required = nil
		if c, ok := recorder.(*AuditCollector); ok && c != nil && c.required {
			s.required = c
		}
	}
}

// WithMetrics attaches a custom Prometheus metrics registry (defaults to metrics.Default).
func WithMetrics(reg *metrics.Registry) ServiceOption {
	return func(s *Service) {
		if reg != nil {
			s.metrics = reg
		}
	}
}

// WithServiceAttributeStore attaches a managed AttributeStore for Push + Pull attribute merging.
func WithServiceAttributeStore(attrs repo.AttributeStore) ServiceOption {
	return func(s *Service) {
		s.attrs = attrs
	}
}

// Service exposes authorization decision use cases for HTTP and gRPC transports.
type Service struct {
	authorizer core.Authorizer
	audit      AuditRecorder
	required   *AuditCollector
	metrics    *metrics.Registry
	attrs      repo.AttributeStore
}

func NewService(authorizer core.Authorizer, opts ...ServiceOption) *Service {
	s := &Service{
		authorizer: authorizer,
		metrics:    metrics.Default,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) Check(ctx context.Context, req core.Request) (core.Decision, error) {
	tenant, err := resolveTenant(ctx, req.TenantID)
	if err != nil {
		return core.Decision{Effect: core.EffectDeny}, err
	}
	req.TenantID = tenant
	if invalid := inputError(req.Validate()); invalid != nil {
		return core.Decision{Effect: core.EffectDeny, Reason: invalid.Error()}, invalid
	}
	enriched, err := s.enrichAttributes(ctx, req)
	if err != nil {
		return core.Decision{Effect: core.EffectDeny, Reason: "attribute store error"}, err
	}
	start := time.Now()
	decision, err := s.authorizer.Check(ctx, enriched)
	elapsed := time.Since(start)
	s.metrics.ObserveStage(metrics.Evaluation, elapsed)
	if auditErr := s.observe(ctx, []core.Request{enriched}, []core.Decision{decision}, err, elapsed); auditErr != nil {
		return core.Decision{Effect: core.EffectDeny}, auditErr
	}
	return decision, inputError(err)
}

func (s *Service) BatchCheck(ctx context.Context, items []core.Request) ([]core.Decision, error) {
	if len(items) == 0 {
		return nil, errno.ErrInvalidArgument.WithMessage("items must not be empty")
	}
	if len(items) > maxBatchSize {
		return nil, errno.ErrInvalidArgument.WithMessage(fmt.Sprintf("items exceeds max batch size %d", maxBatchSize))
	}
	enriched := make([]core.Request, len(items))
	for i := range items {
		item := items[i]
		tenant, err := resolveTenant(ctx, item.TenantID)
		if err != nil {
			return nil, err
		}
		item.TenantID = tenant
		enriched[i] = item
		if err := inputError(item.Validate()); err != nil {
			return nil, errno.ErrInvalidArgument.WithMessage(fmt.Sprintf("items[%d]: %s", i, err.Error()))
		}
	}
	if s.attrs != nil {
		start := time.Now()
		err := s.enrichBatch(ctx, enriched)
		s.metrics.ObserveStage(metrics.Attributes, time.Since(start))
		if err != nil {
			return nil, err
		}
	}
	start := time.Now()
	decisions, err := s.authorizer.BatchCheck(ctx, enriched)
	elapsed := time.Since(start)
	s.metrics.ObserveStage(metrics.Evaluation, elapsed)
	if err != nil {
		return nil, inputError(err)
	}
	if len(decisions) != len(items) {
		return nil, fmt.Errorf("batch check: received %d decisions for %d items", len(decisions), len(items))
	}
	perItem := elapsed / time.Duration(len(items))
	if auditErr := s.observe(ctx, enriched, decisions, nil, perItem); auditErr != nil {
		return nil, auditErr
	}
	return decisions, nil
}

func (s *Service) Simulate(ctx context.Context, expr string, req core.Request) (bool, error) {
	if strings.TrimSpace(expr) == "" {
		return false, errno.ErrInvalidArgument.WithMessage("expression is required")
	}
	tenant, err := resolveTenant(ctx, req.TenantID)
	if err != nil {
		return false, err
	}
	req.TenantID = tenant
	if req.IsTyped() {
		if err = req.Validate(); err != nil {
			return false, inputError(err)
		}
	}
	enriched, err := s.enrichAttributes(ctx, req)
	if err != nil {
		return false, err
	}
	matched, err := s.authorizer.Simulate(ctx, expr, enriched)
	if err != nil {
		return false, errno.ErrInvalidArgument.WithMessage(err.Error())
	}
	return matched, nil
}

func (s *Service) ListSubjectPermissions(ctx context.Context, tenantID, subject string) (core.SubjectPermissions, error) {
	if strings.TrimSpace(subject) == "" {
		return core.SubjectPermissions{}, errno.ErrInvalidArgument.WithMessage("subject is required")
	}
	lister, ok := s.authorizer.(core.PermissionLister)
	if !ok {
		return core.SubjectPermissions{}, errno.ErrFeatureNotAvailable.WithMessage("subject permission listing is not supported by the active authorizer")
	}
	effective, err := resolveTenant(ctx, tenantID)
	if err != nil {
		return core.SubjectPermissions{}, err
	}
	return lister.ListSubjectPermissions(ctx, effective, subject)
}

func inputError(err error) error {
	if errors.Is(err, core.ErrInvalidInput) {
		return errno.ErrInvalidArgument.WithMessage(err.Error())
	}
	return err
}

func (s *Service) enrichAttributes(ctx context.Context, req core.Request) (core.Request, error) {
	if s.attrs == nil {
		return req, nil
	}
	start := time.Now()
	defer func() { s.metrics.ObserveStage(metrics.Attributes, time.Since(start)) }()
	subjectKey, resourceKey := req.SubjectKey(), req.ResourceKey()
	if store, ok := s.attrs.(repo.DecisionAttributeStore); ok && subjectKey != "" && resourceKey != "" {
		attrs, err := store.GetDecisionAttributes(ctx, req.TenantID, []string{subjectKey}, []string{resourceKey})
		if err != nil {
			return req, fmt.Errorf("pull decision attributes: %w", err)
		}
		return applyAttributes(ctx, req, attrs.Subjects[subjectKey].Attrs, attrs.Resources[resourceKey].Attrs), nil
	}
	pull := func(kind domain.EntityType, key string) (map[string]any, error) {
		if key == "" {
			return map[string]any{}, nil
		}
		a, err := s.attrs.GetAttributes(ctx, req.TenantID, kind, key)
		if errors.Is(err, domain.ErrNotFound) {
			return map[string]any{}, nil
		}
		return a.Attrs, err
	}
	subject, err := pull(domain.EntityTypeSubject, subjectKey)
	if err != nil {
		return req, fmt.Errorf("pull subject attributes: %w", err)
	}
	resource, err := pull(domain.EntityTypeResource, resourceKey)
	if err != nil {
		return req, fmt.Errorf("pull resource attributes: %w", err)
	}
	return applyAttributes(ctx, req, subject, resource), nil
}

func applyAttributes(ctx context.Context, req core.Request, subject, resource map[string]any) core.Request {
	if req.IsTyped() {
		return req.WithManagedAttributes(subject, resource)
	}
	if _, bound := reqctx.CallerFromContext(ctx); bound {
		req.SubjectAttrs = mergeAttrs(req.SubjectAttrs, subject)
		req.ResourceAttrs = mergeAttrs(req.ResourceAttrs, resource)
	} else {
		req.SubjectAttrs = mergeAttrs(subject, req.SubjectAttrs)
		req.ResourceAttrs = mergeAttrs(resource, req.ResourceAttrs)
	}
	return req
}

func mergeAttrs(pulled, pushed map[string]any) map[string]any {
	merged := make(map[string]any, len(pulled)+len(pushed))
	maps.Copy(merged, pulled)
	maps.Copy(merged, pushed)
	return merged
}

// observe confirms the entire batch before counting any outcome as allowed.
// Decision latency measures evaluation only, as in the asynchronous path.
func (s *Service) observe(ctx context.Context, items []core.Request, decisions []core.Decision, evalErr error, elapsed time.Duration) error {
	var auditErr error
	if evalErr == nil && s.required != nil {
		rows := make([]domain.AuditLog, len(items))
		for i := range items {
			rows[i] = decisionLog(ctx, items[i], decisions[i], elapsed)
		}
		auditErr = s.required.confirm(ctx, rows)
	}
	for i, d := range decisions {
		effect, reason := string(d.Effect), d.Reason
		switch {
		case evalErr != nil:
			effect = "error"
			if reason == "" {
				reason = "evaluation error"
			}
		case auditErr != nil:
			effect, reason = "error", "audit unavailable"
		case s.audit != nil && s.required == nil:
			s.audit.Record(decisionLog(ctx, items[i], d, elapsed))
		}
		s.metrics.RecordCheck(items[i].TenantID, effect, reason, elapsed)
	}
	return auditErr
}

func decisionLog(ctx context.Context, req core.Request, d core.Decision, elapsed time.Duration) domain.AuditLog {
	mode := domain.LegacyRequest
	if req.IsTyped() {
		mode = domain.TypedRequest
	}
	return domain.AuditLog{
		RequestMode: mode, SubjectKind: req.SubjectKind, SubjectRawID: req.Subject, ResourceKind: req.ResourceKind, ResourceRawID: req.Resource, Sources: d.Sources,
		TenantID:        req.TenantID,
		RequestID:       reqctx.RequestID(ctx),
		SubjectID:       req.SubjectKey(),
		Resource:        req.ResourceKey(),
		Action:          req.Action,
		Allowed:         d.Allowed,
		Effect:          string(d.Effect),
		Reason:          d.Reason,
		Revision:        d.Revision,
		MatchedPolicyID: d.MatchedPolicyID,
		LatencyUS:       int(elapsed.Microseconds()),
		CreatedAt:       time.Now().UTC(),
	}
}
