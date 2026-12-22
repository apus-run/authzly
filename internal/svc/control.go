package svc

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/cache"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/pkg/errno"
)

// ControlService orchestrates control-plane CRUD, compile-time CEL validation,
// and revision-change event broadcasting.
// ControlOption configures optional ControlService collaborators (apps, keyring, audit).
type ControlOption func(*ControlService)

// WithAppStore attaches an AppStore for M2M application credential management.
func WithAppStore(apps repo.AppStore) ControlOption {
	return func(s *ControlService) { s.apps = apps }
}

// WithKeyring attaches a Keyring for issuing HMAC-signed M2M API keys.
func WithKeyring(ring *keyring.Keyring) ControlOption {
	return func(s *ControlService) { s.ring = ring }
}

// WithAuditStore attaches an AuditStore for querying decision audit logs.
func WithAuditStore(audit repo.AuditStore) ControlOption {
	return func(s *ControlService) { s.audit = audit }
}

// WithAttributeStore attaches an AttributeStore for managed entity attributes.
func WithAttributeStore(attrs repo.AttributeStore) ControlOption {
	return func(s *ControlService) { s.attrs = attrs }
}

// WithSchemaStore attaches a SchemaStore for ABAC attribute schema definitions.
func WithSchemaStore(schemas repo.SchemaStore) ControlOption {
	return func(s *ControlService) { s.schemas = schemas }
}

type ControlService struct {
	store      repo.PolicyAdminStore
	apps       repo.AppStore
	ring       *keyring.Keyring
	audit      repo.AuditStore
	collector  *AuditCollector
	regression *scenario.Gate
	attrs      repo.AttributeStore
	schemas    repo.SchemaStore
	notifier   cache.ChangeNotifier
	invalidate func(domain.PolicyChangeEvent)
	eval       *abac.Evaluator
}

// NewControlService creates a ControlService with a CEL evaluator for pre-save validation.
func NewControlService(store repo.PolicyAdminStore, notifier cache.ChangeNotifier, invalidate func(domain.PolicyChangeEvent), opts ...ControlOption) (*ControlService, error) {
	eval, err := abac.NewEvaluator()
	if err != nil {
		return nil, err
	}
	s := &ControlService{
		store:      store,
		notifier:   notifier,
		invalidate: invalidate,
		eval:       eval,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

func (s *ControlService) notify(ctx context.Context, tenantID string, rev int64) {
	ev := domain.PolicyChangeEvent{TenantID: tenantID, Revision: rev}
	if s.invalidate != nil {
		s.invalidate(ev)
	}
	if s.notifier != nil {
		// The transaction has committed even if the caller has disconnected.
		publishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		if err := s.notifier.Publish(publishCtx, ev); err != nil {
			metrics.Default.IncPublishError()
		}
	}
}

func mapDomainErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, domain.ErrAuditUnavailable):
		return errno.ErrDependencyFailed.WithMessage("operation audit unavailable")
	case errors.Is(err, domain.ErrRoleCycle):
		return errno.ErrConflict.WithMessage(err.Error())
	case errors.Is(err, domain.ErrConflict):
		return errno.ErrConflict.WithMessage(err.Error())
	case errors.Is(err, domain.ErrNotFound), errors.Is(err, domain.ErrTenantNotFound):
		return errno.ErrNotFound.WithMessage(err.Error())
	default:
		return err
	}
}

func (s *ControlService) CreateTenant(ctx context.Context, t domain.Tenant) (result domain.Tenant, revision int64, writeErr error) {
	if err := requireSystem(ctx); err != nil {
		return domain.Tenant{}, 0, err
	}
	op := domain.OperationLog{TenantID: t.ID, Operation: "CreateTenant", Target: t.ID}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.Name) == "" {
		return domain.Tenant{}, 0, errno.ErrInvalidArgument.WithMessage("tenant id and name are required")
	}
	if err := validateTenantSettings(t); err != nil {
		return domain.Tenant{}, 0, err
	}
	return commitEntity(ctx, s, op, t, s.store.CreateTenant)
}

func (s *ControlService) ListTenants(ctx context.Context) ([]domain.Tenant, error) {
	if err := requireSystem(ctx); err != nil {
		return nil, err
	}

	return s.store.ListTenants(ctx)
}

func (s *ControlService) UpdateTenant(ctx context.Context, t domain.Tenant) (result domain.Tenant, revision int64, writeErr error) {
	if strings.TrimSpace(t.ID) == "" {
		return domain.Tenant{}, 0, errno.ErrInvalidArgument.WithMessage("tenant id is required")
	}
	effective, scopeErr := resolveTenant(ctx, t.ID)
	if scopeErr != nil {
		return domain.Tenant{}, 0, scopeErr
	}
	op := domain.OperationLog{TenantID: effective, Operation: "UpdateTenant", Target: effective}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	t.ID = effective
	if err := validateTenantSettings(t); err != nil {
		return domain.Tenant{}, 0, err
	}
	return commitEntity(ctx, s, op, t, s.store.UpdateTenant)
}

func (s *ControlService) CreateRole(ctx context.Context, r domain.Role) (result domain.Role, revision int64, writeErr error) {
	effective, scopeErr := resolveTenant(ctx, r.TenantID)
	if scopeErr != nil {
		return domain.Role{}, 0, scopeErr
	}
	op := domain.OperationLog{TenantID: effective, Operation: "CreateRole", Target: r.Code}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	r.TenantID = effective

	if strings.TrimSpace(r.Code) == "" || strings.TrimSpace(r.Name) == "" {
		return domain.Role{}, 0, errno.ErrInvalidArgument.WithMessage("role code and name are required")
	}
	return commitEntity(ctx, s, op, r, s.store.CreateRole)
}

func (s *ControlService) ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	rows, err := s.store.ListRoles(ctx, tenantID)
	return rows, mapDomainErr(err)
}

func (s *ControlService) DeleteRole(ctx context.Context, tenantID, code string) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "DeleteRole", Target: code}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if strings.TrimSpace(code) == "" {
		return 0, errno.ErrInvalidArgument.WithMessage("role code is required")
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.DeleteRole(tx, tenantID, code)
	})
}

func (s *ControlService) AddRoleInclusion(ctx context.Context, tenantID, parentRoleCode, childRoleCode string) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "AddRoleInclusion", Target: parentRoleCode, RoleCode: childRoleCode}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if strings.TrimSpace(parentRoleCode) == "" || strings.TrimSpace(childRoleCode) == "" {
		return 0, errno.ErrInvalidArgument.WithMessage("parent_role_code and child_role_code are required")
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.AddRoleInclusion(tx, tenantID, parentRoleCode, childRoleCode)
	})
}

func (s *ControlService) ListRoleInclusions(ctx context.Context, tenantID string) ([]domain.RoleInclusionLink, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	rows, err := s.store.ListRoleInclusions(ctx, tenantID)
	return rows, mapDomainErr(err)
}

func (s *ControlService) RemoveRoleInclusion(ctx context.Context, tenantID, parentRoleCode, childRoleCode string) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "RemoveRoleInclusion", Target: parentRoleCode, RoleCode: childRoleCode}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.RemoveRoleInclusion(tx, tenantID, parentRoleCode, childRoleCode)
	})
}

func (s *ControlService) AddRolePolicy(ctx context.Context, tenantID string, rule domain.RolePolicyRule) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "AddRolePolicy", Target: rule.RoleCode, Resource: rule.Resource, Action: rule.Action, Effect: string(rule.Effect)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if rule.Effect == "" {
		rule.Effect = domain.EffectAllow
		op.Effect = string(rule.Effect)
	}
	if strings.TrimSpace(rule.RoleCode) == "" || strings.TrimSpace(rule.Resource) == "" || strings.TrimSpace(rule.Action) == "" {
		return 0, errno.ErrInvalidArgument.WithMessage("role_code, resource, and action are required")
	}
	if !rule.Effect.Valid() {
		return 0, errno.ErrInvalidArgument.WithMessage("effect must be allow or deny")
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.AddRolePolicy(tx, tenantID, rule)
	})
}

func (s *ControlService) ListRolePolicies(ctx context.Context, tenantID, roleCode string) ([]domain.RolePolicyRule, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	rows, err := s.store.ListRolePolicies(ctx, tenantID, roleCode)
	return rows, mapDomainErr(err)
}

func (s *ControlService) RemoveRolePolicy(ctx context.Context, tenantID string, rule domain.RolePolicyRule) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "RemoveRolePolicy", Target: rule.RoleCode, Resource: rule.Resource, Action: rule.Action, Effect: string(rule.Effect)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if rule.Effect == "" {
		rule.Effect = domain.EffectAllow
		op.Effect = string(rule.Effect)
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.RemoveRolePolicy(tx, tenantID, rule)
	})
}

func (s *ControlService) AssignSubjectRole(ctx context.Context, tenantID string, binding domain.SubjectRoleBinding) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "AssignSubjectRole", Target: binding.SubjectID, RoleCode: binding.RoleCode}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if strings.TrimSpace(binding.SubjectID) == "" || strings.TrimSpace(binding.RoleCode) == "" {
		return 0, errno.ErrInvalidArgument.WithMessage("subject_id and role_code are required")
	}
	if !binding.Validity().Valid() {
		return 0, errno.ErrInvalidArgument.WithMessage("valid_from must be before expires_at")
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.AssignSubjectRole(tx, tenantID, binding)
	})
}

func (s *ControlService) ListSubjectRoles(ctx context.Context, tenantID, subjectID string) ([]domain.SubjectRoleBinding, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	rows, err := s.store.ListSubjectRoles(ctx, tenantID, subjectID)
	return rows, mapDomainErr(err)
}

func (s *ControlService) RevokeSubjectRole(ctx context.Context, tenantID, subjectID, roleCode string) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "RevokeSubjectRole", Target: subjectID, RoleCode: roleCode}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.RevokeSubjectRole(tx, tenantID, subjectID, roleCode)
	})
}

func (s *ControlService) SetSubjectOverride(ctx context.Context, tenantID string, ov domain.SubjectOverrideRule) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "SetSubjectOverride", Target: ov.SubjectID, Resource: ov.Resource, Action: ov.Action, Effect: string(ov.Effect)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if strings.TrimSpace(ov.SubjectID) == "" || strings.TrimSpace(ov.Resource) == "" || strings.TrimSpace(ov.Action) == "" {
		return 0, errno.ErrInvalidArgument.WithMessage("subject_id, resource, and action are required")
	}
	if !ov.Effect.Valid() {
		return 0, errno.ErrInvalidArgument.WithMessage("effect must be allow or deny")
	}
	if !ov.Validity().Valid() {
		return 0, errno.ErrInvalidArgument.WithMessage("valid_from must be before expires_at")
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.SetSubjectOverride(tx, tenantID, ov)
	})
}

func (s *ControlService) ListSubjectOverrides(ctx context.Context, tenantID, subjectID string) ([]domain.SubjectOverrideRule, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	rows, err := s.store.ListSubjectOverrides(ctx, tenantID, subjectID)
	return rows, mapDomainErr(err)
}

func (s *ControlService) RemoveSubjectOverride(ctx context.Context, tenantID, subjectID, resource, action string, effect domain.Effect) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "RemoveSubjectOverride", Target: subjectID, Resource: resource, Action: action, Effect: string(effect)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.RemoveSubjectOverride(tx, tenantID, subjectID, resource, action, effect)
	})
}

func (s *ControlService) CreateABACPolicy(ctx context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error) {
	return s.saveABACPolicy(ctx, p, "CreateABACPolicy", s.store.CreateABACPolicy)
}

func (s *ControlService) ListABACPolicies(ctx context.Context, tenantID string) ([]domain.ABACPolicy, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	rows, err := s.store.ListABACPolicies(ctx, tenantID)
	return rows, mapDomainErr(err)
}

func (s *ControlService) UpdateABACPolicy(ctx context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error) {
	return s.saveABACPolicy(ctx, p, "UpdateABACPolicy", s.store.UpdateABACPolicy)
}

func (s *ControlService) saveABACPolicy(ctx context.Context, p domain.ABACPolicy, operation string, write func(context.Context, domain.ABACPolicy) (domain.ABACPolicy, int64, error)) (result domain.ABACPolicy, revision int64, writeErr error) {
	effective, scopeErr := resolveTenant(ctx, p.TenantID)
	if scopeErr != nil {
		return domain.ABACPolicy{}, 0, scopeErr
	}
	op := domain.OperationLog{TenantID: effective, Operation: operation, Target: p.ID, Resource: p.Resource, Action: p.Action, Effect: string(p.Effect)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	p.TenantID = effective

	if err := s.validateABACPolicy(p); err != nil {
		return domain.ABACPolicy{}, 0, err
	}
	return commitEntity(ctx, s, op, p, write)
}

func (s *ControlService) DeleteABACPolicy(ctx context.Context, tenantID, id string) (revision int64, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return 0, scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "DeleteABACPolicy", Target: id}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if strings.TrimSpace(id) == "" {
		return 0, errno.ErrInvalidArgument.WithMessage("policy id is required")
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return s.store.DeleteABACPolicy(tx, tenantID, id)
	})
}

func (s *ControlService) validateABACPolicy(p domain.ABACPolicy) error {
	if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Name) == "" {
		return errno.ErrInvalidArgument.WithMessage("policy id and name are required")
	}
	if strings.TrimSpace(p.Resource) == "" || strings.TrimSpace(p.Action) == "" {
		return errno.ErrInvalidArgument.WithMessage("policy resource and action are required")
	}
	if !p.Effect.Valid() {
		return errno.ErrInvalidArgument.WithMessage("effect must be allow or deny")
	}
	if err := s.eval.Validate(p.Expression); err != nil {
		return errno.ErrInvalidArgument.WithMessage(err.Error())
	}
	return nil
}

// CreateApp issues a new M2M application credential under tenantID.
// The returned rawAPIKey ("<key_id>.<secret>") is shown only once and never stored in plaintext.
func (s *ControlService) CreateApp(ctx context.Context, tenantID, name string, rateLimit int, expiresAt *time.Time) (app domain.App, credential string, writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return domain.App{}, "", scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "CreateApp"}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if s.apps == nil || s.ring == nil {
		return domain.App{}, "", errno.ErrFeatureNotAvailable.WithMessage("app credential management requires app store and hmac keyring")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return domain.App{}, "", errno.ErrInvalidArgument.WithMessage("app name is required")
	}
	if rateLimit < 0 {
		return domain.App{}, "", errno.ErrInvalidArgument.WithMessage("rate_limit must be non-negative")
	}
	issued, err := s.ring.NewAPIKey()
	if err != nil {
		return domain.App{}, "", err
	}
	op.Target = issued.KeyID
	_, err = s.commit(ctx, op, func(tx context.Context) (int64, error) {
		var createErr error
		app, createErr = s.apps.CreateApp(tx, domain.App{
			TenantID:   tenantID,
			Name:       name,
			KeyID:      issued.KeyID,
			SecretHash: issued.SecretHash,
			HMACKeyID:  issued.HMACKeyID,
			RateLimit:  rateLimit,
			Status:     domain.AppStatusActive,
			ExpiresAt:  expiresAt,
		})
		return 0, createErr
	})
	if err != nil {
		return domain.App{}, "", mapDomainErr(err)
	}
	return app, issued.Raw, nil
}

// ListApps returns all M2M applications for tenantID (never exposing secret hashes).
func (s *ControlService) ListApps(ctx context.Context, tenantID string) ([]domain.App, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	if s.apps == nil {
		return nil, errno.ErrFeatureNotAvailable.WithMessage("app store is not configured")
	}
	rows, err := s.apps.ListApps(ctx, tenantID)
	return rows, mapDomainErr(err)
}

// RevokeApp marks an M2M application credential as revoked.
func (s *ControlService) RevokeApp(ctx context.Context, tenantID, keyID string) (writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return scopeErr
	}
	publicID, _, _ := strings.Cut(keyID, ".")
	op := domain.OperationLog{TenantID: tenantID, Operation: "RevokeApp", Target: publicID}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if s.apps == nil {
		return errno.ErrFeatureNotAvailable.WithMessage("app store is not configured")
	}
	if strings.TrimSpace(keyID) == "" {
		return errno.ErrInvalidArgument.WithMessage("key_id is required")
	}
	_, err := s.commit(ctx, op, func(tx context.Context) (int64, error) { return 0, s.apps.RevokeApp(tx, tenantID, keyID) })
	return err
}

// ListAuditLogs queries recorded authorization decision audit logs.
func (s *ControlService) ListAuditLogs(ctx context.Context, filter domain.AuditLogFilter) ([]domain.AuditLog, error) {
	effective, scopeErr := resolveTenant(ctx, filter.TenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}
	filter.TenantID = effective

	if s.audit == nil {
		return nil, errno.ErrFeatureNotAvailable.WithMessage("audit store is not configured")
	}
	if filter.Effect != "" && !domain.Effect(filter.Effect).Valid() {
		return nil, errno.ErrInvalidArgument.WithMessage("effect must be allow or deny")
	}
	if filter.RequestMode != "" && filter.RequestMode != domain.LegacyRequest && filter.RequestMode != domain.TypedRequest {
		return nil, errno.ErrInvalidArgument.WithMessage("request_mode must be legacy or typed")
	}
	rows, err := s.audit.ListAuditLogs(ctx, filter)
	return rows, mapDomainErr(err)
}

// UpsertAttributes creates or replaces managed attributes for a subject or resource.
func (s *ControlService) UpsertAttributes(ctx context.Context, attr domain.AttributeSet) (result domain.AttributeSet, writeErr error) {
	effective, scopeErr := resolveTenant(ctx, attr.TenantID)
	if scopeErr != nil {
		return domain.AttributeSet{}, scopeErr
	}
	op := domain.OperationLog{TenantID: effective, Operation: "UpsertAttributes", Target: attr.EntityID, Resource: string(attr.EntityType)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	attr.TenantID = effective

	if s.attrs == nil {
		return domain.AttributeSet{}, errno.ErrFeatureNotAvailable.WithMessage("attribute store is not configured")
	}
	if err := validateEntityRef(attr.EntityType, attr.EntityID); err != nil {
		return domain.AttributeSet{}, err
	}
	_, err := s.commit(ctx, op, func(tx context.Context) (int64, error) {
		var e error
		result, e = s.attrs.UpsertAttributes(tx, attr)
		return 0, e
	})
	if err != nil {
		return domain.AttributeSet{}, err
	}
	return result, err
}

// GetAttributes retrieves managed attributes for a subject or resource.
func (s *ControlService) GetAttributes(ctx context.Context, tenantID string, entityType domain.EntityType, entityID string) (domain.AttributeSet, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return domain.AttributeSet{}, scopeErr
	}

	if s.attrs == nil {
		return domain.AttributeSet{}, errno.ErrFeatureNotAvailable.WithMessage("attribute store is not configured")
	}
	if err := validateEntityRef(entityType, entityID); err != nil {
		return domain.AttributeSet{}, err
	}
	out, err := s.attrs.GetAttributes(ctx, tenantID, entityType, entityID)
	return out, mapDomainErr(err)
}

// DeleteAttributes removes managed attributes for a subject or resource.
func (s *ControlService) DeleteAttributes(ctx context.Context, tenantID string, entityType domain.EntityType, entityID string) (writeErr error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return scopeErr
	}
	op := domain.OperationLog{TenantID: tenantID, Operation: "DeleteAttributes", Target: entityID, Resource: string(entityType)}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()

	if s.attrs == nil {
		return errno.ErrFeatureNotAvailable.WithMessage("attribute store is not configured")
	}
	if err := validateEntityRef(entityType, entityID); err != nil {
		return err
	}
	_, err := s.commit(ctx, op, func(tx context.Context) (int64, error) {
		return 0, s.attrs.DeleteAttributes(tx, tenantID, entityType, entityID)
	})
	return err
}

// UpsertABACSchema creates or updates the attribute schema for a resource type.
func (s *ControlService) UpsertABACSchema(ctx context.Context, schema domain.ABACSchema) (result domain.ABACSchema, writeErr error) {
	effective, scopeErr := resolveTenant(ctx, schema.TenantID)
	if scopeErr != nil {
		return domain.ABACSchema{}, scopeErr
	}
	op := domain.OperationLog{TenantID: effective, Operation: "UpsertABACSchema", Target: schema.ResourceType}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	schema.TenantID = effective

	if s.schemas == nil {
		return domain.ABACSchema{}, errno.ErrFeatureNotAvailable.WithMessage("schema store is not configured")
	}
	schema.ResourceType = strings.TrimSpace(schema.ResourceType)
	op.Target = schema.ResourceType
	if schema.ResourceType == "" {
		return domain.ABACSchema{}, errno.ErrInvalidArgument.WithMessage("resource_type is required")
	}
	_, err := s.commit(ctx, op, func(tx context.Context) (int64, error) {
		var e error
		result, e = s.schemas.UpsertABACSchema(tx, schema)
		return 0, e
	})
	if err != nil {
		return domain.ABACSchema{}, err
	}
	return result, err
}

// GetABACSchema retrieves the attribute schema for a resource type.
func (s *ControlService) GetABACSchema(ctx context.Context, tenantID, resourceType string) (domain.ABACSchema, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return domain.ABACSchema{}, scopeErr
	}

	if s.schemas == nil {
		return domain.ABACSchema{}, errno.ErrFeatureNotAvailable.WithMessage("schema store is not configured")
	}
	resourceType = strings.TrimSpace(resourceType)
	if resourceType == "" {
		return domain.ABACSchema{}, errno.ErrInvalidArgument.WithMessage("resource_type is required")
	}
	out, err := s.schemas.GetABACSchema(ctx, tenantID, resourceType)
	return out, mapDomainErr(err)
}

// ListABACSchemas lists all registered ABAC attribute schemas for a tenant.
func (s *ControlService) ListABACSchemas(ctx context.Context, tenantID string) ([]domain.ABACSchema, error) {
	tenantID, scopeErr := resolveTenant(ctx, tenantID)
	if scopeErr != nil {
		return nil, scopeErr
	}

	if s.schemas == nil {
		return nil, errno.ErrFeatureNotAvailable.WithMessage("schema store is not configured")
	}
	rows, err := s.schemas.ListABACSchemas(ctx, tenantID)
	return rows, mapDomainErr(err)
}

func validateEntityRef(entityType domain.EntityType, entityID string) error {
	if entityType != domain.EntityTypeSubject && entityType != domain.EntityTypeResource {
		return errno.ErrInvalidArgument.WithMessage("entity_type must be subject or resource")
	}
	if strings.TrimSpace(entityID) == "" {
		return errno.ErrInvalidArgument.WithMessage("entity_id is required")
	}
	return nil
}
