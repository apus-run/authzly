package svc

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/keyring"
	"github.com/apus-run/authzly/internal/infra/metrics"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

type tokenBucket struct {
	mu         sync.Mutex
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	lastRefill time.Time
}

func (b *tokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
		b.tokens = min(b.capacity, b.tokens+elapsed*b.refillRate)
		b.lastRefill = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Authenticator verifies M2M application API keys, enforces per-app rate limits and tenant binding,
// and performs control-plane dogfooding authorization against the built-in "system" tenant.
type Authenticator struct {
	// UnifiedControl selects the shared control permissions at startup.
	UnifiedControl bool
	enabled        bool
	apps           repo.AppStore
	ring           *keyring.Keyring
	authorizer     core.Authorizer
	nowFn          func() time.Time

	bucketsMu sync.Mutex
	buckets   map[string]*tokenBucket
}

// NewAuthenticator constructs an M2M Authenticator.
// When enabled is true, apps, ring, and authorizer are required (fail-closed).
func NewAuthenticator(enabled bool, apps repo.AppStore, ring *keyring.Keyring, authorizer core.Authorizer) (*Authenticator, error) {
	if enabled {
		if apps == nil {
			return nil, errors.New("authenticator: app store is required when auth is enabled")
		}
		if ring == nil {
			return nil, errors.New("authenticator: keyring is required when auth is enabled")
		}
		if authorizer == nil {
			return nil, errors.New("authenticator: authorizer is required when auth is enabled")
		}
	}
	return &Authenticator{
		enabled:    enabled,
		apps:       apps,
		ring:       ring,
		authorizer: authorizer,
		nowFn:      func() time.Time { return time.Now().UTC() },
		buckets:    make(map[string]*tokenBucket),
	}, nil
}

// Enabled reports whether M2M authentication and control-plane dogfooding are enforced.
func (a *Authenticator) Enabled() bool {
	return a != nil && a.enabled
}

// Authenticate validates a raw "<key_id>.<secret>" token (or "Bearer <key_id>.<secret>"),
// checks status/expiration, enforces per-app rate limits, and verifies X-Tenant-ID binding.
func (a *Authenticator) Authenticate(ctx context.Context, authHeader, requestedTenantID string) (reqctx.Caller, error) {
	if !a.Enabled() {
		return reqctx.Caller{}, nil
	}
	raw := strings.TrimSpace(authHeader)
	if raw == "" {
		return reqctx.Caller{}, errno.ErrUnauthorized.WithMessage("missing authorization credential")
	}
	if strings.HasPrefix(strings.ToLower(raw), "bearer ") {
		raw = strings.TrimSpace(raw[len("bearer "):])
	}
	keyID, secret, err := keyring.ParseAPIKey(raw)
	if err != nil {
		return reqctx.Caller{}, errno.ErrUnauthorized.WithMessage("malformed api key")
	}

	start := time.Now()
	app, err := a.apps.GetAppByKeyID(ctx, keyID)
	metrics.Default.ObserveStage(metrics.Credential, time.Since(start))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return reqctx.Caller{}, errno.ErrUnauthorized.WithMessage("invalid api key")
		}
		return reqctx.Caller{}, errno.ErrDependencyFailed.WithMessage("credential lookup failed")
	}

	now := a.nowFn()
	if app.Status != domain.AppStatusActive {
		return reqctx.Caller{}, errno.ErrUnauthorized.WithMessage("api key revoked")
	}
	if app.ExpiresAt != nil && !now.Before(*app.ExpiresAt) {
		return reqctx.Caller{}, errno.ErrUnauthorized.WithMessage("api key expired")
	}
	if !a.ring.VerifyAPIKey(app.HMACKeyID, app.KeyID, secret, app.SecretHash) {
		return reqctx.Caller{}, errno.ErrUnauthorized.WithMessage("invalid api key")
	}

	if app.RateLimit > 0 && !a.allowRate(app.KeyID, app.RateLimit, now) {
		return reqctx.Caller{}, errno.ErrTooManyRequests.WithMessage("app rate limit exceeded")
	}

	reqTenant := strings.TrimSpace(requestedTenantID)
	if reqTenant != "" && app.TenantID != domain.SystemTenantID && app.TenantID != reqTenant {
		return reqctx.Caller{}, errno.ErrForbidden.WithMessage("api key is not permitted for requested tenant")
	}

	return reqctx.Caller{
		AppID:     app.ID,
		KeyID:     app.KeyID,
		TenantID:  app.TenantID,
		Name:      app.Name,
		RateLimit: app.RateLimit,
	}, nil
}

func controlRequest(caller reqctx.Caller, resource, action string) core.Request {
	return core.Request{
		TenantID: domain.SystemTenantID,
		Subject:  caller.Subject(),
		Resource: resource,
		Action:   action,
		SubjectAttrs: map[string]any{
			"app_id":    caller.AppID,
			"key_id":    caller.KeyID,
			"tenant_id": caller.TenantID,
		},
	}
}

// AuthorizeControlPlane checks whether caller is permitted to perform (resource, action)
// on the control plane using authzly's own "system" tenant (Dogfooding).
func (a *Authenticator) AuthorizeControlPlane(ctx context.Context, caller reqctx.Caller, resource, action string) error {
	return a.AuthorizeControlPermissions(ctx, caller, []core.Permission{{Resource: resource, Action: action}})
}

// AuthorizeControlPermissions requires all grants for one operation on a
// single system-tenant snapshot, even during concurrent role changes.
func (a *Authenticator) AuthorizeControlPermissions(ctx context.Context, caller reqctx.Caller, checks []core.Permission) error {
	if !a.Enabled() {
		return nil
	}
	if caller.KeyID == "" {
		return errno.ErrUnauthorized.WithMessage("caller not authenticated")
	}
	if len(checks) == 0 {
		return errno.ErrForbidden.WithMessage("unknown control operation")
	}
	requests := make([]core.Request, len(checks))
	for i, p := range checks {
		if p.Resource == "" || p.Action == "" {
			return errno.ErrForbidden.WithMessage("unknown control operation")
		}
		requests[i] = controlRequest(caller, p.Resource, p.Action)
	}
	decisions, err := a.controlDecisions(ctx, requests)
	if err != nil {
		return err
	}
	for i := range decisions {
		if !decisions[i].Allowed {
			return errno.ErrForbidden.WithMessage("control-plane access denied")
		}
	}
	return nil
}

func (a *Authenticator) controlDecisions(ctx context.Context, requests []core.Request) ([]core.Decision, error) {
	decisions, err := a.authorizer.BatchCheck(ctx, requests)
	if err != nil || len(decisions) != len(requests) {
		return nil, errno.ErrDependencyFailed.WithMessage("control-plane authorization unavailable")
	}
	for i := range decisions {
		if decisions[i].Revision != decisions[0].Revision {
			return nil, errno.ErrDependencyFailed.WithMessage("inconsistent control-plane authorization")
		}
	}
	return decisions, nil
}

func (a *Authenticator) allowRate(keyID string, limit int, now time.Time) bool {
	a.bucketsMu.Lock()
	b, ok := a.buckets[keyID]
	if !ok || int(b.capacity) != limit {
		b = &tokenBucket{
			tokens:     float64(limit),
			capacity:   float64(limit),
			refillRate: float64(limit),
			lastRefill: now,
		}
		a.buckets[keyID] = b
	}
	a.bucketsMu.Unlock()
	return b.allow(now)
}

// BootstrapSystemTenant idempotently ensures the built-in "system" tenant, "platform_admin" role,
// and wildcard allow policy exist for control-plane dogfooding.
func BootstrapSystemTenant(ctx context.Context, ctrl *ControlService) error {
	if ctrl == nil {
		return nil
	}
	_, _, err := ctrl.CreateTenant(ctx, domain.Tenant{
		ID:           domain.SystemTenantID,
		Name:         "System Tenant",
		DecisionMode: domain.DecisionModeHybridDenyOverrides,
		Status:       domain.TenantStatusActive,
	})
	if err != nil && !errors.Is(err, errno.ErrConflict) {
		return err
	}
	_, _, err = ctrl.CreateRole(ctx, domain.Role{
		TenantID:    domain.SystemTenantID,
		Code:        domain.PlatformAdminRole,
		Name:        "Platform Administrator",
		Description: "Full control-plane administrative access",
	})
	if err != nil && !errors.Is(err, errno.ErrConflict) {
		return err
	}
	_, err = ctrl.AddRolePolicy(ctx, domain.SystemTenantID, domain.RolePolicyRule{
		RoleCode: domain.PlatformAdminRole,
		Resource: "*",
		Action:   "*",
		Effect:   domain.EffectAllow,
	})
	if err != nil && !errors.Is(err, errno.ErrConflict) {
		return err
	}
	return nil
}

// ProvisionAdmin creates the first system application inside the offline
// bootstrap transaction. It is deliberately not registered as an API.
func (s *ControlService) ProvisionAdmin(ctx context.Context) (string, error) {
	app, secret, err := s.CreateApp(ctx, domain.SystemTenantID, "initial-admin", 0, nil)
	if err != nil {
		return "", err
	}
	_, err = s.AssignSubjectRole(ctx, domain.SystemTenantID, domain.SubjectRoleBinding{
		SubjectID: reqctx.Caller{KeyID: app.KeyID}.Subject(), RoleCode: domain.PlatformAdminRole,
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}
