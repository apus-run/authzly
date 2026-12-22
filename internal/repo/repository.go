// Package repo provides persistence and caching repositories for authorization data.
package repo

import (
	"maps"
	"sync"
	"time"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
)

type memoryTenantData struct {
	policySet        policy.Set
	versions         []domain.PolicyRelease
	tenant           domain.Tenant
	revision         int64
	roles            []domain.Role
	roleInclusions   []domain.RoleInclusionLink
	rolePolicies     []domain.RolePolicyRule
	subjectRoles     []domain.SubjectRoleBinding
	subjectOverrides []domain.SubjectOverrideRule
	abacPolicies     []domain.ABACPolicy
}

// MemoryStore is the shared in-memory tenant policy data for standalone mode and tests.
// Every mutation atomically increments the tenant's monotonic revision.
type MemoryStore struct {
	mu      sync.RWMutex
	tenants map[string]*memoryTenantData
	nowFn   func() time.Time
}

// NewMemoryStore creates a store seeded with an active "default" tenant.
func NewMemoryStore(opts ...MemoryStoreOption) *MemoryStore {
	s := &MemoryStore{
		tenants: make(map[string]*memoryTenantData),
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		opt(s)
	}
	now := s.nowFn()
	s.tenants["default"] = newTenantData(domain.Tenant{
		ID:           "default",
		Name:         "Default Tenant",
		DecisionMode: domain.DecisionModeHybridDenyOverrides,
		Status:       domain.TenantStatusActive,
		CreatedAt:    now,
		UpdatedAt:    now,
	}, now)
	return s
}

// MemoryStoreOption configures a MemoryStore.
type MemoryStoreOption func(*MemoryStore)

// WithClock overrides the clock used for time-window evaluation (useful in deterministic tests).
func WithClock(fn func() time.Time) MemoryStoreOption {
	return func(s *MemoryStore) {
		if fn != nil {
			s.nowFn = fn
		}
	}
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}
