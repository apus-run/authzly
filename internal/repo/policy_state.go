package repo

import (
	"context"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
)

// PolicyStateStore reads and replaces the current policy set at a tenant revision.
type PolicyStateStore interface {
	GetPolicySet(ctx context.Context, tenantID string) (policy.Set, int64, error)
	ReplacePolicySet(ctx context.Context, tenantID string, expected int64, set policy.Set) (int64, error)
}

func (m *MemoryPolicyAdminStore) GetPolicySet(_ context.Context, tenant string) (policy.Set, int64, error) {
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	td, ok := m.store.tenants[tenant]
	if !ok {
		return policy.Set{}, 0, domain.ErrTenantNotFound
	}
	set, err := td.policySet.Clone()
	if set.Resources == nil {
		set.Resources = []policy.ResourceType{}
	}
	if set.Policies == nil {
		set.Policies = []policy.Policy{}
	}
	return set, td.revision, err
}

func (m *MemoryPolicyAdminStore) ReplacePolicySet(ctx context.Context, tenant string, expected int64, set policy.Set) (int64, error) {
	return m.PublishPolicySet(ctx, tenant, expected, set, domain.PolicyChange{})
}

// PolicyRevisionWriter advances a tenant revision after an out-of-band change.
// Normal control operations already advance it as part of their write.
type PolicyRevisionWriter interface {
	BumpRevision(ctx context.Context, tenantID string) (int64, error)
}

var _ PolicyRevisionWriter = (*MemoryPolicyAdminStore)(nil)

// BumpRevision implements PolicyRevisionWriter.
func (m *MemoryPolicyAdminStore) BumpRevision(_ context.Context, tenantID string) (int64, error) {
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	td, ok := m.store.tenants[tenantID]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	td.revision++
	return td.revision, nil
}
