package repo

import (
	"context"
	"sort"

	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
)

// PolicyVersionStore is the optional publication and history capability of a policy admin store.
type PolicyVersionStore interface {
	PolicyPublisher
	PolicyVersionReader
}

// PolicyPublisher commits a policy set and its change metadata atomically.
type PolicyPublisher interface {
	PublishPolicySet(ctx context.Context, tenant string, expected int64, set policy.Set, change domain.PolicyChange) (int64, error)
}

// PolicyVersionReader retrieves past releases without changing the current policy set.
type PolicyVersionReader interface {
	ListPolicyVersions(ctx context.Context, tenant string, before int64, limit int) ([]domain.PolicyVersion, error)
	GetPolicyVersion(ctx context.Context, tenant string, revision int64) (domain.PolicyRelease, error)
}

var _ PolicyVersionStore = (*MemoryPolicyAdminStore)(nil)

func (m *MemoryPolicyAdminStore) PublishPolicySet(ctx context.Context, tenant string, expected int64, set policy.Set, change domain.PolicyChange) (int64, error) {
	next, err := set.Clone()
	if err != nil {
		return 0, err
	}
	m.store.mu.Lock()
	defer m.store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	td, ok := m.store.tenants[tenant]
	if !ok {
		return 0, domain.ErrTenantNotFound
	}
	if td.revision != expected {
		return 0, domain.ErrConflict
	}
	td.policySet = next
	td.revision++
	v := domain.PolicyVersion{TenantID: tenant, Revision: td.revision, PolicyChange: change, Operation: change.OperationName(), CreatedAt: m.store.nowFn()}
	td.versions = append(td.versions, domain.PolicyRelease{PolicyVersion: v, Set: next})
	return td.revision, nil
}

// First index whose revision is >= cursor. Non-policy changes can leave gaps.
func (td *memoryTenantData) versionIndex(cursor int64) int {
	return sort.Search(len(td.versions), func(i int) bool { return td.versions[i].Revision >= cursor })
}

func (m *MemoryPolicyAdminStore) ListPolicyVersions(ctx context.Context, tenant string, before int64, limit int) ([]domain.PolicyVersion, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.store.mu.RLock()
	defer m.store.mu.RUnlock()
	out := []domain.PolicyVersion{}
	td := m.store.tenants[tenant]
	if td == nil {
		return out, nil
	}
	end := len(td.versions)
	if before > 0 {
		end = td.versionIndex(before)
	}
	out = make([]domain.PolicyVersion, min(end, max(0, limit)))
	for i := range out {
		out[i] = td.versions[end-1-i].PolicyVersion
	}
	return out, nil
}

func (m *MemoryPolicyAdminStore) GetPolicyVersion(ctx context.Context, tenant string, revision int64) (domain.PolicyRelease, error) {
	if err := ctx.Err(); err != nil {
		return domain.PolicyRelease{}, err
	}
	m.store.mu.RLock()
	td := m.store.tenants[tenant]
	if td == nil {
		m.store.mu.RUnlock()
		return domain.PolicyRelease{}, domain.ErrNotFound
	}
	i := td.versionIndex(revision)
	if i == len(td.versions) || td.versions[i].Revision != revision {
		m.store.mu.RUnlock()
		return domain.PolicyRelease{}, domain.ErrNotFound
	}
	release := td.versions[i]
	m.store.mu.RUnlock()
	set, err := release.Set.Clone()
	release.Set = set
	return release, err
}
