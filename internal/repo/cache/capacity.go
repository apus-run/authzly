package cache

import (
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/infra/metrics"
)

// WithCapacity limits resident slots, retained records and concurrent
// snapshot builds. Zeros preserve the pre-M10.5 cache limits.
func WithCapacity(tenants, entries, reloads int) ManagerOption {
	return func(m *TenantManager) {
		if tenants != 0 {
			m.maxTenants = tenants
		}
		m.maxEntries = entries
		m.maxReloads = reloads
	}
}

// WithLegacyRoleDepth keeps the previous semantics during a coordinated rollout.
func WithLegacyRoleDepth(legacy bool) ManagerOption {
	return func(m *TenantManager) { m.legacyRoleDepth = legacy }
}

// Count records rather than guessing heap bytes for different CEL programs.
func snapshotEntries(s *domain.TenantSnapshot) int {
	return len(s.PolicySet.Resources) + len(s.PolicySet.Policies) + len(s.RoleInclusions) + len(s.RolePolicies) +
		len(s.SubjectRoles) + len(s.SubjectOverrides) + len(s.ABACPolicies)
}

// The caller holds slotsMu. A version change replaces the slot's weight.
func (m *TenantManager) account(slot *tenantSlot, entries int) {
	m.entries += entries - slot.entries
	slot.entries = entries
	metrics.Default.SetCacheSize(m.recent.Len(), m.entries)
}

func (m *TenantManager) evict(id string) {
	m.recent.Remove(m.slots[id].recent)
	m.account(m.slots[id], 0)
	delete(m.slots, id)
	metrics.Default.IncCacheEviction()
}

// Active slots are never detached. Their last caller retries eviction on release.
func (m *TenantManager) trim() {
	for e := m.recent.Back(); e != nil; {
		if m.recent.Len() <= m.maxTenants && (m.maxEntries == 0 || m.entries <= m.maxEntries) {
			return
		}
		prev := e.Prev()
		id, _ := e.Value.(string)
		if m.slots[id].users == 0 {
			m.evict(id)
		}
		e = prev
	}
}
