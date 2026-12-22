package repo

// PolicyAdminStore combines the tenant and policy operations used by ControlService.
// Version history and standalone revision writes are separate capabilities.
type PolicyAdminStore interface {
	TenantStore
	RoleStore
	RoleInclusionStore
	RolePolicyStore
	SubjectRoleStore
	SubjectOverrideStore
	ABACPolicyStore
	PolicyStateStore
}

var _ PolicyAdminStore = (*MemoryPolicyAdminStore)(nil)

// MemoryPolicyAdminStore adapts *MemoryStore to PolicyAdminStore for zero-DB Standalone mode and tests.
type MemoryPolicyAdminStore struct {
	store *MemoryStore
}

// NewMemoryPolicyAdminStore returns a PolicyAdminStore backed by store.
func NewMemoryPolicyAdminStore(store *MemoryStore) *MemoryPolicyAdminStore {
	return &MemoryPolicyAdminStore{store: store}
}
