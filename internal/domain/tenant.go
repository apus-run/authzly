package domain

import (
	"time"

	"github.com/apus-run/authzly/core/policy"
)

const (
	// SystemTenantID is the built-in tenant used for control-plane dogfooding authorization.
	SystemTenantID = "system"
	// PlatformAdminRole is the built-in super-admin role inside the system tenant.
	PlatformAdminRole = "platform_admin"
)

// DecisionMode controls how RBAC and ABAC outcomes are combined for a tenant.
type DecisionMode string

const (
	DecisionModeHybridDenyOverrides DecisionMode = policy.HybridDenyOverrides
	DecisionModeRBACThenABAC        DecisionMode = policy.RBACThenABAC
)

// TenantStatus represents whether a tenant is active or disabled.
type TenantStatus string

const (
	TenantStatusActive   TenantStatus = "active"
	TenantStatusDisabled TenantStatus = "disabled"
)

// Tenant is the top-level multi-tenant isolation boundary.
type Tenant struct {
	ID           string
	Name         string
	DecisionMode DecisionMode
	Status       TenantStatus
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// WithDefaults fills omitted settings for tenant creation. Partial updates keep
// empty settings so that the stored values remain unchanged.
func (t Tenant) WithDefaults() Tenant {
	if t.DecisionMode == "" {
		t.DecisionMode = DecisionModeHybridDenyOverrides
	}
	if t.Status == "" {
		t.Status = TenantStatusActive
	}
	return t
}

func (m DecisionMode) Valid() bool {
	return m == DecisionModeHybridDenyOverrides || m == DecisionModeRBACThenABAC
}

func (s TenantStatus) Valid() bool {
	return s == TenantStatusActive || s == TenantStatusDisabled
}
