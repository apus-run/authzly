package domain

// RolePolicyRule grants or denies a permission to a role within a tenant.
type RolePolicyRule struct {
	RoleCode string
	Resource string
	Action   string
	Effect   Effect
}
