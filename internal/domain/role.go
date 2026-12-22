package domain

import "time"

// Role represents a named RBAC role within a tenant.
type Role struct {
	ID          int64
	TenantID    string
	Code        string
	Name        string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}
