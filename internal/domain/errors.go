package domain

import "errors"

var (
	// ErrAuditUnavailable means a mandatory audit write was not confirmed.
	ErrAuditUnavailable = errors.New("authz: mandatory audit unavailable")
	// ErrNotFound is returned when a requested control-plane resource does not exist.
	ErrNotFound = errors.New("authz: resource not found")
	// ErrConflict is returned when a resource already exists or violates a uniqueness constraint.
	ErrConflict = errors.New("authz: resource conflict")
	// ErrTenantNotFound is returned when a tenant does not exist in storage.
	ErrTenantNotFound = errors.New("authz: tenant not found")
	// ErrTenantDisabled is returned when a tenant is disabled.
	ErrTenantDisabled = errors.New("authz: tenant disabled")
	// ErrPolicyStale is returned when a tenant snapshot cannot be synchronized to the latest revision.
	ErrPolicyStale = errors.New("authz: policy snapshot stale")
	// ErrRoleCycle is returned when adding a role inclusion would create a cycle.
	ErrRoleCycle = errors.New("authz: role inclusion cycle detected")
)
