// Package core exposes the public authorization contract and hybrid RBAC + ABAC (CEL) engine.
//
// Both the local embedded *Engine and the remote Go SDK implement Authorizer so
// applications and middleware can switch between in-process and standalone deployment
// without changing business code.
package core

import "context"

// Authorizer is the shared authorization decision interface implemented by both
// local *Engine and remote SDK clients.
type Authorizer interface {
	Check(ctx context.Context, req Request) (Decision, error)
	BatchCheck(ctx context.Context, items []Request) ([]Decision, error)
	Simulate(ctx context.Context, expression string, input Request) (bool, error)
}

// PermissionLister is an optional extension interface for listing a subject's expanded
// roles and effective RBAC permissions within a tenant.
type PermissionLister interface {
	ListSubjectPermissions(ctx context.Context, tenantID, subject string) (SubjectPermissions, error)
}
