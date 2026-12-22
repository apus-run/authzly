package svc

import (
	"context"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

// ControlAccess describes a point-in-time UI hint, never an authorization token.
type ControlAccess struct {
	TenantID    string          `json:"tenant_id"`
	KeyID       string          `json:"key_id,omitempty"`
	AuthEnabled bool            `json:"auth_enabled"`
	Operations  map[string]bool `json:"operations"`
}

// ControlAccess evaluates the server's fixed operation list for this caller only.
func (s *ControlService) ControlAccess(ctx context.Context, auth *Authenticator, requested string, ops map[core.Permission][]string) (ControlAccess, error) {
	tenant, err := resolveTenant(ctx, requested)
	if err != nil {
		return ControlAccess{}, err
	}
	caller, _ := reqctx.CallerFromContext(ctx)
	if auth.Enabled() && caller.KeyID == "" {
		return ControlAccess{}, errno.ErrUnauthorized.WithMessage("caller not authenticated")
	}
	access := ControlAccess{TenantID: tenant, KeyID: caller.KeyID, AuthEnabled: auth.Enabled(), Operations: make(map[string]bool, len(ops))}
	var groups [][]string
	var requests []core.Request
	if auth.Enabled() {
		groups = make([][]string, 0, len(ops))
		requests = make([]core.Request, 0, len(ops))
	}
	for p, names := range ops {
		enabled := false
		for _, name := range names {
			ok := p.Resource != "" && p.Action != "" && s.available(ctx, name)
			access.Operations[name] = ok
			enabled = enabled || ok
		}
		if enabled && auth.Enabled() {
			groups = append(groups, names)
			requests = append(requests, controlRequest(caller, p.Resource, p.Action))
		}
	}
	if len(requests) == 0 {
		return access, nil
	}
	decisions, err := auth.controlDecisions(ctx, requests)
	if err != nil {
		return ControlAccess{}, err
	}
	for i, d := range decisions {
		if !d.Allowed {
			for _, name := range groups[i] {
				access.Operations[name] = false
			}
		}
	}
	return access, nil
}

func (s *ControlService) available(ctx context.Context, operation string) bool {
	switch operation {
	case "CreateTenant", "ListTenants":
		return requireSystem(ctx) == nil
	case "CreateApp":
		return s.apps != nil && s.ring != nil
	case "ListApps", "RevokeApp":
		return s.apps != nil
	case "GetAttributes", "UpsertAttributes", "DeleteAttributes":
		return s.attrs != nil
	case "ListOperationLogs":
		_, ok := s.audit.(repo.OperationStore)
		return ok
	case "ListAuditLogs":
		return s.audit != nil
	case "ListABACSchemas", "GetABACSchema", "UpsertABACSchema":
		return s.schemas != nil
	default:
		return true
	}
}
