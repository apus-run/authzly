package svc

import (
	"context"
	"strings"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

func validateTenantSettings(t domain.Tenant) error {
	if t.DecisionMode != "" && !t.DecisionMode.Valid() {
		return errno.ErrInvalidArgument.WithMessage("invalid decision_mode")
	}
	if t.Status != "" && !t.Status.Valid() {
		return errno.ErrInvalidArgument.WithMessage("invalid status")
	}
	return nil
}

func requireSystem(ctx context.Context) error {
	if c, ok := reqctx.CallerFromContext(ctx); ok && c.TenantID != domain.SystemTenantID {
		return errno.ErrForbidden.WithMessage("tenant administration requires a system application")
	}
	return nil
}

// resolveTenant checks the actual operation target even if transport headers were omitted.
func resolveTenant(ctx context.Context, requested string) (string, error) {
	c, ok := reqctx.CallerFromContext(ctx)
	if !ok {
		return core.NormalizeTenant(requested), nil
	}
	id := strings.TrimSpace(requested)
	if c.TenantID == domain.SystemTenantID {
		if id == "" {
			id = c.TenantID
		}
		return id, nil
	}
	if strings.TrimSpace(c.TenantID) == "" || (id != "" && id != c.TenantID) {
		return "", errno.ErrForbidden.WithMessage("application tenant mismatch")
	}
	return c.TenantID, nil
}
