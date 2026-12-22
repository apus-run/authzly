// Package health implements liveness (/healthz) and dependency readiness (/readyz) probes.
package health

import (
	"context"
	"errors"
	"fmt"

	"github.com/apus-run/gala/components/db"
)

// CheckFunc verifies a single runtime dependency.
type CheckFunc func(context.Context) error

// NamedCheck pairs a dependency name with its readiness probe.
type NamedCheck struct {
	Name string
	Ping CheckFunc
}

// Readiness evaluates all registered dependency probes.
type Readiness struct {
	checks []NamedCheck
}

// NewReadiness checks the authoritative store. Redis only accelerates invalidation.
func NewReadiness(database db.Provider) *Readiness {
	return NewCustomReadiness(NamedCheck{
		Name: "postgres",
		Ping: func(ctx context.Context) error {
			if database == nil {
				return errors.New("postgres provider is nil")
			}
			return database.DB(ctx).Exec("SELECT 1").Error
		},
	})
}

// NewCustomReadiness builds a Readiness checker from explicit named checks.
func NewCustomReadiness(checks ...NamedCheck) *Readiness {
	return &Readiness{checks: checks}
}

// Check runs all registered dependency probes and aggregates any failures.
func (r *Readiness) Check(ctx context.Context) error {
	if r == nil {
		return errors.New("readiness checker is nil")
	}
	var errs []error
	for _, check := range r.checks {
		if check.Ping == nil {
			errs = append(errs, fmt.Errorf("%s check is nil", check.Name))
			continue
		}
		if err := check.Ping(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s is not ready: %w", check.Name, err))
		}
	}
	return errors.Join(errs...)
}
