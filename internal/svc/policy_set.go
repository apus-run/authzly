package svc

import (
	"context"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/scenario"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

// WithRegressionGate applies server-owned tests to validation, publication and rollback.
func WithRegressionGate(g *scenario.Gate) ControlOption {
	return func(s *ControlService) { s.regression = g }
}

func (s *ControlService) GetPolicySet(ctx context.Context, tenant string) (policy.Set, int64, error) {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return policy.Set{}, 0, err
	}
	set, rev, err := s.store.GetPolicySet(ctx, id)
	return set, rev, mapDomainErr(err)
}

func (s *ControlService) ReplacePolicySet(ctx context.Context, tenant string, expected int64, set policy.Set) (revision int64, writeErr error) {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return 0, err
	}
	op := domain.OperationLog{TenantID: id, Operation: "ReplacePolicySet", Target: "policy-set"}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	return s.publishPolicySet(ctx, op, expected, set)
}

// ValidatePolicySet checks a candidate against the current revision without
// publishing it. The later write must still perform its own compare-and-swap.
func (s *ControlService) ValidatePolicySet(ctx context.Context, tenant string, expected int64, set policy.Set) error {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return err
	}
	if validationErr := s.validateCandidate(ctx, id, expected, set); validationErr != nil {
		return validationErr
	}
	_, current, err := s.store.GetPolicySet(ctx, id)
	if err != nil {
		return mapDomainErr(err)
	}
	if current != expected {
		return errno.ErrConflict.WithMessage("tenant revision changed")
	}
	return nil
}

func requirePolicyDocument(expected int64, set policy.Set) error {
	if expected < 1 || set.Policies == nil || set.Resources == nil {
		return errno.ErrInvalidArgument.WithMessage("revision, resources and policies required")
	}
	return nil
}

func (s *ControlService) validateCandidate(ctx context.Context, tenant string, expected int64, set policy.Set) error {
	if err := requirePolicyDocument(expected, set); err != nil {
		return err
	}
	if s.regression != nil {
		if err := s.regression.Check(ctx, tenant, set); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errno.ErrInvalidArgument.WithMessage(err.Error())
		}
		return nil
	}
	compiler := s.eval.NewCompiler()
	if err := set.Validate(func(expr string) error { _, err := compiler.Compile(expr); return err }); err != nil {
		return errno.ErrInvalidArgument.WithMessage(err.Error())
	}
	return nil
}

func (s *ControlService) publishPolicySet(ctx context.Context, op domain.OperationLog, expected int64, set policy.Set) (int64, error) {
	if err := s.validateCandidate(ctx, op.TenantID, expected, set); err != nil {
		return 0, err
	}
	return s.commit(ctx, op, func(tx context.Context) (int64, error) {
		if store, ok := s.store.(repo.PolicyVersionStore); ok {
			caller, _ := reqctx.CallerFromContext(ctx)
			change := domain.PolicyChange{Actor: caller.Subject(), RequestID: reqctx.RequestID(ctx), SourceRevision: op.SourceRevision}
			return store.PublishPolicySet(tx, op.TenantID, expected, set, change)
		}
		if op.SourceRevision != 0 {
			return 0, errno.ErrFeatureNotAvailable
		}
		return s.store.ReplacePolicySet(tx, op.TenantID, expected, set)
	})
}

func (s *ControlService) ListPolicyVersions(ctx context.Context, tenant string, before int64, limit int) ([]domain.PolicyVersion, error) {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if before < 0 || limit < 0 || limit > 100 {
		return nil, errno.ErrInvalidArgument.WithMessage("invalid version cursor or limit")
	}
	if limit == 0 {
		limit = 20
	}
	store, ok := s.store.(repo.PolicyVersionStore)
	if !ok {
		return nil, errno.ErrFeatureNotAvailable
	}
	versions, err := store.ListPolicyVersions(ctx, id, before, limit)
	return versions, mapDomainErr(err)
}

func (s *ControlService) GetPolicyVersion(ctx context.Context, tenant string, revision int64) (domain.PolicyRelease, error) {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return domain.PolicyRelease{}, err
	}
	if revision < 1 {
		return domain.PolicyRelease{}, errno.ErrInvalidArgument.WithMessage("positive revision required")
	}
	store, ok := s.store.(repo.PolicyVersionStore)
	if !ok {
		return domain.PolicyRelease{}, errno.ErrFeatureNotAvailable
	}
	release, err := store.GetPolicyVersion(ctx, id, revision)
	return release, mapDomainErr(err)
}

func (s *ControlService) RollbackPolicySet(ctx context.Context, tenant string, expected, target int64) (revision int64, writeErr error) {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return 0, err
	}
	op := domain.OperationLog{TenantID: id, Operation: "RollbackPolicySet", Target: "policy-set", SourceRevision: target}
	defer func() { s.recordAttempt(ctx, op, writeErr) }()
	if target < 1 || target >= expected {
		return 0, errno.ErrInvalidArgument.WithMessage("target_revision must be positive and earlier than revision")
	}
	release, err := s.GetPolicyVersion(ctx, id, target)
	if err != nil {
		return 0, err
	}
	return s.publishPolicySet(ctx, op, expected, release.Set)
}

// ReviewPolicySet evaluates only the supplied fixtures against isolated engines.
// Policy reads, validation and the eventual CAS remain separate permissions.
func (s *ControlService) ReviewPolicySet(ctx context.Context, tenant string, expected int64, set policy.Set, suite scenario.Suite) (scenario.Report, error) {
	id, err := resolveTenant(ctx, tenant)
	if err != nil {
		return scenario.Report{}, err
	}
	if docErr := requirePolicyDocument(expected, set); docErr != nil {
		return scenario.Report{}, docErr
	}
	if err = suite.ValidateLimits(); err != nil {
		return scenario.Report{}, errno.ErrInvalidArgument.WithMessage(err.Error())
	}
	current, rev, err := s.store.GetPolicySet(ctx, id)
	if err != nil {
		return scenario.Report{}, mapDomainErr(err)
	}
	if rev != expected {
		return scenario.Report{}, errno.ErrConflict.WithMessage("tenant revision changed")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return scenario.Report{}, ctxErr
	}
	next, err := core.NewEngine()
	if err != nil {
		return scenario.Report{}, err
	}
	if err = next.ReplacePolicySet(id, set); err != nil {
		return scenario.Report{}, errno.ErrInvalidArgument.WithMessage(err.Error())
	}
	return suite.Compare(ctx, id, rev, current, next)
}
