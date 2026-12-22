package svc

import (
	"context"
	"errors"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/pkg/errno"
	"github.com/apus-run/authzly/pkg/reqctx"
)

// WithOperationRecorder enables write auditing independently of the ability to
// read existing records. Both transports use the same service hooks.
func WithOperationRecorder(collector *AuditCollector) ControlOption {
	return func(s *ControlService) { s.collector = collector }
}

func identify(ctx context.Context, op *domain.OperationLog) {
	caller, _ := reqctx.CallerFromContext(ctx)
	op.Actor = caller.Subject()
	op.RequestID = reqctx.RequestID(ctx)
}

// commit is the only control-plane write boundary. Never publish invalidations
// or report success until both the mutation and its evidence have committed.
func (s *ControlService) commit(ctx context.Context, op domain.OperationLog, write func(context.Context) (int64, error)) (int64, error) {
	var rev int64
	var err error
	if s.collector != nil {
		identify(ctx, &op)
		op.Result = "success"
	}
	if store, ok := s.audit.(repo.OperationCommitter); ok && s.collector != nil {
		rev, err = store.CommitOperation(ctx, op, write)
		if errors.Is(err, domain.ErrAuditUnavailable) {
			s.collector.metrics.IncAuditBlocked()
		}
	} else {
		rev, err = write(ctx)
		if err == nil && s.collector != nil {
			op.Revision = rev
			s.collector.RecordOperation(op)
		}
	}
	if err != nil {
		return 0, mapDomainErr(err)
	}
	if rev > 0 {
		s.notify(ctx, op.TenantID, rev)
	}
	return rev, nil
}

func commitEntity[T any](ctx context.Context, s *ControlService, op domain.OperationLog, value T, write func(context.Context, T) (T, int64, error)) (result T, rev int64, err error) {
	rev, err = s.commit(ctx, op, func(tx context.Context) (int64, error) {
		item, r, writeErr := write(tx, value)
		result = item
		return r, writeErr
	})
	if err != nil {
		var zero T
		return zero, 0, err
	}
	return result, rev, nil
}

// Failed attempts have no committed transaction to attach to.
func (s *ControlService) recordAttempt(ctx context.Context, op domain.OperationLog, err error) {
	if err == nil || s.collector == nil || op.TenantID == "" {
		return
	}
	identify(ctx, &op)
	op.Result = "failure"
	if errors.Is(err, errno.ErrConflict) {
		op.Result = "conflict"
	}
	s.collector.RecordOperation(op)
}

func (s *ControlService) ListOperationLogs(ctx context.Context, filter domain.AuditLogFilter) ([]domain.OperationLog, error) {
	tenant, err := resolveTenant(ctx, filter.TenantID)
	if err != nil {
		return nil, err
	}
	store, ok := s.audit.(repo.OperationStore)
	if !ok {
		return nil, errno.ErrFeatureNotAvailable.WithMessage("operation audit store is not configured")
	}
	filter.TenantID = tenant
	rows, err := store.ListOperationLogs(ctx, filter)
	return rows, mapDomainErr(err)
}
