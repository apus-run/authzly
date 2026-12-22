package repo

import (
	"context"
	"sync"
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

// AuditStore persists and queries authorization decision audit logs.
type AuditStore interface {
	BatchInsertAuditLogs(ctx context.Context, logs []domain.AuditLog) error
	ListAuditLogs(ctx context.Context, filter domain.AuditLogFilter) ([]domain.AuditLog, error)
}

// OperationStore is optional so existing decision-only backends remain usable.
type OperationStore interface {
	BatchInsertOperationLogs(ctx context.Context, logs []domain.OperationLog) error
	ListOperationLogs(ctx context.Context, filter domain.AuditLogFilter) ([]domain.OperationLog, error)
}

// OperationCommitter writes a successful operation in the same transaction as
// the change. The callback must use the transaction context for all of its DAO calls.
type OperationCommitter interface {
	CommitOperation(context.Context, domain.OperationLog, func(context.Context) (int64, error)) (int64, error)
}

var _ AuditStore = (*MemoryAuditStore)(nil)

// MemoryAuditStore is a concurrency-safe in-memory AuditStore for tests and standalone mode.
type MemoryAuditStore struct {
	mu         sync.RWMutex
	nextID     int64
	logs       []domain.AuditLog
	operations []domain.OperationLog
}

// NewMemoryAuditStore constructs an empty MemoryAuditStore.
func NewMemoryAuditStore() *MemoryAuditStore {
	return &MemoryAuditStore{nextID: 1}
}

func (s *MemoryAuditStore) BatchInsertAuditLogs(_ context.Context, logs []domain.AuditLog) error {
	if len(logs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range logs {
		entry := logs[i].Clone()
		entry.ID = s.nextID
		s.nextID++
		if entry.CreatedAt.IsZero() {
			entry.CreatedAt = time.Now().UTC()
		}
		s.logs = append(s.logs, entry)
	}
	return nil
}

func (s *MemoryAuditStore) BatchInsertOperationLogs(_ context.Context, logs []domain.OperationLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range logs {
		row := logs[i]
		row.ID = int64(len(s.operations)) + 1
		if row.CreatedAt.IsZero() {
			row.CreatedAt = time.Now().UTC()
		}
		s.operations = append(s.operations, row)
	}
	return nil
}

func (s *MemoryAuditStore) ListAuditLogs(_ context.Context, f domain.AuditLogFilter) ([]domain.AuditLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows := auditPage(s.logs, f, func(row *domain.AuditLog) bool {
		return auditMatches(f, row.TenantID, row.RequestID, row.CreatedAt) &&
			(f.SubjectID == "" || row.SubjectID == f.SubjectID) &&
			(f.Effect == "" || row.Effect == f.Effect) &&
			(f.RequestMode == "" || row.RequestMode == f.RequestMode)
	})
	for i := range rows {
		rows[i] = rows[i].Clone()
	}
	return rows, nil
}

func (s *MemoryAuditStore) ListOperationLogs(_ context.Context, f domain.AuditLogFilter) ([]domain.OperationLog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return auditPage(s.operations, f, func(row *domain.OperationLog) bool {
		return auditMatches(f, row.TenantID, row.RequestID, row.CreatedAt) &&
			(f.Actor == "" || row.Actor == f.Actor) && (f.Target == "" || row.Target == f.Target) &&
			(f.Operation == "" || row.Operation == f.Operation)
	}), nil
}

func auditMatches(f domain.AuditLogFilter, tenant, request string, at time.Time) bool {
	return tenant == f.TenantID && (f.RequestID == "" || f.RequestID == request) &&
		(f.From == nil || !at.Before(*f.From)) && (f.To == nil || !at.After(*f.To))
}

// Copy only one page, even for a long-running standalone process.
func auditPage[T any](logs []T, f domain.AuditLogFilter, match func(*T) bool) []T {
	limit, offset := f.Pagination()
	page := make([]T, 0, min(limit, len(logs)))
	for i := len(logs) - 1; i >= 0 && len(page) < limit; i-- {
		if !match(&logs[i]) {
			continue
		}
		if offset > 0 {
			offset--
			continue
		}
		page = append(page, logs[i])
	}
	return page
}
