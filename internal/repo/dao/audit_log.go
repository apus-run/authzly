package dao

import (
	"context"
	"time"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gen"
	"gorm.io/gen/field"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
)

var (
	_ repo.AuditStore     = (*AuditDAO)(nil)
	_ repo.OperationStore = (*AuditDAO)(nil)
)

// AuditDAO keeps decision and operation streams separate, including for old readers.
type AuditDAO struct{ database }

func NewAuditDAO(provider db.Provider) *AuditDAO {
	return &AuditDAO{database{provider: provider}}
}

func (d *AuditDAO) BatchInsertAuditLogs(ctx context.Context, logs []domain.AuditLog) error {
	if len(logs) == 0 {
		return nil
	}
	q, err := d.queries(ctx)
	if err != nil {
		return err
	}
	rows := make([]*model.AuditLog, len(logs))
	for i := range logs {
		row := model.AuditLog(logs[i])
		row.ID = 0
		if row.CreatedAt.IsZero() {
			row.CreatedAt = time.Now().UTC()
		}
		rows[i] = &row
	}
	return q.AuditLog.WithContext(ctx).CreateInBatches(rows, 100)
}

func (d *AuditDAO) ListAuditLogs(ctx context.Context, f domain.AuditLogFilter) ([]domain.AuditLog, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	v := q.AuditLog
	filters := auditWindow(f, v.TenantID, v.CreatedAt, exact{v.RequestID, f.RequestID},
		exact{v.SubjectID, f.SubjectID}, exact{v.Effect, f.Effect}, exact{v.RequestMode, f.RequestMode})
	stmt := v.WithContext(ctx).Where(filters...)
	limit, offset := f.Pagination()
	rows, err := stmt.Order(v.CreatedAt.Desc(), v.ID.Desc()).Limit(limit).Offset(offset).Find()
	if err != nil {
		return nil, mapPGError(err)
	}
	out := make([]domain.AuditLog, len(rows))
	for i, row := range rows {
		out[i] = domain.AuditLog(*row)
	}
	return out, nil
}

func (d *AuditDAO) BatchInsertOperationLogs(ctx context.Context, logs []domain.OperationLog) error {
	if len(logs) == 0 {
		return nil
	}
	q, err := d.queries(ctx)
	if err != nil {
		return err
	}
	rows := make([]*model.OperationLog, len(logs))
	for i := range logs {
		row := model.OperationLog(logs[i])
		row.ID = 0
		if row.CreatedAt.IsZero() {
			row.CreatedAt = time.Now().UTC()
		}
		rows[i] = &row
	}
	return q.OperationLog.WithContext(ctx).CreateInBatches(rows, 100)
}

func (d *AuditDAO) ListOperationLogs(ctx context.Context, f domain.AuditLogFilter) ([]domain.OperationLog, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	v := q.OperationLog
	filters := auditWindow(f, v.TenantID, v.CreatedAt, exact{v.RequestID, f.RequestID},
		exact{v.Actor, f.Actor}, exact{v.Target, f.Target}, exact{v.Operation, f.Operation})
	stmt := v.WithContext(ctx).Where(filters...)
	limit, offset := f.Pagination()
	rows := make([]domain.OperationLog, 0)
	err = stmt.Order(v.CreatedAt.Desc(), v.ID.Desc()).Limit(limit).Offset(offset).Scan(&rows)
	if err != nil {
		return nil, mapPGError(err)
	}
	return rows, nil
}

type exact struct {
	column field.String
	value  string
}

func auditWindow(f domain.AuditLogFilter, tenant field.String, at field.Time, filters ...exact) []gen.Condition {
	conditions := []gen.Condition{tenant.Eq(f.TenantID)}
	for _, filter := range filters {
		if filter.value != "" {
			conditions = append(conditions, filter.column.Eq(filter.value))
		}
	}
	if f.From != nil {
		conditions = append(conditions, at.Gte(*f.From))
	}
	if f.To != nil {
		conditions = append(conditions, at.Lte(*f.To))
	}
	return conditions
}

// CommitOperation shares the provider transaction across all control DAOs.
func (d *AuditDAO) CommitOperation(ctx context.Context, op domain.OperationLog, write func(context.Context) (int64, error)) (int64, error) {
	err := d.provider.TX(ctx, func(tx context.Context) error {
		rev, err := write(tx)
		if err != nil {
			return err
		}
		op.Revision = rev
		auditCtx, cancel := context.WithTimeout(tx, 5*time.Second)
		defer cancel()
		if err = d.BatchInsertOperationLogs(auditCtx, []domain.OperationLog{op}); err != nil {
			return domain.ErrAuditUnavailable
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return op.Revision, nil
}
