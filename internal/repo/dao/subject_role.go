package dao

import (
	"context"
	"time"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm/clause"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.SubjectRoleStore = (*SubjectRoleDAO)(nil)

// SubjectRoleDAO manages subject role assignments.
type SubjectRoleDAO struct{ database }

func NewSubjectRoleDAO(provider db.Provider) *SubjectRoleDAO {
	return &SubjectRoleDAO{database{provider: provider}}
}

func (d *SubjectRoleDAO) AssignSubjectRole(ctx context.Context, tenantID string, binding domain.SubjectRoleBinding) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		id, err := lookupRoleID(ctx, tx, tenantID, binding.RoleCode)
		if err != nil {
			return err
		}
		return tx.SubjectRole.WithContext(ctx).Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: tenantColumn}, {Name: "subject_id"}, {Name: "role_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"valid_from", "expires_at"}),
		}).Create(&model.SubjectRole{
			TenantID: tenantID, SubjectID: binding.SubjectID, RoleID: id,
			ValidFrom: binding.ValidFrom, ExpiresAt: binding.ExpiresAt,
		})
	})
}

func (d *SubjectRoleDAO) ListSubjectRoles(ctx context.Context, tenantID, subjectID string) ([]domain.SubjectRoleBinding, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	return subjectRoles(ctx, q, tenantID, subjectID, nil)
}

func (d *SubjectRoleDAO) RevokeSubjectRole(ctx context.Context, tenantID, subjectID, roleCode string) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		id, err := lookupRoleID(ctx, tx, tenantID, roleCode)
		if err != nil {
			return err
		}
		b := tx.SubjectRole
		return requireAffected(b.WithContext(ctx).Where(b.TenantID.Eq(tenantID), b.SubjectID.Eq(subjectID), b.RoleID.Eq(id)).Delete())
	})
}

// The control plane lists all bindings. Snapshots supply the transaction time.
func subjectRoles(ctx context.Context, q *query.Query, tenantID, subjectID string, at *time.Time) ([]domain.SubjectRoleBinding, error) {
	b, r := q.SubjectRole, q.Role
	stmt := b.WithContext(ctx).
		Select(b.SubjectID, r.Code.As("role_code"), b.ValidFrom, b.ExpiresAt).
		Join(r, r.ID.EqCol(b.RoleID), r.TenantID.EqCol(b.TenantID)).
		Where(b.TenantID.Eq(tenantID))
	if subjectID != "" {
		stmt = stmt.Where(b.SubjectID.Eq(subjectID))
	}
	if at != nil {
		stmt = stmt.Where(activeAt(b.ValidFrom, b.ExpiresAt, *at))
	}
	var rows []domain.SubjectRoleBinding
	err := stmt.Order(b.ID).Scan(&rows)
	return rows, err
}
