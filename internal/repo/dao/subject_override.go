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

var _ repo.SubjectOverrideStore = (*SubjectOverrideDAO)(nil)

// SubjectOverrideDAO manages direct subject permissions.
type SubjectOverrideDAO struct{ database }

func NewSubjectOverrideDAO(provider db.Provider) *SubjectOverrideDAO {
	return &SubjectOverrideDAO{database{provider: provider}}
}

func (d *SubjectOverrideDAO) SetSubjectOverride(ctx context.Context, tenantID string, ov domain.SubjectOverrideRule) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		return tx.SubjectOverride.WithContext(ctx).Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: tenantColumn}, {Name: "subject_id"}, {Name: "resource"}, {Name: "action"}, {Name: "effect"}},
			DoUpdates: clause.AssignmentColumns([]string{"valid_from", "expires_at", "reason"}),
		}).Create(&model.SubjectOverride{
			TenantID: tenantID, SubjectID: ov.SubjectID, Resource: ov.Resource,
			Action: ov.Action, Effect: string(ov.Effect), ValidFrom: ov.ValidFrom, ExpiresAt: ov.ExpiresAt, Reason: ov.Reason,
		})
	})
}

func (d *SubjectOverrideDAO) ListSubjectOverrides(ctx context.Context, tenantID, subjectID string) ([]domain.SubjectOverrideRule, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	return subjectOverrides(ctx, q, tenantID, subjectID, nil)
}

func (d *SubjectOverrideDAO) RemoveSubjectOverride(ctx context.Context, tenantID, subjectID, resource, action string, effect domain.Effect) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		o := tx.SubjectOverride
		return requireAffected(o.WithContext(ctx).Where(o.TenantID.Eq(tenantID), o.SubjectID.Eq(subjectID),
			o.Resource.Eq(resource), o.Action.Eq(action), o.Effect.Eq(string(effect))).Delete())
	})
}

func subjectOverrides(ctx context.Context, q *query.Query, tenantID, subjectID string, at *time.Time) ([]domain.SubjectOverrideRule, error) {
	o := q.SubjectOverride
	stmt := o.WithContext(ctx).
		Select(o.SubjectID, o.Resource, o.Action, o.Effect, o.ValidFrom, o.ExpiresAt, o.Reason).
		Where(o.TenantID.Eq(tenantID))
	if subjectID != "" {
		stmt = stmt.Where(o.SubjectID.Eq(subjectID))
	}
	if at != nil {
		stmt = stmt.Where(activeAt(o.ValidFrom, o.ExpiresAt, *at))
	}
	var rows []domain.SubjectOverrideRule
	err := stmt.Order(o.ID).Scan(&rows)
	return rows, err
}
