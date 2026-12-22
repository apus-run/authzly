package dao

import (
	"context"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm/clause"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.RolePolicyStore = (*RolePolicyDAO)(nil)

// RolePolicyDAO manages role permission rules.
type RolePolicyDAO struct{ database }

func NewRolePolicyDAO(provider db.Provider) *RolePolicyDAO {
	return &RolePolicyDAO{database{provider: provider}}
}

func (d *RolePolicyDAO) AddRolePolicy(ctx context.Context, tenantID string, rule domain.RolePolicyRule) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		id, err := lookupRoleID(ctx, tx, tenantID, rule.RoleCode)
		if err != nil {
			return err
		}
		return tx.RolePolicy.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&model.RolePolicy{
			TenantID: tenantID, RoleID: id, Resource: rule.Resource, Action: rule.Action, Effect: string(rule.Effect),
		})
	})
}

func (d *RolePolicyDAO) ListRolePolicies(ctx context.Context, tenantID, roleCode string) ([]domain.RolePolicyRule, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	return rolePolicies(ctx, q, tenantID, roleCode)
}

func (d *RolePolicyDAO) RemoveRolePolicy(ctx context.Context, tenantID string, rule domain.RolePolicyRule) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		id, err := lookupRoleID(ctx, tx, tenantID, rule.RoleCode)
		if err != nil {
			return err
		}
		p := tx.RolePolicy
		return requireAffected(p.WithContext(ctx).Where(p.TenantID.Eq(tenantID), p.RoleID.Eq(id),
			p.Resource.Eq(rule.Resource), p.Action.Eq(rule.Action), p.Effect.Eq(string(rule.Effect))).Delete())
	})
}

func rolePolicies(ctx context.Context, q *query.Query, tenantID, roleCode string) ([]domain.RolePolicyRule, error) {
	p, r := q.RolePolicy, q.Role
	stmt := p.WithContext(ctx).
		Select(r.Code.As("role_code"), p.Resource, p.Action, p.Effect).
		Join(r, r.ID.EqCol(p.RoleID), r.TenantID.EqCol(p.TenantID)).
		Where(p.TenantID.Eq(tenantID))
	if roleCode != "" {
		stmt = stmt.Where(r.Code.Eq(roleCode))
	}
	var rows []domain.RolePolicyRule
	err := stmt.Order(p.ID).Scan(&rows)
	return rows, err
}
