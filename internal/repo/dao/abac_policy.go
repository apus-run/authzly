package dao

import (
	"context"

	"github.com/apus-run/gala/components/db"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.ABACPolicyStore = (*ABACPolicyDAO)(nil)

// ABACPolicyDAO manages tenant ABAC policies.
type ABACPolicyDAO struct{ database }

func NewABACPolicyDAO(provider db.Provider) *ABACPolicyDAO {
	return &ABACPolicyDAO{database{provider: provider}}
}

func (d *ABACPolicyDAO) CreateABACPolicy(ctx context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error) {
	row := model.ABACPolicy{ABACPolicy: p}
	rev, err := d.mutatePolicy(ctx, p.TenantID, func(tx *query.Query) error {
		a := tx.ABACPolicy
		return a.WithContext(ctx).Omit(a.Version, a.UpdatedAt).Returning(&row, "version").Create(&row)
	})
	return row.ABACPolicy, rev, err
}

func (d *ABACPolicyDAO) ListABACPolicies(ctx context.Context, tenantID string) ([]domain.ABACPolicy, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	return abacPolicies(ctx, q, tenantID, false)
}

func (d *ABACPolicyDAO) UpdateABACPolicy(ctx context.Context, p domain.ABACPolicy) (domain.ABACPolicy, int64, error) {
	var row model.ABACPolicy
	rev, err := d.mutatePolicy(ctx, p.TenantID, func(tx *query.Query) error {
		a := tx.ABACPolicy
		return requireAffected(a.WithContext(ctx).Where(a.TenantID.Eq(p.TenantID), a.ID.Eq(p.ID)).
			Returning(&row).UpdateSimple(a.Name.Value(p.Name), a.Description.Value(p.Description),
			a.Resource.Value(p.Resource), a.Action.Value(p.Action), a.Effect.Value(string(p.Effect)),
			a.Expression.Value(p.Expression), a.Priority.Value(p.Priority), a.Enabled.Value(p.Enabled),
			a.Version.SetCol(a.Version.Add(1)), a.UpdatedAt.SetCol(a.UpdatedAt.Now())))
	})
	return row.ABACPolicy, rev, err
}

func (d *ABACPolicyDAO) DeleteABACPolicy(ctx context.Context, tenantID, id string) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		a := tx.ABACPolicy
		return requireAffected(a.WithContext(ctx).Where(a.TenantID.Eq(tenantID), a.ID.Eq(id)).Delete())
	})
}

func abacPolicies(ctx context.Context, q *query.Query, tenantID string, enabledOnly bool) ([]domain.ABACPolicy, error) {
	p := q.ABACPolicy
	stmt := p.WithContext(ctx).
		Select(p.ID, p.TenantID, p.Name, p.Description, p.Resource, p.Action, p.Effect,
			p.Expression, p.Priority, p.Enabled, p.Version).
		Where(p.TenantID.Eq(tenantID))
	if enabledOnly {
		stmt = stmt.Where(p.Enabled.Is(true))
	}
	var rows []domain.ABACPolicy
	err := stmt.Order(p.Priority, p.ID).Scan(&rows)
	return rows, err
}
