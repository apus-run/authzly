package dao

import (
	"context"

	"github.com/apus-run/gala/components/db"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.RoleStore = (*RoleDAO)(nil)

// RoleDAO manages tenant roles.
type RoleDAO struct{ database }

func NewRoleDAO(provider db.Provider) *RoleDAO {
	return &RoleDAO{database{provider: provider}}
}

func (d *RoleDAO) CreateRole(ctx context.Context, r domain.Role) (domain.Role, int64, error) {
	row := model.Role{Role: r}
	rev, err := d.mutatePolicy(ctx, r.TenantID, func(tx *query.Query) error {
		role := tx.Role
		return role.WithContext(ctx).Omit(role.ID, role.CreatedAt, role.UpdatedAt).Returning(&row, "id", "created_at", updatedColumn).Create(&row)
	})
	return row.Role, rev, err
}

func (d *RoleDAO) ListRoles(ctx context.Context, tenantID string) ([]domain.Role, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	r := q.Role
	var rows []domain.Role
	err = r.WithContext(ctx).Select(r.ID, r.TenantID, r.Code, r.Name, r.Description, r.CreatedAt, r.UpdatedAt).
		Where(r.TenantID.Eq(tenantID)).Order(r.Code).Scan(&rows)
	return rows, err
}

func (d *RoleDAO) DeleteRole(ctx context.Context, tenantID, code string) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		r := tx.Role
		return requireAffected(r.WithContext(ctx).Where(r.TenantID.Eq(tenantID), r.Code.Eq(code)).Delete())
	})
}

func lookupRoleID(ctx context.Context, tx *query.Query, tenantID, code string) (int64, error) {
	r := tx.Role
	row, err := r.WithContext(ctx).Select(r.ID).Where(r.TenantID.Eq(tenantID), r.Code.Eq(code)).Take()
	if err != nil {
		return 0, mapPGError(err)
	}
	return row.ID, nil
}
