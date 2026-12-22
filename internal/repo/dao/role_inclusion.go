package dao

import (
	"context"

	"github.com/apus-run/gala/components/db"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.RoleInclusionStore = (*RoleInclusionDAO)(nil)

// RoleInclusionDAO manages role inheritance links.
type RoleInclusionDAO struct{ database }

func NewRoleInclusionDAO(provider db.Provider) *RoleInclusionDAO {
	return &RoleInclusionDAO{database{provider: provider}}
}

func inclusion(ctx context.Context, tx *query.Query, tenantID, parent, child string) (*model.RoleInclusion, error) {
	parentID, err := lookupRoleID(ctx, tx, tenantID, parent)
	if err != nil {
		return nil, err
	}
	childID, err := lookupRoleID(ctx, tx, tenantID, child)
	if err != nil {
		return nil, err
	}
	return &model.RoleInclusion{TenantID: tenantID, ParentRoleID: parentID, ChildRoleID: childID}, nil
}

func (d *RoleInclusionDAO) AddRoleInclusion(ctx context.Context, tenantID, parentRoleCode, childRoleCode string) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		link, err := inclusion(ctx, tx, tenantID, parentRoleCode, childRoleCode)
		if err != nil {
			return err
		}
		return tx.RoleInclusion.WithContext(ctx).Create(link)
	})
}

func (d *RoleInclusionDAO) ListRoleInclusions(ctx context.Context, tenantID string) ([]domain.RoleInclusionLink, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	return roleInclusions(ctx, q, tenantID)
}

func (d *RoleInclusionDAO) RemoveRoleInclusion(ctx context.Context, tenantID, parentRoleCode, childRoleCode string) (int64, error) {
	return d.mutatePolicy(ctx, tenantID, func(tx *query.Query) error {
		link, err := inclusion(ctx, tx, tenantID, parentRoleCode, childRoleCode)
		if err != nil {
			return err
		}
		r := tx.RoleInclusion
		return requireAffected(r.WithContext(ctx).Where(r.TenantID.Eq(tenantID),
			r.ParentRoleID.Eq(link.ParentRoleID), r.ChildRoleID.Eq(link.ChildRoleID)).Delete())
	})
}

func roleInclusions(ctx context.Context, q *query.Query, tenantID string) ([]domain.RoleInclusionLink, error) {
	link := q.RoleInclusion
	parent, child := q.Role.As("parent"), q.Role.As("child")
	var rows []domain.RoleInclusionLink
	err := link.WithContext(ctx).
		Select(parent.Code.As("parent_role_code"), child.Code.As("child_role_code")).
		Join(parent, parent.ID.EqCol(link.ParentRoleID), parent.TenantID.EqCol(link.TenantID)).
		Join(child, child.ID.EqCol(link.ChildRoleID), child.TenantID.EqCol(link.TenantID)).
		Where(link.TenantID.Eq(tenantID)).
		Order(link.ID).Scan(&rows)
	return rows, err
}
