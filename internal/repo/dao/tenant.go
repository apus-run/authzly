package dao

import (
	"context"
	"fmt"
	"time"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gen/field"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.TenantStore = (*TenantDAO)(nil)

// TenantDAO manages tenant settings.
type TenantDAO struct{ database }

func NewTenantDAO(provider db.Provider) *TenantDAO {
	return &TenantDAO{database{provider: provider}}
}

func (d *TenantDAO) CreateTenant(ctx context.Context, t domain.Tenant) (domain.Tenant, int64, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return domain.Tenant{}, 0, err
	}
	t = t.WithDefaults()
	row := model.Tenant(t)
	err = q.Transaction(func(tx *query.Query) error {
		a := tx.Tenant
		if createErr := a.WithContext(ctx).Omit(a.CreatedAt, a.UpdatedAt).Returning(&row, "created_at", updatedColumn).Create(&row); createErr != nil {
			return mapPGError(createErr)
		}
		return createPolicyState(ctx, tx, t.ID)
	})
	if err != nil {
		return domain.Tenant{}, 0, err
	}
	return domain.Tenant(row), 1, nil
}

func (d *TenantDAO) ListTenants(ctx context.Context) ([]domain.Tenant, error) {
	q, err := d.queries(ctx)
	if err != nil {
		return nil, err
	}
	t := q.Tenant
	var rows []domain.Tenant
	err = t.WithContext(ctx).Select(t.ID, t.Name, t.DecisionMode, t.Status, t.CreatedAt, t.UpdatedAt).Order(t.ID).Scan(&rows)
	return rows, err
}

func (d *TenantDAO) UpdateTenant(ctx context.Context, t domain.Tenant) (domain.Tenant, int64, error) {
	var row model.Tenant
	rev, err := d.mutatePolicy(ctx, t.ID, func(tx *query.Query) error {
		a := tx.Tenant
		changes := []field.AssignExpr{a.UpdatedAt.SetCol(a.UpdatedAt.Now())}
		if t.Name != "" {
			changes = append(changes, a.Name.Value(t.Name))
		}
		if t.DecisionMode != "" {
			changes = append(changes, a.DecisionMode.Value(string(t.DecisionMode)))
		}
		if t.Status != "" {
			changes = append(changes, a.Status.Value(string(t.Status)))
		}
		info, err := a.WithContext(ctx).Where(a.ID.Eq(t.ID)).Returning(&row).UpdateSimple(changes...)
		if err != nil {
			return err
		}
		if info.RowsAffected == 0 {
			return domain.ErrTenantNotFound
		}
		return nil
	})
	return domain.Tenant(row), rev, err
}

type tenantHeader struct {
	Status       domain.TenantStatus
	DecisionMode domain.DecisionMode
	Revision     int64
	Now          time.Time
}

// Read policy state and PostgreSQL's transaction clock in a single round trip.
func readHeader(ctx context.Context, q *query.Query, tenantID string) (tenantHeader, error) {
	t, state := q.Tenant, q.PolicyState
	var h tenantHeader
	err := t.WithContext(ctx).
		Select(t.Status, t.DecisionMode, state.Revision, state.UpdatedAt.Now().As("now")).
		Join(state, state.TenantID.EqCol(t.ID)).
		Where(t.ID.Eq(tenantID)).Scan(&h)
	if err != nil {
		return h, fmt.Errorf("dao: load tenant header %q: %w", tenantID, err)
	}
	if h.Status == "" {
		return h, domain.ErrTenantNotFound
	}
	if h.Status == domain.TenantStatusDisabled {
		return h, domain.ErrTenantDisabled
	}
	return h, nil
}
