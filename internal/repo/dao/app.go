package dao

import (
	"context"
	"errors"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var _ repo.AppStore = (*AppDAO)(nil)

// AppDAO persists M2M application credentials in PostgreSQL authz_apps.
type AppDAO struct {
	provider db.Provider
}

// NewAppDAO constructs an AppDAO backed by provider.
func NewAppDAO(provider db.Provider) *AppDAO {
	return &AppDAO{provider: provider}
}

func toApp(r *model.App) domain.App {
	return domain.App{
		ID:         r.ID,
		TenantID:   r.TenantID,
		Name:       r.Name,
		KeyID:      r.KeyID,
		SecretHash: r.SecretHash,
		HMACKeyID:  r.HMACKeyID,
		RateLimit:  r.RateLimit,
		Status:     domain.AppStatus(r.Status),
		ExpiresAt:  r.ExpiresAt,
		CreatedAt:  r.CreatedAt,
		UpdatedAt:  r.UpdatedAt,
	}
}

func (d *AppDAO) CreateApp(ctx context.Context, app domain.App) (domain.App, error) {
	status := string(app.Status)
	if status == "" {
		status = string(domain.AppStatusActive)
	}
	row := model.App{
		TenantID:   app.TenantID,
		Name:       app.Name,
		KeyID:      app.KeyID,
		SecretHash: app.SecretHash,
		HMACKeyID:  app.HMACKeyID,
		RateLimit:  app.RateLimit,
		Status:     status,
		ExpiresAt:  app.ExpiresAt,
	}
	if err := d.provider.DB(ctx).Create(&row).Error; err != nil {
		return domain.App{}, mapPGError(err)
	}
	return toApp(&row), nil
}

func (d *AppDAO) ListApps(ctx context.Context, tenantID string) ([]domain.App, error) {
	q := d.provider.DB(ctx).Model(&model.App{})
	if tenantID != "" {
		q = q.Where("tenant_id = ?", tenantID)
	}
	var rows []model.App
	if err := q.Order("id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]domain.App, 0, len(rows))
	for i := range rows {
		out = append(out, toApp(&rows[i]))
	}
	return out, nil
}

func (d *AppDAO) GetAppByKeyID(ctx context.Context, keyID string) (domain.App, error) {
	var row model.App
	err := d.provider.DB(ctx).Where("key_id = ?", keyID).First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.App{}, domain.ErrNotFound
		}
		return domain.App{}, err
	}
	return toApp(&row), nil
}

func (d *AppDAO) RevokeApp(ctx context.Context, tenantID, keyID string) error {
	res := d.provider.DB(ctx).
		Model(&model.App{}).
		Where("tenant_id = ? AND key_id = ?", tenantID, keyID).
		Updates(map[string]any{
			"status":      string(domain.AppStatusRevoked),
			updatedColumn: gorm.Expr("now()"),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// BootstrapSystemApp serializes first-time provisioning against the seeded
// tenant. An existing application, even a revoked one, closes this path.
func (d *AppDAO) BootstrapSystemApp(ctx context.Context, provision func(context.Context) error) error {
	return d.provider.TX(ctx, func(tx context.Context) error {
		q := query.Use(d.provider.DB(tx))
		tenant, app := q.Tenant, q.App
		_, err := tenant.WithContext(tx).Clauses(clause.Locking{Strength: "UPDATE"}).
			Where(tenant.ID.Eq(domain.SystemTenantID), tenant.Status.Eq(string(domain.TenantStatusActive))).Take()
		if err != nil {
			return mapPGError(err)
		}
		n, err := app.WithContext(tx).Where(app.TenantID.Eq(domain.SystemTenantID)).Count()
		if err != nil {
			return err
		}
		if n != 0 {
			return domain.ErrConflict
		}
		return provision(tx)
	})
}
