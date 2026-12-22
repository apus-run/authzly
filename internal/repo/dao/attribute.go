package dao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gen/field"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

var (
	_ repo.DecisionAttributeStore = (*AttributeDAO)(nil)
	_ repo.AttributeStore         = (*AttributeDAO)(nil)
	_ repo.BatchAttributeStore    = (*AttributeDAO)(nil)
)

// AttributeDAO persists managed entity attributes in PostgreSQL authz_attributes.
type AttributeDAO struct {
	provider db.Provider
}

// NewAttributeDAO constructs an AttributeDAO backed by provider.
func NewAttributeDAO(provider db.Provider) *AttributeDAO {
	return &AttributeDAO{provider: provider}
}

func toAttributeSet(r *model.Attribute) (domain.AttributeSet, error) {
	attrs := map[string]any{}
	if len(r.Attrs) > 0 {
		if err := json.Unmarshal(r.Attrs, &attrs); err != nil {
			return domain.AttributeSet{}, fmt.Errorf("unmarshal attrs: %w", err)
		}
	}
	return domain.AttributeSet{
		TenantID:   r.TenantID,
		EntityType: domain.EntityType(r.EntityType),
		EntityID:   r.EntityID,
		Attrs:      attrs,
		UpdatedAt:  r.UpdatedAt,
	}, nil
}

func (d *AttributeDAO) UpsertAttributes(ctx context.Context, attr domain.AttributeSet) (domain.AttributeSet, error) {
	raw, err := marshalJSONMap(attr.Attrs)
	if err != nil {
		return domain.AttributeSet{}, err
	}
	row := model.Attribute{
		TenantID:   attr.TenantID,
		EntityType: string(attr.EntityType),
		EntityID:   attr.EntityID,
		Attrs:      raw,
		UpdatedAt:  time.Now().UTC(),
	}
	err = d.provider.DB(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: tenantColumn}, {Name: "entity_type"}, {Name: "entity_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"attrs":       raw,
			updatedColumn: gorm.Expr("now()"),
		}),
	}).Create(&row).Error
	if err != nil {
		return domain.AttributeSet{}, mapPGError(err)
	}
	return toAttributeSet(&row)
}

func (d *AttributeDAO) GetAttributes(ctx context.Context, tenantID string, entityType domain.EntityType, entityID string) (domain.AttributeSet, error) {
	var row model.Attribute
	err := d.provider.DB(ctx).
		Where("tenant_id = ? AND entity_type = ? AND entity_id = ?", tenantID, string(entityType), entityID).
		First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.AttributeSet{}, domain.ErrNotFound
		}
		return domain.AttributeSet{}, err
	}
	return toAttributeSet(&row)
}

func (d *AttributeDAO) GetAttributesBatch(ctx context.Context, tenantID string, kind domain.EntityType, ids []string) (map[string]domain.AttributeSet, error) {
	out := make(map[string]domain.AttributeSet, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	a := query.ForAttributes(d.provider.DB(ctx))
	rows, err := a.WithContext(ctx).Where(a.TenantID.Eq(tenantID), a.EntityType.Eq(string(kind)), a.EntityID.In(ids...)).Find()
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		item, err := toAttributeSet(row)
		if err != nil {
			return nil, err
		}
		out[item.EntityID] = item
	}
	return out, nil
}

// GetDecisionAttributes uses a single statement and the current transaction.
func (d *AttributeDAO) GetDecisionAttributes(ctx context.Context, tenantID string, subjects, resources []string) (repo.DecisionAttributes, error) {
	var result repo.DecisionAttributes
	// A single clause.Or condition can be lifted to a top-level OR by GORM.
	// Route one-sided reads through the existing tenant-scoped batch query.
	if len(subjects) == 0 {
		rows, err := d.GetAttributesBatch(ctx, tenantID, domain.EntityTypeResource, resources)
		return repo.DecisionAttributes{Resources: rows}, err
	}
	if len(resources) == 0 {
		rows, err := d.GetAttributesBatch(ctx, tenantID, domain.EntityTypeSubject, subjects)
		return repo.DecisionAttributes{Subjects: rows}, err
	}
	a := query.ForAttributes(d.provider.DB(ctx))
	rows, err := a.WithContext(ctx).Where(a.TenantID.Eq(tenantID), field.Or(
		field.And(a.EntityType.Eq(string(domain.EntityTypeSubject)), a.EntityID.In(subjects...)),
		field.And(a.EntityType.Eq(string(domain.EntityTypeResource)), a.EntityID.In(resources...)),
	)).Find()
	if err != nil {
		return result, err
	}
	for _, row := range rows {
		item, err := toAttributeSet(row)
		if err != nil {
			return repo.DecisionAttributes{}, err
		}
		target := &result.Subjects
		if item.EntityType == domain.EntityTypeResource {
			target = &result.Resources
		}
		if *target == nil {
			*target = make(map[string]domain.AttributeSet)
		}
		(*target)[item.EntityID] = item
	}
	return result, nil
}

func (d *AttributeDAO) DeleteAttributes(ctx context.Context, tenantID string, entityType domain.EntityType, entityID string) error {
	res := d.provider.DB(ctx).
		Where("tenant_id = ? AND entity_type = ? AND entity_id = ?", tenantID, string(entityType), entityID).
		Delete(&model.Attribute{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}
