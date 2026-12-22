package dao

import (
	"context"
	"errors"
	"fmt"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo"
	"github.com/apus-run/authzly/internal/repo/dao/model"
)

var _ repo.SchemaStore = (*SchemaDAO)(nil)

// SchemaDAO persists ABAC attribute schemas in PostgreSQL authz_abac_schemas.
type SchemaDAO struct {
	provider db.Provider
}

// NewSchemaDAO constructs a SchemaDAO backed by provider.
func NewSchemaDAO(provider db.Provider) *SchemaDAO {
	return &SchemaDAO{provider: provider}
}

func toABACSchema(r *model.ABACSchema) (domain.ABACSchema, error) {
	subj, err := unmarshalJSONMap(r.SubjectSchema)
	if err != nil {
		return domain.ABACSchema{}, fmt.Errorf("unmarshal subject_schema: %w", err)
	}
	res, err := unmarshalJSONMap(r.ResourceSchema)
	if err != nil {
		return domain.ABACSchema{}, fmt.Errorf("unmarshal resource_schema: %w", err)
	}
	env, err := unmarshalJSONMap(r.EnvSchema)
	if err != nil {
		return domain.ABACSchema{}, fmt.Errorf("unmarshal env_schema: %w", err)
	}
	return domain.ABACSchema{
		ID:             r.ID,
		TenantID:       r.TenantID,
		ResourceType:   r.ResourceType,
		SubjectSchema:  subj,
		ResourceSchema: res,
		EnvSchema:      env,
		Version:        r.Version,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
	}, nil
}

func (d *SchemaDAO) UpsertABACSchema(ctx context.Context, schema domain.ABACSchema) (domain.ABACSchema, error) {
	subjRaw, err := marshalJSONMap(schema.SubjectSchema)
	if err != nil {
		return domain.ABACSchema{}, err
	}
	resRaw, err := marshalJSONMap(schema.ResourceSchema)
	if err != nil {
		return domain.ABACSchema{}, err
	}
	envRaw, err := marshalJSONMap(schema.EnvSchema)
	if err != nil {
		return domain.ABACSchema{}, err
	}
	row := model.ABACSchema{
		TenantID:       schema.TenantID,
		ResourceType:   schema.ResourceType,
		SubjectSchema:  subjRaw,
		ResourceSchema: resRaw,
		EnvSchema:      envRaw,
		Version:        1,
	}
	err = d.provider.DB(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: tenantColumn}, {Name: "resource_type"}},
		DoUpdates: clause.Assignments(map[string]any{
			"subject_schema":  subjRaw,
			"resource_schema": resRaw,
			"env_schema":      envRaw,
			"version":         gorm.Expr("authz_abac_schemas.version + 1"),
			updatedColumn:     gorm.Expr("now()"),
		}),
	}).Create(&row).Error
	if err != nil {
		return domain.ABACSchema{}, mapPGError(err)
	}
	return d.GetABACSchema(ctx, schema.TenantID, schema.ResourceType)
}

func (d *SchemaDAO) GetABACSchema(ctx context.Context, tenantID, resourceType string) (domain.ABACSchema, error) {
	var row model.ABACSchema
	err := d.provider.DB(ctx).
		Where("tenant_id = ? AND resource_type = ?", tenantID, resourceType).
		First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.ABACSchema{}, domain.ErrNotFound
		}
		return domain.ABACSchema{}, err
	}
	return toABACSchema(&row)
}

func (d *SchemaDAO) ListABACSchemas(ctx context.Context, tenantID string) ([]domain.ABACSchema, error) {
	q := d.provider.DB(ctx).Model(&model.ABACSchema{})
	if tenantID != "" {
		q = q.Where("tenant_id = ?", tenantID)
	}
	var rows []model.ABACSchema
	if err := q.Order("resource_type ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]domain.ABACSchema, 0, len(rows))
	for i := range rows {
		item, err := toABACSchema(&rows[i])
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}
