// Package dao provides database access objects for authorization tables.
package dao

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/apus-run/gala/components/db"
	"gorm.io/gen"
	"gorm.io/gen/field"
	"gorm.io/gorm"

	"github.com/apus-run/authzly/internal/domain"
	"github.com/apus-run/authzly/internal/repo/dao/query"
)

const tenantColumn, updatedColumn = "tenant_id", "updated_at"

type database struct {
	provider db.Provider
	db       *gorm.DB
}

func (d *database) queries(ctx context.Context) (*query.Query, error) {
	if d.provider != nil {
		return query.Use(d.provider.DB(ctx)), nil
	}
	if d.db != nil {
		return query.Use(d.db.WithContext(ctx)), nil
	}
	return nil, errors.New("dao: db is nil")
}

func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return domain.ErrConflict
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.ErrNotFound
	}
	msg := err.Error()
	if strings.Contains(msg, "role inclusion cycle detected") {
		return domain.ErrRoleCycle
	}
	if strings.Contains(msg, "duplicate key value") {
		return domain.ErrConflict
	}
	return err
}

func requireAffected(info gen.ResultInfo, err error) error {
	if err != nil {
		return err
	}
	if info.RowsAffected == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// activeAt implements [valid_from, expires_at) with NULL as an open end.
func activeAt(start, end field.Time, now time.Time) field.Expr {
	return field.And(
		field.Or(start.IsNull(), start.Lte(now)),
		field.Or(end.IsNull(), end.Gt(now)),
	)
}

func marshalJSONMap(m map[string]any) ([]byte, error) {
	if m == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}

func unmarshalJSONMap(raw []byte) (map[string]any, error) {
	out := map[string]any{}
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}
