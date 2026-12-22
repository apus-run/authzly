package model

import "time"

type Attribute struct {
	TenantID   string    `gorm:"column:tenant_id;primaryKey"`
	EntityType string    `gorm:"column:entity_type;primaryKey"`
	EntityID   string    `gorm:"column:entity_id;primaryKey"`
	Attrs      []byte    `gorm:"column:attrs;type:jsonb"`
	UpdatedAt  time.Time `gorm:"column:updated_at"`
}

func (Attribute) TableName() string { return "authz_attributes" }
