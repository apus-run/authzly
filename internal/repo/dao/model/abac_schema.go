package model

import "time"

type ABACSchema struct {
	ID             int64     `gorm:"column:id;primaryKey;autoIncrement"`
	TenantID       string    `gorm:"column:tenant_id"`
	ResourceType   string    `gorm:"column:resource_type"`
	SubjectSchema  []byte    `gorm:"column:subject_schema;type:jsonb"`
	ResourceSchema []byte    `gorm:"column:resource_schema;type:jsonb"`
	EnvSchema      []byte    `gorm:"column:env_schema;type:jsonb"`
	Version        int       `gorm:"column:version"`
	CreatedAt      time.Time `gorm:"column:created_at"`
	UpdatedAt      time.Time `gorm:"column:updated_at"`
}

func (ABACSchema) TableName() string { return "authz_abac_schemas" }
