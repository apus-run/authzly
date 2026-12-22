package model

import "time"

type App struct {
	ID         int64      `gorm:"column:id;primaryKey;autoIncrement"`
	TenantID   string     `gorm:"column:tenant_id"`
	Name       string     `gorm:"column:name"`
	KeyID      string     `gorm:"column:key_id"`
	SecretHash string     `gorm:"column:secret_hash"`
	HMACKeyID  string     `gorm:"column:hmac_key_id"`
	RateLimit  int        `gorm:"column:rate_limit"`
	Status     string     `gorm:"column:status"`
	ExpiresAt  *time.Time `gorm:"column:expires_at"`
	CreatedAt  time.Time  `gorm:"column:created_at"`
	UpdatedAt  time.Time  `gorm:"column:updated_at"`
}

func (App) TableName() string { return "authz_apps" }
