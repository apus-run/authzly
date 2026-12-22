package model

import (
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

type Tenant struct {
	ID           string
	Name         string
	DecisionMode domain.DecisionMode
	Status       domain.TenantStatus
	CreatedAt    time.Time `gorm:"autoCreateTime:false;default:(-)"`
	UpdatedAt    time.Time `gorm:"autoUpdateTime:false;default:(-)"`
}

func (Tenant) TableName() string { return "authz_tenants" }
