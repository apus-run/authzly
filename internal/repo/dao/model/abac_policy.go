package model

import (
	"time"

	"github.com/apus-run/authzly/internal/domain"
)

type ABACPolicy struct {
	domain.ABACPolicy
	UpdatedAt time.Time `gorm:"autoUpdateTime:false;default:(-)"`
}

func (ABACPolicy) TableName() string { return "authz_abac_policies" }
