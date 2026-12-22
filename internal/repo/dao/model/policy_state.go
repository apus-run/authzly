package model

import "time"

type PolicyState struct {
	TenantID  string `gorm:"primaryKey"`
	Revision  int64
	PolicySet string    `gorm:"type:jsonb;default:(-)"`
	UpdatedAt time.Time `gorm:"autoUpdateTime:false;default:(-)"`
}

func (PolicyState) TableName() string { return "authz_policy_state" }
