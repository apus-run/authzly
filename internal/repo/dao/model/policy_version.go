package model

import "time"

type PolicyVersion struct {
	TenantID       string `gorm:"primaryKey"`
	Revision       int64  `gorm:"primaryKey;autoIncrement:false"`
	PolicySet      string `gorm:"type:jsonb"`
	Operation      string
	SourceRevision int64
	Actor          string
	RequestID      string
	CreatedAt      time.Time
}

func (PolicyVersion) TableName() string { return "authz_policy_versions" }
