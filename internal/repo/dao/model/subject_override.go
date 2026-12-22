package model

import "time"

type SubjectOverride struct {
	ID        int64
	TenantID  string
	SubjectID string
	Resource  string
	Action    string
	Effect    string
	ValidFrom *time.Time
	ExpiresAt *time.Time
	Reason    string
}

func (SubjectOverride) TableName() string { return "authz_subject_overrides" }
