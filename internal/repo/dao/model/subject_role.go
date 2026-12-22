package model

import "time"

type SubjectRole struct {
	ID        int64
	TenantID  string
	SubjectID string
	RoleID    int64
	ValidFrom *time.Time
	ExpiresAt *time.Time
}

func (SubjectRole) TableName() string { return "authz_subject_roles" }
