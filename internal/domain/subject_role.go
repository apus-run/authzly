package domain

import "time"

// SubjectRoleBinding binds a subject to a role within a tenant.
type SubjectRoleBinding struct {
	SubjectID string
	RoleCode  string
	ValidFrom *time.Time
	ExpiresAt *time.Time
}

func (b SubjectRoleBinding) Validity() ValidityWindow {
	return ValidityWindow{ValidFrom: b.ValidFrom, ExpiresAt: b.ExpiresAt}
}
