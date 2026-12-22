package domain

import "time"

// SubjectOverrideRule directly grants or denies a permission to a subject,
// taking precedence over role-level policies.
type SubjectOverrideRule struct {
	SubjectID string
	Resource  string
	Action    string
	Effect    Effect
	ValidFrom *time.Time
	ExpiresAt *time.Time
	Reason    string
}

func (r SubjectOverrideRule) Validity() ValidityWindow {
	return ValidityWindow{ValidFrom: r.ValidFrom, ExpiresAt: r.ExpiresAt}
}
