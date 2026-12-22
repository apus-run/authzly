package domain

import "time"

// ValidityWindow is the half-open interval [ValidFrom, ExpiresAt) shared by
// role bindings and subject overrides. A nil endpoint is unbounded.
type ValidityWindow struct {
	ValidFrom *time.Time
	ExpiresAt *time.Time
}

func (w ValidityWindow) Valid() bool {
	return w.ValidFrom == nil || w.ExpiresAt == nil || w.ValidFrom.Before(*w.ExpiresAt)
}

func (w ValidityWindow) ActiveAt(now time.Time) bool {
	return (w.ValidFrom == nil || !now.Before(*w.ValidFrom)) &&
		(w.ExpiresAt == nil || now.Before(*w.ExpiresAt))
}

// NextBoundary returns the next instant when the grant changes state.
func (w ValidityWindow) NextBoundary(now time.Time) (time.Time, bool) {
	if !w.Valid() {
		return time.Time{}, false
	}
	if w.ValidFrom != nil && now.Before(*w.ValidFrom) {
		return *w.ValidFrom, true
	}
	if w.ExpiresAt != nil && now.Before(*w.ExpiresAt) {
		return *w.ExpiresAt, true
	}
	return time.Time{}, false
}
