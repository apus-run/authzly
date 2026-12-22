package domain

import "github.com/apus-run/authzly/core/policy"

// Effect represents an allow or deny policy effect.
type Effect string

const (
	EffectAllow Effect = policy.Allow
	EffectDeny  Effect = policy.Deny
)

// Valid requires an explicit policy effect after any input defaults are applied.
func (e Effect) Valid() bool {
	return e == EffectAllow || e == EffectDeny
}
