package domain

import "time"

// AppStatus represents whether an M2M application credential is active or revoked.
type AppStatus string

const (
	AppStatusActive  AppStatus = "active"
	AppStatusRevoked AppStatus = "revoked"
)

// App represents an M2M application credential scoped to a tenant.
// SecretHash and HMACKeyID are never exposed in API responses.
type App struct {
	ID         int64      `json:"id"`
	TenantID   string     `json:"tenant_id"`
	Name       string     `json:"name"`
	KeyID      string     `json:"key_id"`
	SecretHash string     `json:"-"`
	HMACKeyID  string     `json:"-"`
	RateLimit  int        `json:"rate_limit"`
	Status     AppStatus  `json:"status"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}
