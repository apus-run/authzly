package domain

import "time"

// EntityType identifies the target entity of managed attributes.
type EntityType string

const (
	EntityTypeSubject  EntityType = "subject"
	EntityTypeResource EntityType = "resource"
)

// AttributeSet stores managed key-value attributes for a subject or resource within a tenant.
type AttributeSet struct {
	TenantID   string         `json:"tenant_id"`
	EntityType EntityType     `json:"entity_type"`
	EntityID   string         `json:"entity_id"`
	Attrs      map[string]any `json:"attrs"`
	UpdatedAt  time.Time      `json:"updated_at"`
}
