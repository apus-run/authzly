package domain

import "time"

// ABACSchema registers expected subject, resource, and environment attribute schemas for a resource type.
type ABACSchema struct {
	ID             int64          `json:"id"`
	TenantID       string         `json:"tenant_id"`
	ResourceType   string         `json:"resource_type"`
	SubjectSchema  map[string]any `json:"subject_schema"`
	ResourceSchema map[string]any `json:"resource_schema"`
	EnvSchema      map[string]any `json:"env_schema"`
	Version        int            `json:"version"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}
