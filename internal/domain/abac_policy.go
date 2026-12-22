package domain

// ABACPolicy is a persisted CEL-backed ABAC rule scoped to a tenant.
type ABACPolicy struct {
	ID          string
	TenantID    string
	Name        string
	Description string
	Resource    string
	Action      string
	Effect      Effect
	Expression  string
	Priority    int
	Enabled     bool
	Version     int
}
