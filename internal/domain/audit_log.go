package domain

import (
	"slices"
	"time"

	"github.com/apus-run/authzly/core"
)

// AuditLog records a single completed authorization decision for review.
type AuditLog struct {
	RequestMode     string        `json:"request_mode,omitempty"`
	SubjectKind     string        `json:"subject_kind,omitempty"`
	SubjectRawID    string        `json:"subject_raw_id,omitempty"`
	ResourceKind    string        `json:"resource_kind,omitempty"`
	ResourceRawID   string        `json:"resource_raw_id,omitempty"`
	Sources         []core.Source `json:"sources,omitempty"`
	Revision        int64         `json:"revision,omitempty"`
	ID              int64         `json:"id"`
	TenantID        string        `json:"tenant_id"`
	RequestID       string        `json:"request_id"`
	SubjectID       string        `json:"subject_id"`
	Resource        string        `json:"resource"`
	Action          string        `json:"action"`
	Allowed         bool          `json:"allowed"`
	Effect          string        `json:"effect"`
	Reason          string        `json:"reason"`
	MatchedPolicyID string        `json:"matched_policy_id,omitempty"`
	LatencyUS       int           `json:"latency_us"`
	CreatedAt       time.Time     `json:"created_at"`
}

// AuditLogFilter scopes audit log queries.
type AuditLogFilter struct {
	RequestID   string
	RequestMode string
	Actor       string
	Target      string
	Operation   string
	TenantID    string
	SubjectID   string
	Effect      string
	From        *time.Time
	To          *time.Time
	Limit       int
	Offset      int
}

// Pagination applies the same query bounds to every audit store.
func (f AuditLogFilter) Pagination() (limit, offset int) {
	limit = f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return limit, max(0, f.Offset)
}

const (
	LegacyRequest = "legacy"
	TypedRequest  = "typed"
)

// Clone detaches diagnostic slices before handing them to an async writer or a caller.
func (l AuditLog) Clone() AuditLog {
	l.Sources = slices.Clone(l.Sources)
	for i := range l.Sources {
		l.Sources[i].RolePath = slices.Clone(l.Sources[i].RolePath)
	}
	return l
}

// OperationLog records only identifiers and outcomes of control-plane writes.
type OperationLog struct {
	ID             int64     `json:"id"`
	TenantID       string    `json:"tenant_id"`
	RequestID      string    `json:"request_id"`
	Actor          string    `json:"actor"`
	Operation      string    `json:"operation"`
	Target         string    `json:"target"`
	RoleCode       string    `json:"role_code,omitempty"`
	Resource       string    `json:"resource,omitempty"`
	Action         string    `json:"action,omitempty"`
	Effect         string    `json:"effect,omitempty"`
	Result         string    `json:"result"`
	Revision       int64     `json:"revision,omitempty"`
	SourceRevision int64     `json:"source_revision,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}
