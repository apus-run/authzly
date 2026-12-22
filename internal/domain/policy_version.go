package domain

import (
	"time"

	"github.com/apus-run/authzly/core/policy"
)

// PolicyChange is assigned by the control plane, never decoded from the caller.
type PolicyChange struct {
	Actor          string `json:"actor,omitempty"`
	RequestID      string `json:"request_id,omitempty"`
	SourceRevision int64  `json:"source_revision,omitempty"`
}

func (c PolicyChange) OperationName() string {
	if c.SourceRevision > 0 {
		return "rollback"
	}
	return "publish"
}

// PolicyVersion describes a baseline, publication or rollback. Other tenant
// changes advance the revision without creating a policy version.
type PolicyVersion struct {
	PolicyChange
	TenantID  string    `json:"tenant_id"`
	Revision  int64     `json:"revision"`
	Operation string    `json:"operation"`
	CreatedAt time.Time `json:"created_at"`
}

// PolicyRelease pairs the version metadata with the exact published document.
type PolicyRelease struct {
	PolicyVersion
	Set policy.Set `json:"policy_set"`
}
