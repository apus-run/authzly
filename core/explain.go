package core

import (
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/core/rbac"
)

// Source is a diagnostic step, never an authorization decision. Only the
// matching rule's identifiers, scope and outcome are safe to retain.
type Source struct {
	Layer     string   `json:"layer"`
	Kind      string   `json:"kind,omitempty"`
	Outcome   string   `json:"outcome"`
	Effect    string   `json:"effect,omitempty"`
	PolicyID  string   `json:"policy_id,omitempty"`
	Principal string   `json:"principal,omitempty"`
	RolePath  []string `json:"role_path,omitempty"`
	Resource  string   `json:"resource,omitempty"`
	Action    string   `json:"action,omitempty"`
}

const (
	maxSources     = 16
	conditionFalse = "condition_false"
)

type explanation struct {
	steps          [maxSources + 2]Source
	count          int
	lastMatchLayer string
}

// Reserve one extra slot for the first matching rule in a new layer, or the
// explicit denial that overrides it. Fill expensive fields only for kept steps.
func (x *explanation) add(step Source) *Source {
	decisive := step.Outcome == policy.Matched && (step.Layer != x.lastMatchLayer || step.Effect == policy.Deny)
	if decisive {
		x.lastMatchLayer = step.Layer
	}
	if x.count >= maxSources {
		if x.count == maxSources {
			x.steps[x.count] = Source{Outcome: "omitted"}
			x.count++
		}
		if !decisive {
			return nil
		}
		x.count = maxSources + 1
	}
	x.steps[x.count] = step
	x.count++
	return &x.steps[x.count-1]
}

func (x *explanation) rbac(verdict rbac.Verdict, match rbac.Match) {
	step := Source{
		Layer: "rbac", Kind: match.Source, Principal: match.Principal, Resource: match.Resource,
		Action: match.Action, RolePath: match.RolePath, Outcome: policy.Matched,
	}
	switch verdict {
	case rbac.Allow:
		step.Effect = policy.Allow
	case rbac.Deny:
		step.Effect = policy.Deny
	default:
		step.Outcome = "no_match"
	}
	x.add(step)
}

func (x *explanation) typed(e *Engine, req Request, rule *policy.Policy, selector policy.Selector, outcome string) {
	if outcome == "" {
		return
	}
	step := x.add(Source{Layer: "policy", Kind: "direct", PolicyID: rule.ID, Outcome: outcome, Effect: rule.Effect})
	if step == nil {
		return
	}
	step.Principal = selector.Key()
	if selector.Kind == policy.RoleKind {
		step.Kind = "role"
		if outcome == policy.Matched || outcome == conditionFalse {
			step.RolePath = e.rbac.RolePath(NormalizeTenant(req.TenantID), req.SubjectKey(), selector.ID)
		}
	}
}
