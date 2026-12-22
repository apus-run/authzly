// Package scenario runs the same explicit policy fixtures in the CLI and control plane.
package scenario

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
)

type Suite struct {
	Bindings []Binding `json:"bindings"`
	Cases    []Case    `json:"cases"`
}

type Binding struct {
	Subject policy.Selector `json:"subject"`
	Role    string          `json:"role"`
}

type Case struct {
	Name            string          `json:"name"`
	Subject         policy.Selector `json:"subject"`
	Resource        policy.Selector `json:"resource"`
	Action          string          `json:"action"`
	SubjectAttrs    map[string]any  `json:"subject_attrs"`
	ResourceAttrs   map[string]any  `json:"resource_attrs"`
	ContextAttrs    map[string]any  `json:"context_attrs"`
	ManagedSubject  map[string]any  `json:"managed_subject"`
	ManagedResource map[string]any  `json:"managed_resource"`
	Allow           *bool           `json:"allow"`
	Matched         string          `json:"matched_policy_id"`
}

// Validate checks the fixture itself. A missing candidate resource or attribute
// is instead an outcome worth reporting alongside the baseline.
func (s Suite) Validate() error {
	if len(s.Cases) == 0 {
		return errors.New("tests.json requires at least one case")
	}
	for i, b := range s.Bindings {
		if !policy.ValidKind(b.Subject.Kind) || b.Subject.Kind == policy.RoleKind || strings.TrimSpace(b.Subject.ID) == "" ||
			b.Subject.ID == policy.Wildcard || strings.TrimSpace(b.Role) == "" || b.Role == policy.Wildcard {
			return fmt.Errorf("invalid role binding %d", i)
		}
	}
	for i := range s.Cases {
		c := &s.Cases[i]
		if strings.TrimSpace(c.Name) == "" || c.Allow == nil || c.Subject.Kind == "" || c.Resource.Kind == "" {
			return fmt.Errorf("case %d: name, allow and both kinds required", i)
		}
		if err := c.request("").Validate(); err != nil {
			return fmt.Errorf("case %d: %w", i, err)
		}
	}
	return nil
}

func (s Suite) bind(ctx context.Context, tenant string, engines ...*core.Engine) error {
	if err := s.Validate(); err != nil {
		return err
	}
	for _, b := range s.Bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, engine := range engines {
			if err := engine.RBAC().AddRoleForUser(tenant, b.Subject.Key(), policy.RoleKey(b.Role)); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (c *Case) request(tenant string) core.Request {
	req := core.NewRequest(tenant, core.Subject{Kind: c.Subject.Kind, ID: c.Subject.ID, Attributes: c.SubjectAttrs},
		core.Resource{Kind: c.Resource.Kind, ID: c.Resource.ID, Attributes: c.ResourceAttrs}, c.Action)
	req.ContextAttrs = c.ContextAttrs
	return req.WithManagedAttributes(c.ManagedSubject, c.ManagedResource)
}

func (c *Case) passes(out Outcome) bool {
	return out.Effect != "error" && (out.Effect == policy.Allow) == *c.Allow && (c.Matched == "" || out.Matched == c.Matched)
}

// Test aborts on the first failure, as required by policy test and policy apply.
func (s Suite) Test(ctx context.Context, tenant string, next *core.Engine) error {
	if err := s.bind(ctx, tenant, next); err != nil {
		return err
	}
	at := time.Now().UTC()
	for i := range s.Cases {
		c := &s.Cases[i]
		d, err := next.CheckScenario(ctx, c.request(tenant), at)
		if err != nil {
			return fmt.Errorf("case %d %q: %w", i, c.Name, err)
		}
		if !c.passes(outcome(d, nil)) {
			return fmt.Errorf("case %d %q: want allow=%t policy=%q, got allow=%t policy=%q (%s)", i, c.Name, *c.Allow, c.Matched, d.Allowed, d.MatchedPolicyID, d.Reason)
		}
	}
	return ctx.Err()
}

type Outcome struct {
	Effect  string `json:"effect"`
	Matched string `json:"matched_policy_id,omitempty"`
}

func outcome(d core.Decision, err error) Outcome {
	if err != nil {
		return Outcome{Effect: "error"}
	}
	return Outcome{Effect: string(d.Effect), Matched: d.MatchedPolicyID}
}

type Result struct {
	Name    string  `json:"name"`
	Before  Outcome `json:"before"`
	After   Outcome `json:"after"`
	Changed bool    `json:"changed"`
	Passed  bool    `json:"passed"`
}

type Report struct {
	TenantID    string    `json:"tenant_id"`
	Revision    int64     `json:"revision"`
	EvaluatedAt time.Time `json:"evaluated_at"`
	Count       int       `json:"scenario_count"`
	Changed     int       `json:"changed"`
	Failed      int       `json:"failed"`
	Results     []Result  `json:"results"`
}

// Compare requires a fresh candidate engine. Never bind fixtures to a live tenant.
func (s Suite) Compare(ctx context.Context, tenant string, revision int64, current policy.Set, next *core.Engine) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	previous, err := core.NewEngine()
	if err != nil {
		return Report{}, err
	}
	if compileErr := previous.ReplacePolicySet(tenant, current); compileErr != nil {
		return Report{}, compileErr
	}
	if bindErr := s.bind(ctx, tenant, previous, next); bindErr != nil {
		return Report{}, bindErr
	}
	r := Report{TenantID: tenant, Revision: revision, EvaluatedAt: time.Now().UTC(), Count: len(s.Cases), Results: make([]Result, 0, len(s.Cases))}
	for i := range s.Cases {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Report{}, ctxErr
		}
		c := &s.Cases[i]
		req := c.request(tenant)
		before := outcome(previous.CheckScenario(ctx, req, r.EvaluatedAt))
		after := outcome(next.CheckScenario(ctx, req, r.EvaluatedAt))
		row := Result{Name: c.Name, Before: before, After: after, Changed: before != after, Passed: c.passes(after)}
		if row.Changed {
			r.Changed++
		}
		if !row.Passed {
			r.Failed++
		}
		r.Results = append(r.Results, row)
	}
	return r, ctx.Err()
}
