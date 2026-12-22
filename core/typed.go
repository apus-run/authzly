package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/internal/index"
	"github.com/apus-run/authzly/core/policy"
)

type typedSnapshot struct {
	catalog  map[string]resourceDefinition
	rules    []policy.Policy
	programs []*abac.Program
	scopes   index.Scopes
	subjects index.Scopes
	allowEnd map[int]int
}

type resourceDefinition struct {
	schema  policy.ResourceType
	actions map[string]struct{}
}

// Bound index fanout for rules containing long lists on both axes. Matches
// always verifies the action, including when the index only filters by resource.
const maxRuleFanout = 256

func (s *typedSnapshot) addRule(i int) {
	p := &s.rules[i]
	if !p.Enabled {
		return
	}
	for _, r := range p.Resources {
		if len(p.Actions) > maxRuleFanout/len(p.Resources) {
			s.scopes.Add(r.Kind, r.ID, policy.Wildcard, i)
			continue
		}
		for _, action := range p.Actions {
			s.scopes.Add(r.Kind, r.ID, action, i)
		}
	}
}

// ReplacePolicySet validates the entire tenant configuration before atomically exposing it to readers.
func (e *Engine) ReplacePolicySet(tenant string, set policy.Set) error {
	next, err := set.Clone()
	if err != nil {
		return err
	}
	compiler := e.abac.NewCompiler()
	// Validate disabled expressions as well so enabling a rule cannot introduce a compile error.
	validate := func(expr string) error { _, compileErr := compiler.Compile(expr); return compileErr }
	if validationErr := next.Validate(validate); validationErr != nil {
		return validationErr
	}
	next.Sort()
	snap := &typedSnapshot{
		rules:    next.Policies,
		programs: make([]*abac.Program, len(next.Policies)),
		catalog:  make(map[string]resourceDefinition, len(next.Resources)),
		scopes:   make(index.Scopes, len(next.Policies)),
	}
	for _, d := range next.Resources {
		actions := make(map[string]struct{}, len(d.Actions))
		for _, action := range d.Actions {
			actions[action] = struct{}{}
		}
		snap.catalog[d.Kind] = resourceDefinition{schema: d, actions: actions}
	}
	for i := range snap.rules {
		rule := &snap.rules[i]
		if rule.Enabled && rule.Condition != "" {
			snap.programs[i], err = compiler.Compile(rule.Condition)
			if err != nil {
				return err
			}
		}
		snap.addRule(i)
	}
	snap.indexSubjects()
	e.sets.Store(NormalizeTenant(tenant), snap)
	return nil
}

func (e *Engine) policySet(tenant string) *typedSnapshot {
	v, _ := e.sets.Load(tenant)
	set, _ := v.(*typedSnapshot)
	return set
}

type prepared struct {
	input abac.Input
	roles []string
	now   time.Time
	set   *typedSnapshot
}

func (e *Engine) prepare(req Request, keys requestKeys, batch *batchView, roles []string) (prepared, error) {
	tenant := keys.tenant
	now := time.Now().UTC()
	if batch != nil && !batch.at.IsZero() {
		now = batch.at
	}
	var set *typedSnapshot
	if req.IsTyped() {
		if batch == nil || batch.sets == nil {
			set = e.policySet(tenant)
		} else {
			var found bool
			if set, found = batch.sets[tenant]; !found {
				set = e.policySet(tenant)
				batch.sets[tenant] = set
			}
		}
		if err := resolveTyped(&req, set); err != nil {
			return prepared{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
	}
	subject := attributes(req.SubjectAttrs, req.SubjectKind, req.Subject)
	subject["roles"] = roles
	resource := attributes(req.ResourceAttrs, req.ResourceKind, req.Resource)
	env := make(map[string]any, len(req.ContextAttrs)+1)
	maps.Copy(env, req.ContextAttrs)
	env["time"] = now
	in := abac.Input{
		Tenant: tenant, SubjectID: req.Subject, ResourceID: req.Resource, Action: req.Action,
		SubjectAttrs: subject, ResourceAttrs: resource, ContextAttrs: env, ResourceKey: keys.resource,
	}
	return prepared{input: in, roles: roles, now: now, set: set}, nil
}

func attributes(src map[string]any, kind, id string) map[string]any {
	out := make(map[string]any, len(src)+2)
	maps.Copy(out, src)
	if id != "" {
		out["id"] = id
	} else {
		delete(out, "id")
	}
	delete(out, "kind")
	if kind != "" {
		out["kind"] = kind
	}
	return out
}

func resolveTyped(r *Request, set *typedSnapshot) error {
	if set == nil {
		return errors.New("resource type not registered")
	}
	def, ok := set.catalog[r.ResourceKind]
	if !ok {
		return errors.New("resource type not registered")
	}
	if _, valid := def.actions[r.Action]; !valid {
		return errors.New("action not registered")
	}
	d := def.schema
	var err error
	r.SubjectAttrs, err = d.SubjectSchema.Resolve("subject", r.SubjectAttrs, r.managedSubject)
	if err != nil {
		return err
	}
	r.ResourceAttrs, err = d.ResourceSchema.Resolve("resource", r.ResourceAttrs, r.managedResource)
	if err != nil {
		return err
	}
	r.ContextAttrs, err = d.EnvSchema.Resolve("env", r.ContextAttrs, nil)
	return err
}

func (e *Engine) checkTyped(ctx context.Context, r Request, p prepared, trace []string, prior int, x *explanation) (Decision, error) {
	subject := policy.Selector{Kind: r.SubjectKind, ID: r.Subject}
	resource := policy.Selector{Kind: r.ResourceKind, ID: r.Resource}
	d := Decision{Effect: EffectDeny, Reason: "default deny", Trace: trace, EvaluatedRules: prior}
	cursor := p.set.candidates(r, p.roles)
	for i, more := cursor.Next(); more; i, more = cursor.Next() {
		rule := &p.set.rules[i]
		selector, outcome := rule.Match(p.now, subject, resource, r.Action, p.roles)
		if outcome != policy.Matched {
			if x != nil {
				x.typed(e, r, rule, selector, outcome)
			}
			continue
		}
		d.EvaluatedRules += p.set.matchCount(&cursor, i, r.Explain)
		if program := p.set.programs[i]; program != nil {
			ok, err := program.Eval(ctx, p.input)
			if err != nil {
				if x != nil {
					x.typed(e, r, rule, selector, "error")
				}
				return Decision{Effect: EffectDeny, Reason: "policy evaluation error", Trace: d.Trace, EvaluatedRules: d.EvaluatedRules}, fmt.Errorf("policy %q: %w", rule.ID, err)
			}
			if !ok {
				if r.Explain {
					x.typed(e, r, rule, selector, conditionFalse)
					d.Trace = appendStep(d.Trace, "policy=%s effect=%s condition=false", rule.ID, rule.Effect)
				}
				continue
			}
		}
		if r.Explain {
			x.typed(e, r, rule, selector, policy.Matched)
			d.Trace = appendStep(d.Trace, "policy=%s effect=%s", rule.ID, rule.Effect)
		}
		if rule.Effect == policy.Deny {
			d.Allowed = false
			d.Effect = EffectDeny
			d.Reason = "policy explicit deny"
			d.MatchedPolicyID = rule.ID
			return d, nil
		}
		if !d.Allowed {
			d.Allowed = true
			d.Effect = EffectAllow
			d.Reason = "policy allow"
			d.MatchedPolicyID = rule.ID
		}
	}
	return d, nil
}
