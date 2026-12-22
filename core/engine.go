package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/wire"

	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/policy"
	"github.com/apus-run/authzly/core/rbac"
)

// ProviderSet wires the unified RBAC + ABAC authorization engine as core.Authorizer.
var ProviderSet = wire.NewSet(
	NewEngine,
	wire.Bind(new(Authorizer), new(*Engine)),
)

// Compile-time check that *Engine implements Authorizer.
var _ Authorizer = (*Engine)(nil)

// Effect describes the final authorization outcome.
type Effect string

const (
	EffectAllow Effect = policy.Allow
	EffectDeny  Effect = policy.Deny
)

// DecisionMode controls how RBAC and ABAC results are combined.
type DecisionMode string

const (
	// DecisionModeHybridDenyOverrides allows ABAC or RBAC to grant access, while any explicit deny wins.
	DecisionModeHybridDenyOverrides DecisionMode = policy.HybridDenyOverrides
	// DecisionModeRBACThenABAC requires RBAC allow first; if matching ABAC policies exist, ABAC must also allow.
	DecisionModeRBACThenABAC DecisionMode = policy.RBACThenABAC
)

// Decision is the result of evaluating a Request against RBAC and ABAC policies.
type Decision struct {
	Revision        int64 // Tenant snapshot used by the service. Zero if unknown.
	Allowed         bool
	Effect          Effect
	Reason          string
	MatchedPolicyID string
	EvaluatedRules  int
	Trace           []string
	Sources         []Source `json:",omitempty"`
}

// Permission represents an effective RBAC permission granted to a subject.
type Permission = rbac.Permission

// SubjectPermissions summarizes a subject's expanded roles and effective permissions in a tenant.
type SubjectPermissions struct {
	TenantID    string
	Subject     string
	Roles       []string
	Permissions []Permission
}

// Engine coordinates RBAC and ABAC policy evaluation.
type Engine struct {
	rbac *rbac.Enforcer
	abac *abac.Engine
	sets sync.Map     // tenant ID -> immutable *typedSnapshot
	mode atomic.Value // stores DecisionMode
}

// NewEngine creates a ready-to-use RBAC + ABAC authorization engine.
func NewEngine() (*Engine, error) {
	r, err := rbac.NewEnforcer()
	if err != nil {
		return nil, err
	}
	a, err := abac.NewEngine()
	if err != nil {
		return nil, err
	}
	e := &Engine{rbac: r, abac: a}
	e.mode.Store(DecisionModeHybridDenyOverrides)
	return e, nil
}

// SetDecisionMode configures how RBAC and ABAC results are combined.
func (e *Engine) SetDecisionMode(mode DecisionMode) {
	if mode != DecisionModeRBACThenABAC {
		mode = DecisionModeHybridDenyOverrides
	}
	e.mode.Store(mode)
}

// DecisionMode returns the engine's current decision combination mode.
func (e *Engine) DecisionMode() DecisionMode {
	if v, ok := e.mode.Load().(DecisionMode); ok && v != "" {
		return v
	}
	return DecisionModeHybridDenyOverrides
}

// RBAC returns the underlying multi-tenant RBAC enforcer for policy mutations.
func (e *Engine) RBAC() *rbac.Enforcer { return e.rbac }

// ABAC returns the underlying CEL ABAC engine for policy mutations.
func (e *Engine) ABAC() *abac.Engine { return e.abac }

// ListSubjectPermissions expands transitive roles and effective permissions for subject in tenant.
func (e *Engine) ListSubjectPermissions(_ context.Context, tenantID, subject string) (SubjectPermissions, error) {
	if e == nil {
		return SubjectPermissions{}, errors.New("authz: engine is nil")
	}
	if strings.TrimSpace(subject) == "" {
		return SubjectPermissions{}, errors.New("subject is required")
	}
	tenant := NormalizeTenant(tenantID)
	roles, err := e.rbac.RolesForSubject(tenant, subject)
	if err != nil {
		return SubjectPermissions{}, fmt.Errorf("authz: list roles: %w", err)
	}
	perms, err := e.rbac.ImplicitPermissionsForSubject(tenant, subject)
	if err != nil {
		return SubjectPermissions{}, fmt.Errorf("authz: list permissions: %w", err)
	}
	return SubjectPermissions{
		TenantID:    tenant,
		Subject:     subject,
		Roles:       roles,
		Permissions: perms,
	}, nil
}

type batchView struct {
	at    time.Time // Set only for isolated scenario comparisons.
	mode  DecisionMode
	rules *abac.Snapshot
	sets  map[string]*typedSnapshot
}

// Check evaluates RBAC and ABAC policies using the configured DecisionMode and fail-closed semantics.
func (e *Engine) Check(ctx context.Context, req Request) (Decision, error) {
	return e.check(ctx, req, nil)
}

// CheckScenario fixes policy windows and env.time for an offline comparison.
// Service Check and BatchCheck never accept a caller-provided clock.
func (e *Engine) CheckScenario(ctx context.Context, req Request, at time.Time) (Decision, error) {
	if e == nil {
		return e.Check(ctx, req)
	}
	view := batchView{mode: e.DecisionMode(), rules: e.abac.Snapshot(), at: at.UTC()}
	return e.check(ctx, req, &view)
}

const maxTraceSteps = 64

func appendStep(trace []string, format string, args ...any) []string {
	if len(trace) == maxTraceSteps {
		return append(trace, "additional rule details omitted")
	}
	if len(trace) > maxTraceSteps {
		return trace
	}
	return append(trace, fmt.Sprintf(format, args...))
}

func (e *Engine) check(ctx context.Context, req Request, batch *batchView) (Decision, error) {
	if !req.Explain {
		return e.decide(ctx, req, batch, nil)
	}
	return e.explain(ctx, req, batch)
}

// Keep the bounded scratch space off the ordinary Check path and copy out
// only the recorded steps. The decision never retains the entire buffer.
func (e *Engine) explain(ctx context.Context, req Request, batch *batchView) (Decision, error) {
	var x explanation
	d, err := e.decide(ctx, req, batch, &x)
	d.Sources = slices.Clone(x.steps[:x.count])
	d.Trace = append(d.Trace, fmt.Sprintf("decision: effect=%s reason=%q matched=%q evaluated=%d", d.Effect, d.Reason, d.MatchedPolicyID, d.EvaluatedRules))
	return d, err
}

func (e *Engine) rulesFor(batch *batchView) (DecisionMode, *abac.Snapshot) {
	if batch != nil {
		return batch.mode, batch.rules
	}
	return e.DecisionMode(), e.abac.Snapshot()
}

func (e *Engine) checkRBAC(keys requestKeys, req Request, mode DecisionMode, x *explanation) (verdict rbac.Verdict, roles, trace []string, err error) {
	if !req.Explain {
		verdict, roles, err = e.rbac.Resolve(keys.tenant, keys.subject, keys.resource, req.Action, nil)
		return verdict, roles, nil, err
	}
	trace = appendStep(nil, "mode=%s tenant=%s subject=%s resource=%s action=%s", mode, keys.tenant, keys.subject, keys.resource, req.Action)
	var match rbac.Match
	verdict, roles, err = e.rbac.Resolve(keys.tenant, keys.subject, keys.resource, req.Action, &match)
	if match.Source != "" {
		trace = appendStep(trace, "rbac source=%s principal=%q scope=%q action=%q inheritance=%q", match.Source, match.Principal, match.Resource, match.Action, match.RolePath)
	}
	if err == nil {
		x.rbac(verdict, match)
		trace = appendStep(trace, "rbac: allowed=%v explicit_deny=%v", verdict == rbac.Allow, verdict == rbac.Deny)
	}
	return verdict, roles, trace, err
}

func checkABAC(ctx context.Context, rules *abac.Snapshot, p prepared, trace []string, x *explanation) (abac.Result, []string, error) {
	if trace == nil {
		result, err := rules.EvaluateObserved(ctx, p.input, nil)
		return result, nil, err
	}
	trace = appendStep(trace, "roles=%v", p.roles)
	result, err := rules.EvaluateObserved(ctx, p.input, func(id string, effect abac.Effect, matched bool) {
		outcome := conditionFalse
		if matched {
			outcome = policy.Matched
		}
		x.add(Source{Layer: "abac", PolicyID: id, Outcome: outcome, Effect: string(effect)})
		trace = appendStep(trace, "abac rule=%q effect=%s condition=%t", id, effect, matched)
	})
	if err == nil {
		trace = appendStep(trace, "abac: matched=%v allowed=%v policy=%q evaluated=%d", result.Matched, result.Allowed, result.MatchedPolicyID, result.EvaluatedRules)
	}
	return result, trace, err
}

func (e *Engine) decide(ctx context.Context, req Request, batch *batchView, x *explanation) (Decision, error) {
	if e == nil {
		return Decision{Effect: EffectDeny, Reason: "engine not initialized"}, errors.New("authz: engine is nil")
	}
	if err := ctx.Err(); err != nil {
		return Decision{Effect: EffectDeny, Reason: "request canceled"}, err
	}
	if err := req.Validate(); err != nil {
		return Decision{Effect: EffectDeny, Reason: err.Error()}, err
	}
	keys := req.keys()
	mode, rules := e.rulesFor(batch)

	verdict, roles, trace, err := e.checkRBAC(keys, req, mode, x)
	if err != nil {
		return Decision{Effect: EffectDeny, Reason: "rbac evaluation error", Trace: trace}, fmt.Errorf("authz: rbac enforce: %w", err)
	}

	if verdict == rbac.Deny {
		return Decision{
			Allowed:        false,
			Effect:         EffectDeny,
			Reason:         "rbac explicit deny",
			EvaluatedRules: 1,
			Trace:          trace,
		}, nil
	}

	if mode == DecisionModeRBACThenABAC && verdict != rbac.Allow {
		if req.Explain {
			trace = appendStep(trace, "decision: short-circuit deny (rbac_then_abac requires rbac allow)")
		}
		return Decision{
			Allowed:        false,
			Effect:         EffectDeny,
			Reason:         "rbac deny",
			EvaluatedRules: 1,
			Trace:          trace,
		}, nil
	}

	p, err := e.prepare(req, keys, batch, roles)
	if err != nil {
		return Decision{Effect: EffectDeny, Reason: "input preparation error", Trace: trace}, err
	}
	abacRes, trace, err := checkABAC(ctx, rules, p, trace, x)
	if err != nil {
		return Decision{
			Effect:         EffectDeny,
			Reason:         "abac evaluation error",
			EvaluatedRules: abacRes.EvaluatedRules,
			Trace:          trace,
		}, fmt.Errorf("authz: abac evaluate: %w", err)
	}
	// EvaluatedRules counts scoped rules, including conditions that evaluated to false.
	// Use the same ABAC snapshot to decide both scope and effect.
	d := Decision{Effect: EffectDeny, Reason: "default deny", EvaluatedRules: abacRes.EvaluatedRules + 1, Trace: trace}
	switch {
	case abacRes.Matched && !abacRes.Allowed:
		d.Reason = "abac explicit deny"
		d.MatchedPolicyID = abacRes.MatchedPolicyID
	case mode == DecisionModeRBACThenABAC && abacRes.EvaluatedRules > 0 && !abacRes.Matched:
		d.Reason = "abac not matched"
	case req.IsTyped():
		// Legacy grants are never sufficient for a typed resource.
		return e.checkTyped(ctx, req, p, trace, d.EvaluatedRules, x)
	case abacRes.Allowed:
		d.Allowed, d.Effect, d.Reason = true, EffectAllow, "abac allow"
		d.MatchedPolicyID = abacRes.MatchedPolicyID
	case verdict == rbac.Allow:
		d.Allowed, d.Effect, d.Reason = true, EffectAllow, "rbac allow"
	}
	return d, nil
}

// BatchCheck evaluates each request in order, failing fast on invalid input or evaluation error.
func (e *Engine) BatchCheck(ctx context.Context, items []Request) ([]Decision, error) {
	var view batchView
	if e != nil {
		view = batchView{mode: e.DecisionMode(), rules: e.abac.Snapshot(), sets: make(map[string]*typedSnapshot)}
	}
	results := make([]Decision, 0, len(items))
	for i := range items {
		d, err := e.check(ctx, items[i], &view)
		if err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		results = append(results, d)
	}
	return results, nil
}

// Simulate compiles and evaluates a candidate CEL expression against input attributes.
func (e *Engine) Simulate(ctx context.Context, expr string, req Request) (bool, error) {
	if e == nil {
		return false, errors.New("authz: engine is nil")
	}
	if req.IsTyped() {
		if err := req.Validate(); err != nil {
			return false, err
		}
	}
	keys := req.keys()
	roles, err := e.rbac.RolesForSubject(keys.tenant, keys.subject)
	if err != nil {
		return false, err
	}
	p, err := e.prepare(req, keys, nil, roles)
	if err != nil {
		return false, err
	}
	return e.abac.Simulate(ctx, expr, p.input)
}
