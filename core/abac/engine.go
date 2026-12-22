package abac

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/apus-run/authzly/core/internal/index"
	"github.com/apus-run/authzly/core/policy"
)

// Effect defines whether a matching ABAC rule allows or denies access.
type Effect string

const (
	EffectAllow Effect = policy.Allow
	EffectDeny  Effect = policy.Deny
)

// Policy represents a single ABAC rule guarded by a CEL expression.
type Policy struct {
	ID         string
	Tenant     string // "*" matches any tenant
	Resource   string // "*" matches any resource
	Action     string // "*" matches any action
	Effect     Effect
	Expression string
	Priority   int // lower runs earlier; deny always overrides allow
}

// Result captures the ABAC evaluation outcome.
type Result struct {
	Matched         bool
	Allowed         bool
	Effect          Effect
	MatchedPolicyID string
	EvaluatedRules  int
}

type compiledPolicy struct {
	rule    Policy
	program *Program
}

// Snapshot owns the ordered rules, programs and indexes of a single publication.
type Snapshot struct {
	rules  []compiledPolicy
	scopes index.Scopes
}

type Engine struct {
	eval    *Evaluator
	write   sync.Mutex
	current atomic.Pointer[Snapshot]
}

func NewEngine() (*Engine, error) {
	eval, err := NewEvaluator()
	if err != nil {
		return nil, err
	}
	e := &Engine{eval: eval}
	e.current.Store(&Snapshot{})
	return e, nil
}

// Snapshot returns the read-only rules at the current publication.
func (e *Engine) Snapshot() *Snapshot { return e.current.Load() }

func (c *Compiler) rule(p Policy) (compiledPolicy, error) {
	if p.ID == "" {
		return compiledPolicy{}, errors.New("abac: policy id is required")
	}
	if p.Effect != EffectAllow && p.Effect != EffectDeny {
		return compiledPolicy{}, fmt.Errorf("abac: invalid effect %q", p.Effect)
	}
	program, err := c.Compile(p.Expression)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("policy %s: %w", p.ID, err)
	}
	return compiledPolicy{rule: p, program: program}, nil
}

// AddPolicy publishes a new snapshot and reuses existing compiled conditions.
func (e *Engine) AddPolicy(p Policy) error {
	e.write.Lock()
	defer e.write.Unlock()
	old := e.Snapshot()
	compiler := e.NewCompiler()
	key := strings.TrimSpace(p.Expression)
	for i := range old.rules {
		r := &old.rules[i]
		if strings.TrimSpace(r.rule.Expression) == key {
			compiler.programs[key] = r.program
			break
		}
	}
	rule, err := compiler.rule(p)
	if err != nil {
		return err
	}
	rules := make([]compiledPolicy, len(old.rules)+1)
	copy(rules, old.rules)
	rules[len(old.rules)] = rule
	e.publish(rules)
	return nil
}

// ReplacePolicies validates and compiles all rules before the atomic swap.
func (e *Engine) ReplacePolicies(policies []Policy) error {
	e.write.Lock()
	defer e.write.Unlock()
	compiler := e.NewCompiler()
	rules := make([]compiledPolicy, len(policies))
	for i := range policies {
		rule, err := compiler.rule(policies[i])
		if err != nil {
			return err
		}
		rules[i] = rule
	}
	e.publish(rules)
	return nil
}

func (e *Engine) publish(rules []compiledPolicy) {
	slices.SortStableFunc(rules, func(a, b compiledPolicy) int {
		return cmp.Or(cmp.Compare(a.rule.Priority, b.rule.Priority), cmp.Compare(a.rule.ID, b.rule.ID))
	})
	scopes := make(index.Scopes, len(rules))
	for i := range rules {
		p := &rules[i].rule
		scopes.Add(cmp.Or(p.Tenant, "*"), cmp.Or(p.Resource, "*"), cmp.Or(p.Action, "*"), i)
	}
	e.current.Store(&Snapshot{rules: rules, scopes: scopes})
}

func (e *Engine) Evaluate(ctx context.Context, input Input) (Result, error) {
	return e.Snapshot().Evaluate(ctx, input)
}

func (s *Snapshot) Evaluate(ctx context.Context, input Input) (Result, error) {
	return s.EvaluateObserved(ctx, input, nil)
}

// EvaluateObserved reports outcomes from the same evaluation used to decide.
// A nil observer preserves the normal path without allocating trace entries.
func (s *Snapshot) EvaluateObserved(ctx context.Context, input Input, observe func(id string, effect Effect, matched bool)) (Result, error) {
	cursor := s.scopes.Lookup(input.Tenant, cmp.Or(input.ResourceKey, input.ResourceID), input.Action)
	var res Result
	for i, ok := cursor.Next(); ok; i, ok = cursor.Next() {
		entry := &s.rules[i]
		p := &entry.rule
		res.EvaluatedRules++
		matched, err := entry.program.Eval(ctx, input)
		if err != nil {
			return Result{EvaluatedRules: res.EvaluatedRules}, fmt.Errorf("abac policy %s: %w", p.ID, err)
		}
		if observe != nil {
			observe(p.ID, p.Effect, matched)
		}
		if !matched {
			continue
		}
		if p.Effect == EffectDeny {
			return Result{
				Matched:         true,
				Allowed:         false,
				Effect:          EffectDeny,
				MatchedPolicyID: p.ID,
				EvaluatedRules:  res.EvaluatedRules,
			}, nil
		}
		if !res.Matched {
			res.Matched = true
			res.Allowed = true
			res.Effect = EffectAllow
			res.MatchedPolicyID = p.ID
		}
	}
	return res, nil
}

// Simulate compiles and evaluates an ad-hoc CEL expression without storing it.
func (e *Engine) Simulate(ctx context.Context, expr string, input Input) (bool, error) {
	return e.eval.Eval(ctx, expr, input)
}

// HasMatchingPolicies reports whether at least one registered ABAC policy matches the scope.
func (e *Engine) HasMatchingPolicies(tenant, resource, action string) bool {
	c := e.Snapshot().scopes.Lookup(tenant, resource, action)
	_, ok := c.Next()
	return ok
}

func (e *Engine) Validate(expr string) error { return e.eval.Validate(expr) }
