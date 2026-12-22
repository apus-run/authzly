// Package abac provides a safe, cost-bounded CEL evaluator and deny-overrides ABAC decision engine.
package abac

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
)

const (
	defaultCostLimit      = 10000
	maxSimulationPrograms = 256
)

// Program is an immutable boolean predicate. Programs published in policy snapshots
// are independent of the ad-hoc simulation cache.
type Program struct{ compiled cel.Program }

// Compiler shares repeated expressions in one snapshot build. Use it from a single writer.
type Compiler struct {
	evaluator *Evaluator
	programs  map[string]*Program
}

func (e *Engine) NewCompiler() *Compiler {
	return e.eval.NewCompiler()
}

func (c *Compiler) Compile(expr string) (*Program, error) {
	key := strings.TrimSpace(expr)
	if p := c.programs[key]; p != nil {
		return p, nil
	}
	compiled, err := c.evaluator.compile(key)
	if err != nil {
		return nil, err
	}
	p := &Program{compiled: compiled}
	c.programs[key] = p
	return p, nil
}

// Input is the typed evaluation context exposed to CEL policy expressions.
type Input struct {
	Tenant        string
	SubjectID     string
	ResourceID    string
	ResourceKey   string
	Action        string
	SubjectAttrs  map[string]any
	ResourceAttrs map[string]any
	ContextAttrs  map[string]any
}

// Evaluator compiles, caches, and evaluates boolean CEL expressions with a runtime cost cap.
type Evaluator struct {
	env       *cel.Env
	costLimit uint64

	mu    sync.RWMutex
	cache map[string]cel.Program
}

// NewCompiler deduplicates expressions for one validation or publication.
func (e *Evaluator) NewCompiler() *Compiler {
	return &Compiler{evaluator: e, programs: make(map[string]*Program)}
}

// NewEvaluator initializes the typed CEL environment for ABAC rules.
func NewEvaluator() (*Evaluator, error) {
	env, err := cel.NewEnv(
		cel.Variable("tenant", cel.StringType),
		cel.Variable("action", cel.StringType),
		cel.Variable("subject", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("resource", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("env", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		return nil, fmt.Errorf("abac: init cel env: %w", err)
	}
	return &Evaluator{
		env:       env,
		costLimit: defaultCostLimit,
		cache:     make(map[string]cel.Program),
	}, nil
}

// Validate checks that expr compiles cleanly and yields a boolean output.
func (e *Evaluator) Validate(expr string) error {
	_, err := e.compile(expr)
	return err
}

// Eval evaluates expr against input, enforcing ctx cancellation and runtime cost limits.
func (e *Evaluator) Eval(ctx context.Context, expr string, input Input) (bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	prg, err := e.program(expr)
	if err != nil {
		return false, err
	}

	return (&Program{compiled: prg}).Eval(ctx, input)
}

func (p *Program) Eval(ctx context.Context, input Input) (bool, error) {
	if ctx == nil {
		return false, errors.New("abac: context is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	vars := map[string]any{
		"tenant":   input.Tenant,
		"action":   input.Action,
		"subject":  withID(input.SubjectAttrs, input.SubjectID),
		"resource": withID(input.ResourceAttrs, input.ResourceID),
		"env":      nonNilMap(input.ContextAttrs),
	}

	out, _, err := p.compiled.ContextEval(ctx, vars)
	if err != nil {
		return false, fmt.Errorf("abac: eval expression: %w", err)
	}
	matched, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("abac: expression returned %T, expected bool", out.Value())
	}
	return matched, nil
}

func (e *Evaluator) program(expr string) (cel.Program, error) {
	key := strings.TrimSpace(expr)
	e.mu.RLock()
	prg, ok := e.cache[key]
	e.mu.RUnlock()
	if ok {
		return prg, nil
	}

	prg, err := e.compile(key)
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	if len(e.cache) >= maxSimulationPrograms {
		clear(e.cache)
	}
	e.cache[key] = prg
	e.mu.Unlock()
	return prg, nil
}

func (e *Evaluator) compile(expr string) (cel.Program, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, errors.New("abac: expression is empty")
	}
	ast, iss := e.env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("abac: compile expression: %w", iss.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("abac: expression must return bool, got %s", ast.OutputType())
	}
	prg, err := e.env.Program(
		ast,
		cel.EvalOptions(cel.OptOptimize, cel.OptTrackCost),
		cel.CostLimit(e.costLimit),
	)
	if err != nil {
		return nil, fmt.Errorf("abac: build program: %w", err)
	}
	return prg, nil
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

// Core prepares detached attribute maps once per item. CEL only reads these.
// Standalone ABAC inputs still need a copy when injecting the authoritative ID.
func withID(attrs map[string]any, id string) map[string]any {
	if id == "" || attrs["id"] == id {
		return nonNilMap(attrs)
	}
	out := make(map[string]any, len(attrs)+1)
	maps.Copy(out, attrs)
	out["id"] = id
	return out
}
