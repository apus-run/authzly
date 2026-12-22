package core_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
)

func buildBenchEngine(b *testing.B, mode core.DecisionMode, withABAC bool) *core.Engine {
	b.Helper()

	eng, err := core.NewEngine()
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	eng.SetDecisionMode(mode)

	for i := range 50 {
		if err := eng.RBAC().AddPolicy("default", "role:viewer", fmt.Sprintf("res%d", i), "read"); err != nil {
			b.Fatalf("AddPolicy: %v", err)
		}
	}
	if err := eng.RBAC().AddRoleInheritance("default", "role:editor", "role:viewer"); err != nil {
		b.Fatalf("AddRoleInheritance: %v", err)
	}
	if err := eng.RBAC().AddRoleForUser("default", "user:bench", "role:editor"); err != nil {
		b.Fatalf("AddRoleForUser: %v", err)
	}

	if withABAC {
		if err := eng.ABAC().AddPolicy(abac.Policy{
			ID:         "pol-allow-dept",
			Tenant:     "default",
			Resource:   "res25",
			Action:     "read",
			Effect:     abac.EffectAllow,
			Priority:   10,
			Expression: `"editor" in subject.roles && subject.department == resource.department`,
		}); err != nil {
			b.Fatalf("AddPolicy(ABAC): %v", err)
		}
	}
	return eng
}

func BenchmarkEngine_Check_RBAC(b *testing.B) {
	eng := buildBenchEngine(b, core.DecisionModeHybridDenyOverrides, false)
	ctx := context.Background()
	req := core.Request{
		Subject:  "user:bench",
		Resource: "res25",
		Action:   "read",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		dec, err := eng.Check(ctx, req)
		if err != nil || !dec.Allowed {
			b.Fatalf("unexpected result: allowed=%v err=%v", dec.Allowed, err)
		}
	}
}

func BenchmarkEngine_Check_HybridABAC(b *testing.B) {
	eng := buildBenchEngine(b, core.DecisionModeHybridDenyOverrides, true)
	ctx := context.Background()
	req := core.Request{
		Subject:       "user:bench",
		Resource:      "res25",
		Action:        "read",
		SubjectAttrs:  map[string]any{"department": "eng"},
		ResourceAttrs: map[string]any{"department": "eng"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		dec, err := eng.Check(ctx, req)
		if err != nil || !dec.Allowed {
			b.Fatalf("unexpected result: allowed=%v err=%v", dec.Allowed, err)
		}
	}
}
