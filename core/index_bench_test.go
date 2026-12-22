package core_test

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	"github.com/apus-run/authzly/core/policy"
)

// Each lookup matches exactly one rule, independent of the number of unrelated resources.
func BenchmarkIndexedCheck(b *testing.B) {
	for _, n := range []int{10, 10000} {
		for _, model := range []string{"ABAC", "Typed", "RBAC"} {
			b.Run(fmt.Sprintf("%s/%d", model, n), func(b *testing.B) {
				e, req := benchmarkEngine(b, model, n)
				ctx := b.Context()
				if d, checkErr := e.Check(ctx, req); checkErr != nil || !d.Allowed {
					b.Fatalf("warmup: %+v %v", d, checkErr)
				}
				b.ReportAllocs()
				for b.Loop() {
					d, checkErr := e.Check(ctx, req)
					if checkErr != nil || !d.Allowed {
						b.Fatalf("decision: %+v %v", d, checkErr)
					}
				}
			})
		}
	}
}

func benchPolicies(n int) []abac.Policy {
	rules := make([]abac.Policy, n)
	for i := range rules {
		id := strconv.Itoa(i)
		rules[i] = abac.Policy{ID: id, Tenant: "t", Resource: id, Action: "read", Effect: abac.EffectAllow, Expression: `subject.id == "a"`}
	}
	return rules
}

// Include publication cost separately from warmed lookups.
func BenchmarkPublishSharedCEL(b *testing.B) {
	e, err := abac.NewEngine()
	if err != nil {
		b.Fatal(err)
	}
	rules := benchPolicies(1000)
	b.ReportAllocs()
	for b.Loop() {
		if publishErr := e.ReplacePolicies(rules); publishErr != nil {
			b.Fatal(publishErr)
		}
	}
}

func benchmarkEngine(b *testing.B, model string, n int) (*core.Engine, core.Request) {
	b.Helper()
	e, err := core.NewEngine()
	if err != nil {
		b.Fatal(err)
	}
	req := core.Request{TenantID: "t", Subject: "a", Resource: strconv.Itoa(n - 1), Action: "read"}
	switch model {
	case "ABAC":
		if err = e.ABAC().ReplacePolicies(benchPolicies(n)); err != nil {
			b.Fatal(err)
		}
	case "Typed":
		req.SubjectKind, req.ResourceKind = "user", "doc"
		set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}}, Policies: make([]policy.Policy, n)}
		for i := range set.Policies {
			id := strconv.Itoa(i)
			set.Policies[i] = policy.Policy{ID: id, Enabled: true, Effect: policy.Allow, Subjects: []policy.Selector{{Kind: "user", ID: "a"}}, Resources: []policy.Selector{{Kind: "doc", ID: id}}, Actions: []string{"read"}, Condition: `subject.id == "a"`}
		}
		if err = e.ReplacePolicySet("t", set); err != nil {
			b.Fatal(err)
		}
	case "RBAC":
		if err = e.RBAC().AddRoleForUser("t", "a", "role:reader"); err != nil {
			b.Fatal(err)
		}
		for i := range n {
			if err = e.RBAC().AddPolicy("t", "role:reader", strconv.Itoa(i), "read"); err != nil {
				b.Fatal(err)
			}
		}
	}
	return e, req
}
