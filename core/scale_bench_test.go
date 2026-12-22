package core_test

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
)

func scaleSet(n int, hot bool) (policy.Set, core.Request) {
	set := policy.Set{Resources: []policy.ResourceType{{Kind: "doc", Actions: []string{"read"}}}, Policies: make([]policy.Policy, n)}
	for i := range n {
		id := strconv.Itoa(i)
		user, doc := "alice", id
		if hot {
			user, doc = id, "42"
		}
		set.Policies[i] = policy.Policy{ID: id, Enabled: true, Effect: policy.Allow, Subjects: []policy.Selector{{Kind: "user", ID: user}}, Resources: []policy.Selector{{Kind: "doc", ID: doc}}, Actions: []string{"read"}, Condition: "resource.id != 'blocked'"}
	}
	last := set.Policies[n-1]
	return set, core.NewRequest("t", core.Subject{Kind: "user", ID: last.Subjects[0].ID}, core.Resource{Kind: "doc", ID: last.Resources[0].ID}, "read")
}

func BenchmarkScale(b *testing.B) {
	for _, n := range []int{10000, 100000} {
		for _, kind := range []string{"spread", "hot", "rebuild"} {
			b.Run(fmt.Sprintf("%s/%d", kind, n), func(b *testing.B) {
				benchmarkScale(b, n, kind)
			})
		}
	}
}

func benchmarkScale(b *testing.B, n int, kind string) {
	b.Helper()
	e, err := core.NewEngine()
	if err != nil {
		b.Fatal(err)
	}
	set, req := scaleSet(n, kind != "spread")
	b.ReportAllocs()
	if kind == "rebuild" {
		for b.Loop() {
			if err := e.ReplacePolicySet("t", set); err != nil {
				b.Fatal(err)
			}
		}
		return
	}
	if err := e.ReplacePolicySet("t", set); err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	for b.Loop() {
		d, err := e.Check(ctx, req)
		if err != nil || !d.Allowed || d.MatchedPolicyID != set.Policies[n-1].ID {
			b.Fatalf("unexpected decision %+v: %v", d, err)
		}
	}
}

func tenantBatch(tb testing.TB, n int) (*core.Engine, []core.Request) {
	tb.Helper()
	e, err := core.NewEngine()
	if err != nil {
		tb.Fatal(err)
	}
	items := make([]core.Request, 8)
	for i := range items {
		tenant := strconv.Itoa(i)
		set, req := scaleSet(n, true)
		req.TenantID = tenant
		if i%2 != 0 {
			set.Policies[n-1].Effect = policy.Deny
		}
		if err := e.ReplacePolicySet(tenant, set); err != nil {
			tb.Fatal(err)
		}
		items[i] = req
	}
	return e, items
}

func checkBatch(tb testing.TB, e *core.Engine, items []core.Request) {
	tb.Helper()
	got, err := e.BatchCheck(tb.Context(), items)
	if err != nil || len(got) != len(items) {
		tb.Fatalf("batch length %d: %v", len(got), err)
	}
	for i, d := range got {
		if d.Allowed != (i%2 == 0) || d.MatchedPolicyID != items[i].Subject {
			tb.Fatalf("tenant %d: %+v", i, d)
		}
	}
}

func TestHotTenantBatch(t *testing.T) {
	t.Parallel()
	e, items := tenantBatch(t, 300)
	checkBatch(t, e, items)
}

func BenchmarkTenantBatch(b *testing.B) {
	e, items := tenantBatch(b, 12500)
	b.ReportAllocs()
	for b.Loop() {
		checkBatch(b, e, items)
	}
}

func inheritedCheck(tb testing.TB, depth int) (*core.Engine, core.Request) {
	tb.Helper()
	e, err := core.NewEngine()
	if err != nil {
		tb.Fatal(err)
	}
	set, req := scaleSet(1, true)
	set.Policies[0].Subjects = []policy.Selector{{Kind: policy.RoleKind, ID: strconv.Itoa(depth)}}
	if err = e.ReplacePolicySet("t", set); err != nil {
		tb.Fatal(err)
	}
	if err = e.RBAC().AddRoleForUser("t", req.SubjectKey(), "role:1"); err != nil {
		tb.Fatal(err)
	}
	for i := 1; i < depth; i++ {
		if err = e.RBAC().AddRoleInheritance("t", policy.RoleKey(strconv.Itoa(i)), policy.RoleKey(strconv.Itoa(i+1))); err != nil {
			tb.Fatal(err)
		}
	}
	return e, req
}

func TestInheritanceBoundary(t *testing.T) {
	t.Parallel()
	for _, depth := range []int{10, 11, 32, 512} {
		t.Run(strconv.Itoa(depth), func(t *testing.T) {
			t.Parallel()
			e, req := inheritedCheck(t, depth)
			for _, legacy := range []bool{false, true} {
				e.RBAC().SetLegacyRoleDepth(legacy)
				want := !legacy || depth <= 10
				d, err := e.Check(t.Context(), req)
				if err != nil || d.Allowed != want {
					t.Fatalf("depth %d legacy=%v: %+v %v", depth, legacy, d, err)
				}
				batch, err := e.BatchCheck(t.Context(), []core.Request{req})
				if err != nil || len(batch) != 1 || batch[0].Allowed != want {
					t.Fatalf("batch %+v %v", batch, err)
				}
				ok, err := e.Simulate(t.Context(), fmt.Sprintf("'%d' in subject.roles", depth), req)
				if err != nil || ok != want {
					t.Fatalf("simulate %v %v", ok, err)
				}
			}
		})
	}
}

func BenchmarkInheritedCheck(b *testing.B) {
	for _, depth := range []int{1, 8, 10, 32} {
		b.Run(strconv.Itoa(depth), func(b *testing.B) {
			e, req := inheritedCheck(b, depth)
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				d, err := e.Check(ctx, req)
				if err != nil || !d.Allowed {
					b.Fatalf("depth %d: %+v %v", depth, d, err)
				}
			}
		})
	}
}
