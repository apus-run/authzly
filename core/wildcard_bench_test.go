package core_test

import (
	"strconv"
	"testing"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
)

// All scopes are doc:* and action *. Only the principal distribution varies.
func wildcardSet(n int, kind string) (policy.Set, core.Request) {
	set, req := scaleSet(n, true)
	req.Subject = "alice"
	for i := range set.Policies {
		p := &set.Policies[i]
		p.Resources[0].ID = "*"
		p.Actions[0] = "*"
		p.Condition = ""
		switch kind {
		case "role":
			p.Subjects[0].Kind = policy.RoleKind
		case "mixed":
			p.Subjects = append(p.Subjects, policy.Selector{Kind: "service", ID: p.ID})
		case "all":
			p.Subjects[0].ID = "*"
		}
	}
	return set, req
}

func BenchmarkWildcard(b *testing.B) {
	const n = 100000
	for _, kind := range []string{"role", "mixed", "all"} {
		b.Run(kind, func(b *testing.B) {
			e, err := core.NewEngine()
			if err != nil {
				b.Fatal(err)
			}
			set, req := wildcardSet(n, kind)
			id := strconv.Itoa(n - 1)
			if kind == "mixed" {
				req.Subject = id
			}
			if err = e.RBAC().AddRoleForUser("t", req.SubjectKey(), policy.RoleKey(id)); err != nil {
				b.Fatal(err)
			}
			if err = e.ReplacePolicySet("t", set); err != nil {
				b.Fatal(err)
			}
			want := 2
			if kind == "all" {
				want = n + 1
				id = "0"
			}
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				d, err := e.Check(ctx, req)
				if err != nil || !d.Allowed || d.MatchedPolicyID != id || d.EvaluatedRules != want {
					b.Fatalf("decision %+v: %v", d, err)
				}
			}
		})
	}
}

func BenchmarkRBACWildcard(b *testing.B) {
	e, err := core.NewEngine()
	if err != nil {
		b.Fatal(err)
	}
	r := e.RBAC()
	const n = 100000
	for i := range n {
		if err = r.AddPolicy("t", policy.RoleKey(strconv.Itoa(i)), "*", "*"); err != nil {
			b.Fatal(err)
		}
	}
	if err = r.AddRoleForUser("t", "alice", policy.RoleKey(strconv.Itoa(n-1))); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if ok, err := r.Enforce("t", "alice", "doc", "read"); err != nil || !ok {
			b.Fatalf("allow=%t: %v", ok, err)
		}
	}
}
