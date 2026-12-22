package internal_test

import (
	"strconv"
	"testing"
)

// The same effective grants, one tenant, one subject, one role, no I/O.
// Preflight every outcome before running a balanced hit/miss mix.
func BenchmarkGrants(b *testing.B) {
	for _, size := range []int{10000, 100000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			check := fixture(b, size)
			cases := []struct {
				id, action string
				allow      bool
			}{
				{"0", "read", true},
				{"missing", "read", false},
				{strconv.Itoa(size - 1), "read", true},
				{"0", "edit", false},
			}
			for _, c := range cases {
				if ok, err := check(c.id, c.action); err != nil || ok != c.allow {
					b.Fatalf("%+v: got %t, %v", c, ok, err)
				}
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				c := cases[i%len(cases)]
				if ok, err := check(c.id, c.action); err != nil || ok != c.allow {
					b.Fatalf("%+v: got %t, %v", c, ok, err)
				}
				i++
			}
		})
	}
}
