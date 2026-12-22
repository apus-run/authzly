package internal_test

import (
	"strconv"
	"testing"

	"github.com/apus-run/authzly/core/rbac"
)

func fixture(b *testing.B, size int) func(string, string) (bool, error) {
	e, err := rbac.NewEnforcer()
	if err != nil {
		b.Fatal(err)
	}
	if err = e.AddRoleForUser("1", "1", "role:reader"); err != nil {
		b.Fatal(err)
	}
	for i := range size {
		if err = e.AddPolicy("1", "role:reader", "doc:"+strconv.Itoa(i), "read"); err != nil {
			b.Fatal(err)
		}
	}
	return func(id, action string) (bool, error) { return e.Enforce("1", "1", "doc:"+id, action) }
}
