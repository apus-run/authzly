package rbac

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnforcer(t *testing.T) {
	t.Parallel()

	e, err := NewEnforcer()
	require.NoError(t, err)

	require.NoError(t, e.AddRoleForUser("t1", "alice", "editor"))
	require.NoError(t, e.AddPolicy("t1", "editor", "doc", "read"))
	require.NoError(t, e.AddPolicy("t1", "editor", "doc", "write"))
	require.NoError(t, e.AddDenyPolicy("t1", "alice", "doc", "write"))

	tests := []struct {
		name     string
		tenant   string
		subject  string
		resource string
		action   string
		want     bool
	}{
		{name: "role grant allows read", tenant: "t1", subject: "alice", resource: "doc", action: "read", want: true},
		{name: "explicit user deny overrides role allow", tenant: "t1", subject: "alice", resource: "doc", action: "write", want: false},
		{name: "tenant isolation denies cross-tenant access", tenant: "t2", subject: "alice", resource: "doc", action: "read", want: false},
		{name: "unknown subject denied by default", tenant: "t1", subject: "bob", resource: "doc", action: "read", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			allowed, err := e.Enforce(tt.tenant, tt.subject, tt.resource, tt.action)
			require.NoError(t, err)
			require.Equal(t, tt.want, allowed)
		})
	}
}
