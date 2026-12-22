package rbac

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDeepGraph(t *testing.T) {
	t.Parallel()
	e, err := NewEnforcer()
	require.NoError(t, err)
	require.NoError(t, e.AddRoleForUser("a", "alice", "r1"))
	for i := 1; i < 64; i++ {
		require.NoError(t, e.AddRoleInheritance("a", "r"+strconv.Itoa(i), "r"+strconv.Itoa(i+1)))
	}
	require.NoError(t, e.AddRoleInheritance("a", "r64", "r20"))
	require.NoError(t, e.AddRoleInheritance("a", "r1", "branch"))
	require.NoError(t, e.AddRoleInheritance("a", "branch", "r3"))
	require.NoError(t, e.AddPolicy("a", "r1", "doc", "read"))
	require.NoError(t, e.AddDenyPolicy("a", "r64", "doc", "read"))
	require.NoError(t, e.AddPolicy("a", "r64", "doc", "edit"))
	v, m, err := e.Explain("a", "alice", "doc", "read")
	require.NoError(t, err)
	require.Equal(t, Deny, v)
	require.Equal(t, "r64", m.Principal)
	require.Len(t, m.RolePath, 64)
	roles, err := e.RolesForSubject("a", "alice")
	require.NoError(t, err)
	require.Len(t, roles, 65)
	perms, err := e.ImplicitPermissionsForSubject("a", "alice")
	require.NoError(t, err)
	require.Equal(t, []Permission{{Resource: "doc", Action: "edit", Effect: "allow", Source: "role"}}, perms)
	v, err = e.Evaluate("b", "alice", "doc", "edit")
	require.NoError(t, err)
	require.Equal(t, NotApplicable, v)
	e.SetLegacyRoleDepth(true)
	v, err = e.Evaluate("a", "alice", "doc", "read")
	require.NoError(t, err)
	require.Equal(t, Allow, v)
	perms, err = e.ImplicitPermissionsForSubject("a", "alice")
	require.NoError(t, err)
	require.Equal(t, []Permission{{Resource: "doc", Action: "read", Effect: "allow", Source: "role"}}, perms)
}

func TestHotGrantsKeepFirstDecisiveSource(t *testing.T) {
	t.Parallel()
	e, err := NewEnforcer()
	require.NoError(t, err)
	for _, role := range []string{"a", "z"} {
		require.NoError(t, e.AddRoleForUser("t", "u", role))
	}
	require.NoError(t, e.AddPolicy("t", "z", "*", "*"))
	require.NoError(t, e.AddPolicy("t", "u", "*", "*"))
	for i := range hotGrantCount {
		require.NoError(t, e.AddDenyPolicy("t", strconv.Itoa(i), "*", "*"))
	}
	check := func(want Verdict, id string) {
		t.Helper()
		v, m, evalErr := e.Explain("t", "u", "doc", "read")
		require.NoError(t, evalErr)
		require.Equal(t, want, v)
		require.Equal(t, id, m.Principal)
	}
	check(Allow, "z")
	require.NoError(t, e.AddDenyPolicy("t", "a", "*", "*"))
	require.NoError(t, e.AddDenyPolicy("t", "z", "*", "*"))
	check(Deny, "a")
	e.AddSubjectOverride("t", "u", "doc", "read", true)
	check(Allow, "u")
}
