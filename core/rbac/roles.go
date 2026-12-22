package rbac

import (
	"slices"

	casbinrbac "github.com/casbin/casbin/v3/rbac"
)

// Keep Casbin's domain and direct edge storage. Its default transitive
// queries stop at ten edges, including the user's first assignment.
type roleGraph struct {
	casbinrbac.RoleManager
	legacy bool
}

// SetLegacyRoleDepth restores the previous ten-edge semantics for migration.
// Configure before serving requests so a batch cannot span different modes.
func (e *Enforcer) SetLegacyRoleDepth(legacy bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.graph.legacy = legacy
}

func (g *roleGraph) HasLink(from, to string, domain ...string) (bool, error) {
	if g.legacy {
		return g.RoleManager.HasLink(from, to, domain...)
	}
	if from == to {
		return true, nil
	}
	roles, err := g.GetImplicitRoles(from, domain...)
	return slices.Contains(roles, to), err
}

// GetImplicitRoles visits each reachable principal once, even for diamonds
// and cycles supplied through the embedded API. No partial results on error.
func (g *roleGraph) GetImplicitRoles(subject string, domain ...string) ([]string, error) {
	if g.legacy {
		return g.RoleManager.GetImplicitRoles(subject, domain...)
	}
	seen := map[string]bool{subject: true}
	queue := []string{subject}
	for i := 0; i < len(queue); i++ {
		next, err := g.GetRoles(queue[i], domain...)
		if err != nil {
			return nil, err
		}
		for _, role := range next {
			if !seen[role] {
				seen[role] = true
				queue = append(queue, role)
			}
		}
	}
	return queue[1:], nil
}
