package domain

// RoleInclusionLink expresses that ParentRoleCode inherits all permissions of ChildRoleCode.
type RoleInclusionLink struct {
	ParentRoleCode string
	ChildRoleCode  string
}

// CreatesCycle checks whether the child already inherits the parent in this tenant.
func (l RoleInclusionLink) CreatesCycle(existing []RoleInclusionLink) bool {
	if l.ParentRoleCode == l.ChildRoleCode {
		return true
	}
	adj := make(map[string][]string, len(existing))
	for _, link := range existing {
		adj[link.ParentRoleCode] = append(adj[link.ParentRoleCode], link.ChildRoleCode)
	}
	visited := map[string]bool{l.ChildRoleCode: true}
	queue := []string{l.ChildRoleCode}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		if curr == l.ParentRoleCode {
			return true
		}
		for _, next := range adj[curr] {
			if !visited[next] {
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}
	return false
}
