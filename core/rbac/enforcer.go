// Package rbac wraps Casbin v3 for multi-tenant, deny-override RBAC evaluation.
package rbac

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/casbin/casbin/v3"
	"github.com/casbin/casbin/v3/model"

	"github.com/apus-run/authzly/core/policy"
)

//go:embed model.conf
var modelConf string

// Permission represents an effective permission resolved for a subject.
type Permission struct {
	Resource string
	Action   string
	Effect   string // "allow" or "deny"
	Source   string // "role" or "override"
}

type (
	subjectKey    struct{ tenant, subject string }
	permissionKey struct{ resource, action string }
	roleKey       struct{ tenant, resource, action string }
	grant         struct {
		principal string
		verdict   Verdict
	}
)

// Enforcer is a concurrency-safe multi-tenant RBAC evaluator backed by Casbin v3.
type Enforcer struct {
	mu        sync.RWMutex
	enforcer  *casbin.Enforcer
	graph     *roleGraph
	hot       map[roleKey]map[string]int
	overrides map[subjectKey]map[permissionKey]Verdict
	policies  map[roleKey][]grant
}

// NewEnforcer initializes an in-memory multi-tenant RBAC enforcer.
func NewEnforcer() (*Enforcer, error) {
	m, err := model.NewModelFromString(modelConf)
	if err != nil {
		return nil, fmt.Errorf("rbac: parse model: %w", err)
	}
	e, err := casbin.NewEnforcer(m)
	if err != nil {
		return nil, fmt.Errorf("rbac: init enforcer: %w", err)
	}
	graph := &roleGraph{RoleManager: e.GetRoleManager()}
	e.SetRoleManager(graph)
	if err := e.BuildRoleLinks(); err != nil {
		return nil, fmt.Errorf("rbac: bind role graph: %w", err)
	}
	return &Enforcer{
		enforcer: e, graph: graph,
		hot:       make(map[roleKey]map[string]int),
		overrides: make(map[subjectKey]map[permissionKey]Verdict),
		policies:  make(map[roleKey][]grant),
	}, nil
}

// AddRoleForUser assigns role to subject within tenant (domain).
func (e *Enforcer) AddRoleForUser(tenant, subject, role string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.enforcer.AddGroupingPolicy(subject, role, tenant)
	return err
}

// AddRoleInheritance records that parentRole inherits all permissions of childRole within tenant.
func (e *Enforcer) AddRoleInheritance(tenant, parentRole, childRole string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.enforcer.AddGroupingPolicy(parentRole, childRole, tenant)
	return err
}

// AddPolicy grants subject/role permission on (tenant, resource, action).
func (e *Enforcer) AddPolicy(tenant, subject, resource, action string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addPolicy(tenant, subject, resource, action, policy.Allow, Allow)
}

// AddDenyPolicy explicitly denies subject/role on (tenant, resource, action).
func (e *Enforcer) AddDenyPolicy(tenant, subject, resource, action string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addPolicy(tenant, subject, resource, action, policy.Deny, Deny)
}

// Casbin owns the role graph and permission listing. Mirror successful p inserts
// in the exact domain/resource/action index used by the model.conf matcher.
func (e *Enforcer) addPolicy(tenant, subject, resource, action, effect string, verdict Verdict) error {
	added, err := e.enforcer.AddPolicy(subject, tenant, resource, action, effect)
	if err == nil && added {
		k := roleKey{tenant, resource, action}
		e.policies[k] = append(e.policies[k], grant{subject, verdict})
		e.indexGrant(k)
	}
	return err
}

// AddSubjectOverride registers a direct subject-level allow or deny override.
// Precedence: Subject Explicit Deny > Subject Explicit Allow > Role Policies.
func (e *Enforcer) AddSubjectOverride(tenant, subject, resource, action string, allow bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := subjectKey{tenant, subject}
	if e.overrides[key] == nil {
		e.overrides[key] = make(map[permissionKey]Verdict)
	}
	k := permissionKey{resource, action}
	if !allow {
		e.overrides[key][k] = Deny
	} else if e.overrides[key][k] != Deny {
		e.overrides[key][k] = Allow
	}
}

// Enforce evaluates whether subject is allowed to perform action on resource in tenant.
func (e *Enforcer) Enforce(tenant, subject, resource, action string) (bool, error) {
	allowed, _, err := e.EnforceDetailed(tenant, subject, resource, action)
	return allowed, err
}

// EnforceDetailed returns whether access is allowed and whether an explicit deny fired.
func (e *Enforcer) EnforceDetailed(tenant, subject, resource, action string) (allowed, explicitDeny bool, err error) {
	verdict, err := e.Evaluate(tenant, subject, resource, action)
	return verdict == Allow, verdict == Deny, err
}

const roleSource = "role"

type Verdict uint8

const (
	NotApplicable Verdict = iota
	Allow
	Deny
)

// Evaluate preserves explicit denials when combining RBAC with other policies.
func (e *Enforcer) Evaluate(tenant, subject, resource, action string) (Verdict, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	v, _, err := e.evaluate(tenant, subject, resource, action, nil)
	return v, err
}

// Match describes the decisive grant. RolePath is best-effort and never grants access.
type Match struct {
	Source, Principal, Resource, Action string
	RolePath                            []string
}

// Explain uses the same matcher and role graph under a single read lock.
func (e *Enforcer) Explain(tenant, subject, resource, action string) (Verdict, Match, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var m Match
	verdict, _, err := e.evaluate(tenant, subject, resource, action, &m)
	return verdict, m, err
}

// Resolve returns the verdict and the same role closure normalized for CEL
// and typed selectors. Callers only need a Match when requesting an explanation.
func (e *Enforcer) Resolve(tenant, subject, resource, action string, match *Match) (Verdict, []string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if match != nil {
		*match = Match{}
	}
	verdict, roles, err := e.evaluate(tenant, subject, resource, action, match)
	if err != nil {
		return Deny, nil, err
	}
	if verdict == Deny {
		return verdict, nil, nil
	}
	if roles == nil {
		roles, err = e.graph.GetImplicitRoles(subject, tenant)
		if err != nil {
			return Deny, nil, err
		}
	}
	return verdict, normalizeRoles(roles), nil
}

func (e *Enforcer) evaluate(tenant, subject, resource, action string, match *Match) (Verdict, []string, error) {
	scopes := [4]permissionKey{{resource, action}, {resource, "*"}, {"*", action}, {"*", "*"}}
	result := e.overrideVerdict(tenant, subject, scopes, match)
	if result != NotApplicable {
		return result, nil, nil
	}
	var roles []string
	for _, k := range scopes {
		key := roleKey{tenant, k.resource, k.action}
		grants := e.policies[key]
		if len(grants) == 0 {
			continue
		}
		// A request expands its graph at most once, even across four scopes.
		if roles == nil && (len(grants) > 1 || grants[0].principal != subject) {
			expanded, err := e.graph.GetImplicitRoles(subject, tenant)
			if err != nil {
				return Deny, nil, err
			}
			roles = expanded
		}
		g := matchGrant(grants, e.hot[key], subject, roles)
		if g.verdict <= result {
			continue
		}
		result = g.verdict
		if match != nil {
			source := roleSource
			if subject == g.principal {
				source = "direct"
			}
			*match = Match{Source: source, Principal: g.principal, Resource: k.resource, Action: k.action}
		}
		if result == Deny {
			break
		}
	}
	if match != nil && match.Source == roleSource {
		match.RolePath = e.rolePath(tenant, subject, match.Principal)
	}
	return result, roles, nil
}

// Keep small scopes as slices. For large ones remember the first decisive
// position for each principal. Later grants can only upgrade allow to deny.
const hotGrantCount = 256

func (e *Enforcer) indexGrant(key roleKey) {
	grants := e.policies[key]
	if len(grants) < hotGrantCount {
		return
	}
	positions := e.hot[key]
	start := len(grants) - 1
	if positions == nil {
		positions = make(map[string]int, len(grants))
		e.hot[key] = positions
		start = 0
	}
	for i := start; i < len(grants); i++ {
		g := grants[i]
		if prev, ok := positions[g.principal]; !ok || g.verdict > grants[prev].verdict {
			positions[g.principal] = i
		}
	}
}

func matchGrant(grants []grant, positions map[string]int, subject string, roles []string) grant {
	var best grant
	if positions != nil {
		// Equal verdicts must retain insertion order for Explain.
		pos := len(grants)
		consider := func(principal string) {
			i, ok := positions[principal]
			if ok && (grants[i].verdict > best.verdict || grants[i].verdict == best.verdict && i < pos) {
				pos, best = i, grants[i]
			}
		}
		consider(subject)
		for _, role := range roles {
			consider(role)
		}
		return best
	}
	for _, g := range grants {
		if g.verdict <= best.verdict {
			continue
		}
		if g.principal == subject || slices.Contains(roles, g.principal) {
			best = g
			if best.verdict == Deny {
				break
			}
		}
	}
	return best
}

func (e *Enforcer) overrideVerdict(tenant, subject string, scopes [4]permissionKey, match *Match) Verdict {
	overrides := e.overrides[subjectKey{tenant, subject}]
	if len(overrides) == 0 {
		return NotApplicable
	}
	var result Verdict
	for _, k := range scopes {
		if verdict := overrides[k]; verdict > result {
			result = verdict
			if match != nil {
				*match = Match{Source: "override", Principal: subject, Resource: k.resource, Action: k.action}
			}
		}
	}
	return result
}

// RolePath finds a diagnostic path to an already resolved role code.
// Embedded callers may have used raw role names before the role: namespace.
func (e *Enforcer) RolePath(tenant, subject, code string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if path := e.rolePath(tenant, subject, policy.RoleKey(code)); len(path) != 0 {
		return path
	}
	return e.rolePath(tenant, subject, code)
}

// Find a shortest inheritance path for diagnostics only. Bound graph work even
// when a subject belongs to many groups, and retain the winning principal on truncation.
func (e *Enforcer) rolePath(tenant, subject, target string) []string {
	const maxNodes = 256
	queue := []string{subject}
	parent := map[string]string{subject: subject}
	for i := 0; i < len(queue); i++ {
		from := queue[i]
		roles, err := e.enforcer.GetRoleManager().GetRoles(from, tenant)
		if err != nil {
			return nil
		}
		for _, role := range roles {
			if _, ok := parent[role]; ok {
				continue
			}
			parent[role] = from
			if role == target {
				path := []string{target}
				for id := from; id != subject; id = parent[id] {
					path = append(path, id)
				}
				slices.Reverse(path)
				return path
			}
			if len(parent) >= maxNodes {
				return nil
			}
			queue = append(queue, role)
		}
	}
	return nil
}

// RolesForSubject returns all transitively inherited roles for subject within tenant,
// normalized (stripping any internal "role:" prefix) and sorted.
func (e *Enforcer) RolesForSubject(tenant, subject string) ([]string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	rawRoles, err := e.graph.GetImplicitRoles(subject, tenant)
	if err != nil {
		return nil, fmt.Errorf("rbac: implicit roles for %q: %w", subject, err)
	}
	return normalizeRoles(rawRoles), nil
}

// The graph returns a private slice. Keep the historical non-nil empty list.
func normalizeRoles(raw []string) []string {
	if len(raw) == 0 {
		return []string{}
	}
	roles := raw[:0]
	for _, r := range raw {
		if clean := strings.TrimPrefix(r, policy.RoleKind+":"); clean != "" {
			roles = append(roles, clean)
		}
	}
	slices.Sort(roles)
	return slices.Compact(roles)
}

// ImplicitPermissionsForSubject returns effective permissions from inherited roles and subject overrides.
func (e *Enforcer) ImplicitPermissionsForSubject(tenant, subject string) ([]Permission, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	rawPerms, err := e.enforcer.GetImplicitPermissionsForUser(subject, tenant)
	if err != nil {
		return nil, fmt.Errorf("rbac: implicit permissions for %q: %w", subject, err)
	}

	roleAllow := make(map[permissionKey]struct{})
	roleDeny := make(map[permissionKey]struct{})
	for _, p := range rawPerms {
		if len(p) < 5 {
			continue
		}
		k := permissionKey{resource: p[2], action: p[3]}
		if p[4] == policy.Deny {
			roleDeny[k] = struct{}{}
		} else {
			roleAllow[k] = struct{}{}
		}
	}

	overrideAllow := make(map[permissionKey]struct{})
	overrideDeny := make(map[permissionKey]struct{})
	for k, verdict := range e.overrides[subjectKey{tenant, subject}] {
		if verdict == Allow {
			overrideAllow[k] = struct{}{}
		} else {
			overrideDeny[k] = struct{}{}
		}
	}

	// Merge respecting precedence: override deny > override allow > role deny > role allow.
	out := make([]Permission, 0, len(roleAllow)+len(overrideAllow))
	seen := make(map[permissionKey]struct{})
	for k := range overrideAllow {
		if _, denied := overrideDeny[k]; denied {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, Permission{
			Resource: k.resource,
			Action:   k.action,
			Effect:   policy.Allow,
			Source:   "override",
		})
	}
	for k := range roleAllow {
		if _, already := seen[k]; already {
			continue
		}
		if _, denied := overrideDeny[k]; denied {
			continue
		}
		if _, denied := roleDeny[k]; denied {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, Permission{
			Resource: k.resource,
			Action:   k.action,
			Effect:   policy.Allow,
			Source:   roleSource,
		})
	}

	slices.SortFunc(out, func(a, b Permission) int {
		if a.Resource != b.Resource {
			return strings.Compare(a.Resource, b.Resource)
		}
		if a.Action != b.Action {
			return strings.Compare(a.Action, b.Action)
		}
		return strings.Compare(a.Source, b.Source)
	})
	return out, nil
}
