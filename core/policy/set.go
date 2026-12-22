// Package policy defines tenant-scoped, typed authorization rules.
package policy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Stable tenant settings shared by stored policies and embedded engines.
	HybridDenyOverrides = "hybrid_deny_overrides"
	RBACThenABAC        = "rbac_then_abac"

	RoleKind = "role"
	Allow    = "allow"
	Deny     = "deny"
	Wildcard = "*"
)

var kindPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]*$`)

func ValidKind(kind string) bool { return kindPattern.MatchString(kind) }

type Selector struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Key encodes a reference for role and attribute lookups. A legacy ID is opaque.
func (s Selector) Key() string {
	if s.Kind == "" {
		return s.ID
	}
	return s.Kind + ":" + s.ID
}

// RoleKey converts a role code to its internal principal name.
func RoleKey(code string) string { return RoleKind + ":" + code }

type Policy struct {
	ID          string     `json:"id"`
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	Effect      string     `json:"effect"`
	Subjects    []Selector `json:"subjects"`
	Resources   []Selector `json:"resources"`
	Actions     []string   `json:"actions"`
	Condition   string     `json:"condition,omitempty"`
	Priority    int32      `json:"priority,omitempty"`
	Enabled     bool       `json:"enabled"`
	ValidFrom   *time.Time `json:"valid_from,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

type ResourceType struct {
	Kind           string   `json:"kind"`
	Actions        []string `json:"actions"`
	SubjectSchema  Schema   `json:"subject_schema,omitempty"`
	ResourceSchema Schema   `json:"resource_schema,omitempty"`
	EnvSchema      Schema   `json:"env_schema,omitempty"`
}

type Set struct {
	Resources []ResourceType `json:"resources"`
	Policies  []Policy       `json:"policies"`
}

// Clone detaches maps, selectors, timestamps and enums from a caller's mutable input.
func (s Set) Clone() (Set, error) {
	// Keep JSON normalization for the small schema catalogue, time windows
	// and invalid UTF-8 from embedded callers. The common path only needs
	// to detach the three mutable slices in each rule.
	var out Set
	if err := cloneJSON(s.Resources, &out.Resources); err != nil {
		return Set{}, err
	}
	out.Policies = slices.Clone(s.Policies)
	for i := range out.Policies {
		p := &out.Policies[i]
		if p.ValidFrom != nil || p.ExpiresAt != nil || !p.validUTF8() {
			*p = Policy{}
			if err := cloneJSON(&s.Policies[i], p); err != nil {
				return Set{}, err
			}
			continue
		}
		p.Subjects = slices.Clone(p.Subjects)
		p.Resources = slices.Clone(p.Resources)
		p.Actions = slices.Clone(p.Actions)
	}
	return out, nil
}

func cloneJSON(src, dst any) error {
	raw, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func (p *Policy) validUTF8() bool {
	invalid := func(s Selector) bool { return !utf8.ValidString(s.Kind) || !utf8.ValidString(s.ID) }
	return utf8.ValidString(p.ID) && utf8.ValidString(p.Name) && utf8.ValidString(p.Description) &&
		utf8.ValidString(p.Effect) && utf8.ValidString(p.Condition) &&
		!slices.ContainsFunc(p.Subjects, invalid) && !slices.ContainsFunc(p.Resources, invalid) &&
		!slices.ContainsFunc(p.Actions, func(a string) bool { return !utf8.ValidString(a) })
}

func (s Set) Validate(validateCEL func(string) error) error {
	catalog := make(map[string]ResourceType, len(s.Resources))
	for _, resource := range s.Resources {
		if _, exists := catalog[resource.Kind]; exists {
			return fmt.Errorf("duplicate resource kind %q", resource.Kind)
		}
		if err := resource.validate(); err != nil {
			return fmt.Errorf("resource %q: %w", resource.Kind, err)
		}
		catalog[resource.Kind] = resource
	}
	ids := make(map[string]bool, len(s.Policies))
	for i := range s.Policies {
		p := &s.Policies[i]
		if ids[p.ID] {
			return fmt.Errorf("duplicate policy %q", p.ID)
		}
		ids[p.ID] = true
		if err := p.validate(catalog, validateCEL); err != nil {
			return fmt.Errorf("policy %q: %w", p.ID, err)
		}
	}
	return nil
}

func (r ResourceType) validate() error {
	if !ValidKind(r.Kind) || len(r.Actions) == 0 {
		return errors.New("kind and actions required")
	}
	seen := make(map[string]bool)
	for _, action := range r.Actions {
		if strings.TrimSpace(action) == "" || action != strings.TrimSpace(action) || action == Wildcard || seen[action] {
			return fmt.Errorf("invalid or duplicate action %q", action)
		}
		seen[action] = true
	}
	if err := r.SubjectSchema.validate("subject"); err != nil {
		return err
	}
	if err := r.ResourceSchema.validate("resource"); err != nil {
		return err
	}
	return r.EnvSchema.validate("env")
}

func (p *Policy) validate(catalog map[string]ResourceType, validateCEL func(string) error) error {
	if strings.TrimSpace(p.ID) == "" || (p.Effect != Allow && p.Effect != Deny) {
		return errors.New("id and valid effect required")
	}
	if len(p.Subjects) == 0 || len(p.Resources) == 0 || len(p.Actions) == 0 {
		return errors.New("subjects, resources and actions required")
	}
	if p.ValidFrom != nil && p.ExpiresAt != nil && !p.ValidFrom.Before(*p.ExpiresAt) {
		return errors.New("invalid time window")
	}
	if err := p.validateSelectors(catalog); err != nil {
		return err
	}
	if p.Condition != "" {
		if validateCEL == nil {
			return errors.New("CEL validator required")
		}
		return validateCEL(p.Condition)
	}
	return nil
}

func (p *Policy) validateSelectors(catalog map[string]ResourceType) error {
	for _, s := range p.Subjects {
		if !ValidKind(s.Kind) || strings.TrimSpace(s.ID) == "" {
			return errors.New("invalid subject selector")
		}
	}
	for _, r := range p.Resources {
		def, ok := catalog[r.Kind]
		if !ok || strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("invalid resource selector %q", r.Kind)
		}
		for _, a := range p.Actions {
			if a != Wildcard && !slices.Contains(def.Actions, a) {
				return fmt.Errorf("unregistered action %q on %s", a, r.Kind)
			}
		}
	}
	return nil
}

// Sort orders a private copy before publication.
func (s Set) Sort() {
	slices.SortFunc(s.Policies, func(a, b Policy) int { return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.ID, b.ID)) })
}

func (p *Policy) Matches(now time.Time, subject, resource Selector, action string, roles []string) bool {
	_, status := p.Match(now, subject, resource, action, roles)
	return status == Matched
}

const (
	Matched     = "matched"
	MissingRole = "missing_role"
	NotYetValid = "not_yet_valid"
	Expired     = "expired"
)

// Match identifies one sufficient selector or one missing role in scope.
// The empty status skips disabled, unrelated or other subjects' rules.
func (p *Policy) Match(now time.Time, subject, resource Selector, action string, roles []string) (selector Selector, status string) {
	if !p.Enabled || (!slices.Contains(p.Actions, action) && !slices.Contains(p.Actions, Wildcard)) ||
		!slices.ContainsFunc(p.Resources, resource.matches) {
		return Selector{}, ""
	}
	candidate, matched := p.matchSubject(subject, roles)
	if !matched && candidate.Kind == "" {
		return Selector{}, ""
	}
	if p.ValidFrom != nil && now.Before(*p.ValidFrom) {
		return candidate, NotYetValid
	}
	if p.ExpiresAt != nil && !now.Before(*p.ExpiresAt) {
		return candidate, Expired
	}
	if !matched {
		return candidate, MissingRole
	}
	return candidate, Matched
}

func (p *Policy) matchSubject(subject Selector, roles []string) (Selector, bool) {
	var missing Selector
	for _, s := range p.Subjects {
		if s.Kind != RoleKind {
			if subject.matches(s) {
				return s, true
			}
			continue
		}
		if s.ID == Wildcard && len(roles) > 0 {
			return Selector{Kind: RoleKind, ID: roles[0]}, true
		}
		if slices.Contains(roles, s.ID) {
			return s, true
		}
		if missing.Kind == "" {
			missing = s
		}
	}
	return missing, false
}

func (actual Selector) matches(s Selector) bool {
	return s.Kind == actual.Kind && (s.ID == Wildcard || s.ID == actual.ID)
}
