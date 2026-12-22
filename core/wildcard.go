package core

import (
	"github.com/apus-run/authzly/core/internal/index"
	"github.com/apus-run/authzly/core/policy"
)

const hotScopeSize = 256

// Keep the resource index as the complete path, including missing-role
// explanations. Bound the additional positions for multi-subject selectors.
func (s *typedSnapshot) indexSubjects() {
	for _, positions := range s.scopes {
		if len(positions) >= hotScopeSize {
			s.subjects = make(index.Scopes)
			break
		}
	}
	if s.subjects == nil {
		return
	}
	const maxSubjects = 8
	for i := range s.rules {
		p := &s.rules[i]
		if !p.Enabled {
			continue
		}
		if len(p.Subjects) > maxSubjects {
			s.subjects.Add(policy.Wildcard, policy.Wildcard, policy.Wildcard, i)
			continue
		}
		for _, sel := range p.Subjects {
			s.subjects.Add(sel.Kind, sel.ID, policy.Wildcard, i)
		}
	}
	s.indexAllowRuns()
}

func (s *typedSnapshot) candidates(r Request, roles []string) index.Cursor {
	all := s.scopes.LookupKind(r.ResourceKind, r.Resource, r.Action)
	if s.subjects == nil || r.Explain || all.Size() < hotScopeSize {
		return all
	}
	bySubject := s.subjects.Lookup(r.SubjectKind, r.Subject, policy.Wildcard)
	if len(roles) > 0 && !bySubject.Include(s.subjects, policy.RoleKind, policy.Wildcard, policy.Wildcard) {
		return all
	}
	for _, role := range roles {
		if !bySubject.Include(s.subjects, policy.RoleKind, role, policy.Wildcard) {
			return all
		}
	}
	if bySubject.Size() < all.Size() {
		return bySubject
	}
	return all
}

// The first match in a contiguous run determines the allow ID. Only skip
// rules with identical unconditional selectors. A deny, CEL program or time
// window always breaks the run. Explain walks every position as before.
func (s *typedSnapshot) indexAllowRuns() {
	start := -1
	for i := range s.rules {
		p := &s.rules[i]
		if !plainWildcardAllow(p) {
			start = -1
			continue
		}
		if start < 0 || s.rules[start].Subjects[0] != p.Subjects[0] || s.rules[start].Resources[0] != p.Resources[0] {
			start = i
		}
		if i-start+1 >= hotScopeSize {
			if s.allowEnd == nil {
				s.allowEnd = make(map[int]int)
			}
			s.allowEnd[start] = i + 1
		}
	}
}

func plainWildcardAllow(p *policy.Policy) bool {
	return p.Enabled && p.Effect == policy.Allow && p.Condition == "" && p.ValidFrom == nil && p.ExpiresAt == nil &&
		len(p.Subjects) == 1 && p.Subjects[0].ID == policy.Wildcard &&
		len(p.Resources) == 1 && p.Resources[0].ID == policy.Wildcard &&
		len(p.Actions) == 1 && p.Actions[0] == policy.Wildcard
}

func (s *typedSnapshot) matchCount(cursor *index.Cursor, i int, explain bool) int {
	if end := s.allowEnd[i]; end != 0 && !explain {
		cursor.Seek(end)
		return end - i
	}
	return 1
}
