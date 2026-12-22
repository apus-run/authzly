// Package index merges already sorted rule positions without sorting or allocating on reads.
package index

import (
	"math"
	"slices"
)

type (
	key    struct{ namespace, resource, action string }
	Scopes map[key][]int
)

// Add must be called in nondecreasing rule order. A rule may name overlapping selectors.
func (s Scopes) Add(namespace, resource, action string, pos int) {
	k := key{namespace, resource, action}
	list := s[k]
	if len(list) == 0 || list[len(list)-1] != pos {
		s[k] = append(list, pos)
	}
}

// Cursor is local to one evaluation. Only the slice headers are advanced.
type Cursor struct {
	lists [8][]int
	n     int
}

// LookupKind skips wildcard namespaces. Typed resource kinds must be registered.
func (s Scopes) LookupKind(kind, resource, action string) Cursor {
	var c Cursor
	c.collect(s, kind, resource, action)
	return c
}

func (s Scopes) Lookup(namespace, resource, action string) Cursor {
	var c Cursor
	if len(s) == 0 {
		return c
	}
	c.collect(s, namespace, resource, action)
	if namespace != "*" {
		c.collect(s, "*", resource, action)
	}
	return c
}

func (c *Cursor) collect(s Scopes, namespace, resource, action string) {
	for _, r := range [2]string{resource, "*"} {
		for _, a := range [2]string{action, "*"} {
			if list := s[key{namespace, r, a}]; len(list) > 0 {
				c.lists[c.n] = list
				c.n++
			}
			if action == "*" {
				break
			}
		}
		if resource == "*" {
			break
		}
	}
}

// Include appends a single sorted list. On overflow the caller must
// discard this cursor and use the complete resource scope instead.
func (c *Cursor) Include(s Scopes, namespace, resource, action string) bool {
	positions := s[key{namespace, resource, action}]
	if len(positions) == 0 {
		return true
	}
	if c.n == len(c.lists) {
		return false
	}
	c.lists[c.n] = positions
	c.n++
	return true
}

// Seek skips a run of equivalent positions across all overlapping scopes.
func (c *Cursor) Seek(next int) {
	for i := c.n - 1; i >= 0; i-- {
		list := c.lists[i]
		j, _ := slices.BinarySearch(list, next)
		if j == len(list) {
			c.n--
			c.lists[i] = c.lists[c.n]
		} else {
			c.lists[i] = list[j:]
		}
	}
}

// Size is an upper bound before deduplicating overlapping selectors.
func (c *Cursor) Size() int {
	total := 0
	for i := range c.n {
		total += len(c.lists[i])
	}
	return total
}

// Next returns each position once, even if both exact and wildcard scopes matched.
func (c *Cursor) Next() (int, bool) {
	if c.n == 0 {
		return 0, false
	}
	pos := math.MaxInt
	for i := range c.n {
		pos = min(pos, c.lists[i][0])
	}
	for i := c.n - 1; i >= 0; i-- {
		list := c.lists[i]
		if list[0] != pos {
			continue
		}
		if len(list) > 1 {
			c.lists[i] = list[1:]
		} else {
			c.n--
			c.lists[i] = c.lists[c.n]
		}
	}
	return pos, true
}
