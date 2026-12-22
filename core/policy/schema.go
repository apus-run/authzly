package policy

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

const (
	managed    = "managed"
	request    = "request"
	textType   = "string"
	intType    = "int"
	numberType = "number"
	boolType   = "bool"
)

type Schema map[string]Field

type Field struct {
	Type        string   `json:"type"`
	Required    bool     `json:"required,omitempty"`
	Source      string   `json:"source,omitempty"`
	Overridable bool     `json:"overridable,omitempty"`
	Enum        []string `json:"enum,omitempty"`
}

func (s Schema) validate(group string) error {
	for name, f := range s {
		if strings.TrimSpace(name) == "" || reserved(group, name) {
			return fmt.Errorf("invalid or reserved field %s.%s", group, name)
		}
		switch f.Type {
		case textType:
		case intType, numberType, boolType:
			if len(f.Enum) > 0 {
				return fmt.Errorf("%s.%s enum requires string", group, name)
			}
		default:
			return fmt.Errorf("unknown type for %s.%s", group, name)
		}
		if f.Source != "" && f.Source != managed && f.Source != request {
			return fmt.Errorf("invalid source for %s.%s", group, name)
		}
		if (f.Source == managed && group == "env") || (f.Overridable && f.Source != "") {
			return fmt.Errorf("incompatible source for %s.%s", group, name)
		}
	}
	return nil
}

func reserved(group, name string) bool {
	if group == "env" {
		return name == "time"
	}
	return name == "id" || name == "kind" || (group == "subject" && name == "roles")
}

// Resolve selects trusted inputs before checking required fields and types.
// Managed stores may contain fields for other resource types. Only declared fields are exposed.
func (s Schema) Resolve(group string, push, pull map[string]any) (map[string]any, error) {
	for name := range push {
		if _, known := s[name]; !known && !reserved(group, name) {
			return nil, fmt.Errorf("unknown field %s.%s", group, name)
		}
	}
	out := make(map[string]any, len(s))
	for name, f := range s {
		value, ok := pull[name]
		if f.Source == request {
			value, ok = push[name]
		} else if f.Source != managed && (!ok || f.Overridable) {
			if v, sent := push[name]; sent {
				value, ok = v, true
			}
		}
		if !ok {
			if f.Required {
				return nil, fmt.Errorf("missing field %s.%s", group, name)
			}
			continue
		}
		v, valid := f.normalize(value)
		if !valid {
			return nil, fmt.Errorf("invalid value for %s.%s", group, name)
		}
		out[name] = v
	}
	return out, nil
}

func (f Field) normalize(v any) (any, bool) {
	switch n := v.(type) {
	case string:
		return n, f.Type == textType && (len(f.Enum) == 0 || slices.Contains(f.Enum, n))
	case bool:
		return n, f.Type == boolType
	case int:
		return f.normalize(int64(n))
	case int64:
		if f.Type == numberType {
			return float64(n), true
		}
		return n, f.Type == intType
	case float64:
		if f.Type == intType && math.Trunc(n) == n && math.Abs(n) < 1<<53 {
			return int64(n), true
		}
		return n, f.Type == numberType && !math.IsNaN(n) && !math.IsInf(n, 0)
	default:
		return nil, false
	}
}
