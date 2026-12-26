package parameters

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Validate checks a parameter value against the schema. params must use the
// value model of DecodeParameters (map[string]any, []any, string, int64,
// bool); any other Go type is refused. Validate applies no defaults:
// Effective applies them and then calls Validate on the effective value. Problems
// are reported with the JSON Pointer of the value, up to MaxIssues, in a
// deterministic order: at each object, undeclared properties, then missing
// required properties, then each property in name order.
func (s *Schema) Validate(params map[string]any) error {
	is := issues{source: SourceParameters}
	s.root.check(params, "", &is)
	return is.err()
}

// ValidateJSON decodes raw with DecodeParameters and validates the result.
func (s *Schema) ValidateJSON(raw []byte) (map[string]any, error) {
	m, err := DecodeParameters(raw)
	if err != nil {
		return nil, err
	}
	if err := s.Validate(m); err != nil {
		return nil, err
	}
	return m, nil
}

// Nodes is the number of schema nodes after $ref expansion.
func (s *Schema) Nodes() int { return s.nodes }

func (n *node) check(v any, path string, is *issues) {
	if is.omitted {
		return
	}
	switch n.typ {
	case TypeObject:
		m, ok := v.(map[string]any)
		if !ok {
			is.add(path, "%s", mismatch(TypeObject, v))
			return
		}
		for _, k := range sortedKeys(m) {
			if _, ok := n.properties[k]; !ok {
				is.add(path, "property %s is not declared; declared properties: %s", quote(k), nameList(n.names))
			}
		}
		for _, k := range n.required {
			if _, ok := m[k]; !ok {
				is.add(path, "required property %s is missing", quote(k))
			}
		}
		for _, k := range n.names {
			if e, ok := m[k]; ok {
				n.properties[k].check(e, pointer(path, k), is)
			}
		}
	case TypeArray:
		a, ok := v.([]any)
		if !ok {
			is.add(path, "%s", mismatch(TypeArray, v))
			return
		}
		switch {
		case len(a) > MaxItems:
			is.add(path, "the array has %d items, more than the limit of %d", len(a), MaxItems)
			return
		case len(a) < n.minItems:
			is.add(path, "the array has %d items, fewer than minItems %d", len(a), n.minItems)
		case len(a) > n.maxItems:
			is.add(path, "the array has %d items, more than maxItems %d", len(a), n.maxItems)
		}
		for i, e := range a {
			n.items.check(e, pointer(path, fmt.Sprint(i)), is)
		}
		if n.uniqueItems {
			for j := 1; j < len(a); j++ {
				if i := slices.IndexFunc(a[:j], func(p any) bool { return equal(p, a[j]) }); i >= 0 {
					is.add(path, "items %d and %d are equal; uniqueItems refuses duplicates", i, j)
					break
				}
			}
		}
	default:
		if msg := n.scalarProblem(v); msg != "" {
			is.add(path, "%s", msg)
		}
	}
}

// mismatch reports a value of the wrong JSON type.
func mismatch(want Type, v any) string {
	switch v.(type) {
	case string, int64, bool:
		return fmt.Sprintf("expected %s, got %s %s", article(string(want)), kind(v), show(v))
	}
	return fmt.Sprintf("expected %s, got %s", article(string(want)), article(kind(v)))
}

// maxListed bounds the names or values that one message lists.
const maxListed = 8

func nameList(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	q := make([]string, 0, maxListed)
	for i, n := range names {
		if i == maxListed {
			q = append(q, fmt.Sprintf("and %d more", len(names)-maxListed))
			break
		}
		q = append(q, quote(n))
	}
	return strings.Join(q, ", ")
}

func valueList(vs []any) string {
	q := make([]string, 0, maxListed)
	for i, v := range vs {
		if i == maxListed {
			q = append(q, fmt.Sprintf("and %d more", len(vs)-maxListed))
			break
		}
		q = append(q, show(v))
	}
	return strings.Join(q, ", ")
}

// scalarProblem checks a string, integer or boolean value against n. It
// returns "" when v matches, otherwise a message whose subject is v.
func (n *node) scalarProblem(v any) string {
	switch n.typ {
	case TypeString:
		s, ok := v.(string)
		if !ok {
			return mismatch(TypeString, v)
		}
		// Before every message that quotes s: a message about invalid
		// UTF-8 gives the byte offset, not the value.
		if at := invalidUTF8(s); at >= 0 {
			return fmt.Sprintf("the string is not valid UTF-8 at byte offset %d (the value is not shown)", at)
		}
		if len(s) > MaxStringBytes {
			return fmt.Sprintf("%s is %d bytes, more than the limit of %d", quote(s), len(s), MaxStringBytes)
		}
		if c := utf8.RuneCountInString(s); c < n.minLength {
			return fmt.Sprintf("%s has %d characters, fewer than minLength %d", quote(s), c, n.minLength)
		} else if c > n.maxLength {
			return fmt.Sprintf("%s has %d characters, more than maxLength %d", quote(s), c, n.maxLength)
		}
		if n.pattern != nil && !n.pattern.MatchString(s) {
			return fmt.Sprintf("%s does not match the pattern %s", quote(s), quote(n.pattern.String()))
		}
	case TypeInteger:
		i, ok := v.(int64)
		if !ok {
			return mismatch(TypeInteger, v)
		}
		if n.hasMinimum && i < n.minimum {
			return fmt.Sprintf("%d is less than the minimum %d", i, n.minimum)
		}
		if n.hasMaximum && i > n.maximum {
			return fmt.Sprintf("%d is more than the maximum %d", i, n.maximum)
		}
	case TypeBoolean:
		if _, ok := v.(bool); !ok {
			return mismatch(TypeBoolean, v)
		}
	default:
		return fmt.Sprintf("%s is not a scalar type", n.typ)
	}
	if n.hasConst && !equal(n.constant, v) {
		return fmt.Sprintf("%s is not the required value %s", show(v), show(n.constant))
	}
	if n.enum != nil && !slices.ContainsFunc(n.enum, func(e any) bool { return equal(e, v) }) {
		return fmt.Sprintf("%s is not one of the allowed values %s", show(v), valueList(n.enum))
	}
	return ""
}

// equal is JSON equality on the value model: objects compare by members,
// arrays by order.
func equal(a, b any) bool {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, xv := range x {
			yv, ok := y[k]
			if !ok || !equal(xv, yv) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !equal(x[i], y[i]) {
				return false
			}
		}
		return true
	case string, int64, bool:
		return a == b
	}
	return false
}
