package parameters

import "fmt"

// Defaults of ContractV1 (task 2.2).
//
// A default fills only a property that is missing from an object that is
// present. Konstapel never creates an absent object from the defaults of its
// properties: the object needs a default of its own. A default object or
// array is copied, and Konstapel then applies the defaults of the properties
// inside it, in arrays included. A present value is never replaced or merged:
// an explicit false, 0, "", [] or {} stays as supplied ({} still receives the
// defaults of its missing properties). An array is never extended. A
// default applies only to an object property, so the root schema and an items
// schema cannot declare one.
//
// CompileSchema checks each default once: Konstapel applies the defaults
// inside it, validates the result against the schema of the default and
// limits its canonical encoding to MaxParameterBytes. Effective then applies
// the defaults to a parameter value, validates the result, and limits its
// canonical encoding to MaxParameterBytes. Neither changes its input or the
// schema, and a result shares no object or array with them.

// defState records the check of a node's default by CompileSchema.
const (
	defUnchecked = iota
	defValid
	defInvalid
)

// budget limits the bytes that inserted defaults add to a value. The
// canonical encoding of each inserted default is part of the encoding of the
// result, so a sum above the limit proves that the result is too large. The
// check stops before a large result is built.
type budget struct {
	used    int
	over    bool
	invalid bool // an inserted default is invalid; CompileSchema reported it
}

func (b *budget) charge(n int) bool {
	b.used += n
	if b.used > MaxParameterBytes {
		b.over = true
	}
	return !b.over
}

// fill returns a deep copy of v with the defaults of n applied. With a nil
// budget, it charges nothing: the caller already charged the inserted default.
// A value of the wrong type is copied as it is; validation reports it.
func (n *node) fill(v any, b *budget) any {
	switch n.typ {
	case TypeObject:
		m, ok := v.(map[string]any)
		if !ok {
			return clone(v)
		}
		out := make(map[string]any, len(m))
		for _, k := range sortedKeys(m) {
			if p := n.properties[k]; p != nil {
				out[k] = p.fill(m[k], b)
			} else {
				out[k] = clone(m[k])
			}
			if b != nil && b.over {
				return out
			}
		}
		for _, k := range n.names {
			p := n.properties[k]
			if _, ok := m[k]; ok || !p.hasDefault {
				continue
			}
			if b != nil {
				if p.defState != defValid {
					b.invalid = true
					continue
				}
				if !b.charge(p.defSize) {
					return out
				}
			}
			out[k] = p.fill(p.def, nil)
		}
		return out
	case TypeArray:
		a, ok := v.([]any)
		if !ok {
			return clone(v)
		}
		out := make([]any, len(a))
		for i, e := range a {
			out[i] = n.items.fill(e, b)
			if b != nil && b.over {
				return out
			}
		}
		return out
	}
	return clone(v)
}

// clone deep-copies the objects and arrays of a value. Other values are
// immutable or outside the value model, and are returned as they are.
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = clone(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = clone(e)
		}
		return out
	}
	return v
}

// defaultChecker checks every default of a compiled schema once. A node that
// a $ref site copied with the annotations of its definition has the same
// default location; it shares the result.
type defaultChecker struct {
	errs    *issues
	visited map[*node]bool
	byLoc   map[string]*node
}

// visit checks the defaults below n first, so that the default of n can
// insert them.
func (d *defaultChecker) visit(n *node) {
	if n == nil || d.visited[n] {
		return
	}
	d.visited[n] = true
	for _, k := range n.names {
		d.visit(n.properties[k])
	}
	d.visit(n.items)
	if !n.hasDefault {
		return
	}
	if prev := d.byLoc[n.defLoc]; prev != nil {
		n.defState, n.defSize = prev.defState, prev.defSize
		return
	}
	d.byLoc[n.defLoc] = n
	n.defState = defInvalid
	b := &budget{}
	eff := n.fill(n.def, b)
	switch {
	case b.over:
		d.errs.add(n.defLoc, "%s", defaultTooLarge)
		return
	case b.invalid:
		return // the invalid inner default is reported at its own location
	}
	before := len(d.errs.list)
	n.check(eff, n.defLoc, d.errs)
	if len(d.errs.list) != before || d.errs.omitted {
		return
	}
	enc, err := Canonical(eff)
	if err != nil {
		d.errs.add(n.defLoc, "%s", err.(*Error).Issues[0].Message)
		return
	}
	if len(enc) > MaxParameterBytes {
		d.errs.add(n.defLoc, "%s", defaultTooLarge)
		return
	}
	n.defState, n.defSize = defValid, len(enc)
}

var (
	defaultTooLarge   = fmt.Sprintf("with the defaults inside it, the default is more than %d bytes in canonical JSON; effective parameters have the same limit", MaxParameterBytes)
	effectiveTooLarge = fmt.Sprintf("with their defaults, the effective parameters are more than %d bytes in canonical JSON", MaxParameterBytes)
)

// Effective applies the defaults of the schema to params, validates the
// result and returns it with its canonical encoding (see Canonical). params
// uses the value model of DecodeParameters; a nil map is an empty object.
// Effective does not change params, and the result shares no object or array
// with params or with the schema. It is idempotent: the effective value of an
// effective value is the same value. It refuses a result whose canonical
// encoding is more than MaxParameterBytes.
func (s *Schema) Effective(params map[string]any) (map[string]any, []byte, error) {
	var in any = params
	if params == nil {
		in = map[string]any{}
	}
	b := &budget{}
	eff := s.root.fill(in, b).(map[string]any)
	if b.over {
		return nil, nil, single(SourceParameters, "", "%s", effectiveTooLarge)
	}
	if err := s.Validate(eff); err != nil {
		return nil, nil, err
	}
	enc, err := Canonical(eff)
	if err != nil {
		return nil, nil, err
	}
	if len(enc) > MaxParameterBytes {
		return nil, nil, single(SourceParameters, "", "%s", effectiveTooLarge)
	}
	return eff, enc, nil
}

// EffectiveJSON decodes raw with DecodeParameters and returns its effective
// value and canonical encoding.
func (s *Schema) EffectiveJSON(raw []byte) (map[string]any, []byte, error) {
	m, err := DecodeParameters(raw)
	if err != nil {
		return nil, nil, err
	}
	return s.Effective(m)
}
