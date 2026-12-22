package parameters

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Rendering of effective parameters into a policy (task 2.3): the
// single-object convention of ContractV1.
//
// A parameterized policy declares exactly one spec.variables entry named
// ParamsVariable. Its expression is a placeholder: RenderPolicy replaces it
// with the CEL literal (Literal) of the effective parameters, so policy
// expressions read them as variables.params. Nothing else in the policy
// changes. The literal is data: every string is a quoted CEL string literal,
// every member name a quoted map key, and the only call is the dyn type
// conversion, so no supplied value can become CEL source. Every policy that
// declares no parameter schema must not declare the reserved variable, so
// that a variable named params is always Konstapel's.
//
// This is the one renderer and the one literal encoder of the contract: the
// controller (targeting.Render), the legacy typed-parameter rendering, and
// the authoring tools use them, so a tested policy and a delivered policy
// get the same literal.

// ParamsVariable is the reserved spec.variables name that holds the
// effective parameters of a policy.
const ParamsVariable = "params"

// MaxLiteralBytes bounds a rendered CEL literal. It is the expression size
// limit of the CEL parser in the pinned Kyverno (the cel-go default of
// 100000 code points); Kyverno refuses a policy with a longer expression.
// Literal writes only ASCII, so bytes and code points are the same. The
// canonical JSON of effective parameters is at most MaxParameterBytes, but
// escapes and dyn conversions make the literal longer, so effective
// parameters near that limit can give a literal that is too long.
const MaxLiteralBytes = 100000

// Policy kind that the renderer supports.
const (
	PolicyAPIVersion = "policies.kyverno.io/v1"
	PolicyKind       = "ValidatingPolicy"
)

// typedAnnotations are the annotation of the removed typed parameters
// (targeting.AnnotationParameterTypes) and the annotation that records
// rendered parameters (targeting.AnnotationParameters). A policy under
// ContractV1 must not set them, so that it has one parameter mechanism only.
var typedAnnotations = []string{"compliance.erenius.io/parameter-types", "compliance.erenius.io/parameters"}

// ErrReservedVariable is wrapped by every error about the declaration of the
// reserved variable ParamsVariable.
var ErrReservedVariable = errors.New("reserved variable")

// ErrLiteralTooLarge is wrapped by a Literal error for a value whose literal
// is more than MaxLiteralBytes.
var ErrLiteralTooLarge = errors.New("CEL literal too large")

var literalTooLarge = fmt.Errorf("%w: the CEL literal of the parameters is more than %d characters, the limit of the pinned Kyverno CEL parser for one expression; supply smaller parameters", ErrLiteralTooLarge, MaxLiteralBytes)

// Literal returns the CEL literal of a value of the value model (see
// DecodeParameters):
//
//   - An object is a map literal with its members in the order of
//     Canonical. Each member value is wrapped in dyn(...), because the
//     members of an object have different types and Kyverno's CEL
//     environment refuses a map literal with values of different types.
//     The result has the CEL type map(string, dyn).
//   - An array is a list literal with its items in order and duplicates
//     kept. Items share one schema and so one CEL type; they are not
//     wrapped.
//   - A string is a double-quoted CEL string literal in ASCII: '"' and '\'
//     are escaped, printable ASCII is written as is, and every other code
//     point is a \u or \U escape. Invalid UTF-8 is an error.
//   - An integer is a decimal int literal, a boolean is true or false.
//
// Items and members are separated by ", " and a member name by ": ". The
// literal has at most MaxDepth levels and MaxLiteralBytes bytes; Literal
// stops with an error as soon as one limit is passed. It refuses null,
// floating-point numbers and every other Go type.
func Literal(v any) (string, error) {
	w := literalWriter{}
	if err := w.value(v, "", 1); err != nil {
		return "", err
	}
	if w.b.Len() > MaxLiteralBytes {
		return "", literalTooLarge
	}
	return w.b.String(), nil
}

type literalWriter struct {
	b strings.Builder
}

func (w *literalWriter) full() bool { return w.b.Len() > MaxLiteralBytes }

func (w *literalWriter) value(v any, path string, depth int) error {
	if w.full() {
		return literalTooLarge
	}
	switch x := v.(type) {
	case map[string]any:
		if depth > MaxDepth {
			return single(SourceParameters, path, "cannot render: more than %d levels of objects and arrays", MaxDepth)
		}
		keys := sortedKeys(x)
		w.b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				w.b.WriteString(", ")
			}
			if err := w.str(k, path); err != nil {
				return err
			}
			w.b.WriteString(": dyn(")
			if err := w.value(x[k], pointer(path, k), depth+1); err != nil {
				return err
			}
			w.b.WriteByte(')')
		}
		w.b.WriteByte('}')
	case []any:
		if depth > MaxDepth {
			return single(SourceParameters, path, "cannot render: more than %d levels of objects and arrays", MaxDepth)
		}
		w.b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				w.b.WriteString(", ")
			}
			if err := w.value(e, pointer(path, strconv.Itoa(i)), depth+1); err != nil {
				return err
			}
		}
		w.b.WriteByte(']')
	case string:
		return w.str(x, path)
	case int64:
		w.b.WriteString(strconv.FormatInt(x, 10))
	case bool:
		w.b.WriteString(strconv.FormatBool(x))
	default:
		return single(SourceParameters, path, "cannot render %s: %s has no such value", article(kind(v)), ContractV1)
	}
	if w.full() {
		return literalTooLarge
	}
	return nil
}

// str writes s as a CEL string literal of printable ASCII.
func (w *literalWriter) str(s, path string) error {
	if !utf8.ValidString(s) {
		return single(SourceParameters, path, "cannot render %s: it is not valid UTF-8", quote(s))
	}
	w.b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			w.b.WriteByte('\\')
			w.b.WriteRune(r)
		case r >= 0x20 && r < 0x7f:
			w.b.WriteRune(r)
		case r <= 0xffff:
			fmt.Fprintf(&w.b, `\u%04x`, r)
		default:
			fmt.Fprintf(&w.b, `\U%08x`, r)
		}
		if w.full() {
			return literalTooLarge
		}
	}
	w.b.WriteByte('"')
	return nil
}

// CheckPolicy checks that a policy document is a kind that the renderer
// supports and that it declares the reserved variable correctly:
//
//   - The document is a policies.kyverno.io/v1 ValidatingPolicy.
//   - It does not set the typed-parameter annotations of format v1 content.
//   - spec.variables, when present, is a list of objects, each with a
//     string name.
//   - parameterized (the policy declares a parameter schema): exactly one
//     entry is named ParamsVariable, and it has only a name and a string
//     expression.
//   - Not parameterized: no entry is named ParamsVariable.
//
// It does not change the policy.
func CheckPolicy(policy map[string]any, parameterized bool) error {
	_, err := paramsEntry(policy, parameterized)
	return err
}

// RenderPolicy replaces the expression of the reserved variable of a
// parameterized policy with the literal of the effective parameters. It
// changes policy in place and nothing else in it: the caller passes a copy.
// effective must be the effective parameters (Schema.Effective) of the
// policy's schema; RenderPolicy does not apply defaults or validate. A policy
// that CheckPolicy refuses is an error.
func RenderPolicy(policy map[string]any, effective map[string]any) error {
	entry, err := paramsEntry(policy, true)
	if err != nil {
		return err
	}
	if effective == nil {
		effective = map[string]any{}
	}
	lit, err := Literal(effective)
	if err != nil {
		return err
	}
	entry["expression"] = lit
	return nil
}

// paramsEntry checks the policy (see CheckPolicy) and returns the reserved
// variable entry of a parameterized policy.
func paramsEntry(policy map[string]any, parameterized bool) (map[string]any, error) {
	if policy["apiVersion"] != PolicyAPIVersion || policy["kind"] != PolicyKind {
		return nil, fmt.Errorf("only %s %s supports %s parameters, not %v %v", PolicyAPIVersion, PolicyKind, ContractV1, policy["apiVersion"], policy["kind"])
	}
	if meta, _ := policy["metadata"].(map[string]any); meta != nil {
		annotations, _ := meta["annotations"].(map[string]any)
		for _, a := range typedAnnotations {
			if _, ok := annotations[a]; ok {
				return nil, fmt.Errorf("%w: the policy sets the annotation %s of typed parameters; under %s the parameters are only the variable %s", ErrReservedVariable, a, ContractV1, ParamsVariable)
			}
		}
	}
	spec, ok := policy["spec"].(map[string]any)
	if !ok {
		return nil, errors.New("the policy has no spec object")
	}
	var variables []any
	if raw, present := spec["variables"]; present {
		if variables, ok = raw.([]any); !ok {
			return nil, errors.New("spec.variables must be a list")
		}
	}
	var entry map[string]any
	n := 0
	for i, v := range variables {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("spec.variables[%d] must be an object", i)
		}
		name, ok := m["name"].(string)
		if !ok {
			return nil, fmt.Errorf("spec.variables[%d] must have a string name", i)
		}
		if name != ParamsVariable {
			continue
		}
		n++
		if !parameterized {
			return nil, fmt.Errorf("%w: spec.variables[%d] is named %q, which is reserved for parameters, but the policy declares no parameter schema: rename the variable, or declare a schema", ErrReservedVariable, i, ParamsVariable)
		}
		if n > 1 {
			return nil, fmt.Errorf("%w: spec.variables[%d] repeats the variable %q; declare it exactly one time", ErrReservedVariable, i, ParamsVariable)
		}
		if _, ok := m["expression"].(string); !ok {
			return nil, fmt.Errorf("%w: spec.variables[%d] (%q) must have a string expression; write the placeholder \"{}\"", ErrReservedVariable, i, ParamsVariable)
		}
		for k := range m {
			if k != "name" && k != "expression" {
				return nil, fmt.Errorf("%w: spec.variables[%d] (%q) must have only a name and an expression, not %q", ErrReservedVariable, i, ParamsVariable, k)
			}
		}
		entry = m
	}
	if parameterized && entry == nil {
		return nil, fmt.Errorf("%w: the policy declares a parameter schema but no spec.variables entry named %q; add the entry {name: %s, expression: \"{}\"} and read the parameters from variables.%s", ErrReservedVariable, ParamsVariable, ParamsVariable, ParamsVariable)
	}
	return entry, nil
}
