package parameters

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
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

// MaxExpressionSize bounds the final generated expression of the reserved
// variable: the CEL literal (Literal) of the effective parameters, with
// every escape and every dyn conversion. It is the expression size limit of
// the CEL parser in the pinned Kyverno: Kyverno 1.19.2 compiles each
// spec.variables[].expression string on its own with the cel-go v0.30.0
// parser defaults, and the parser refuses an expression of more than 100000
// code points ("expression code point size exceeds limit"). Literal writes
// only ASCII, so characters, code points and bytes are the same. The
// canonical JSON of effective parameters is at most MaxParameterBytes, but
// escapes and dyn conversions make the literal longer, so effective
// parameters inside that budget can give an expression that is too long.
// Parameters must satisfy both limits.
const MaxExpressionSize = 100000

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

// ErrExpressionTooLarge is wrapped by every ExpressionTooLargeError.
var ErrExpressionTooLarge = errors.New("CEL expression too large")

// ExpressionTooLargeError reports effective parameters whose rendered
// expression is more than MaxExpressionSize characters. It gives the
// location and the sizes only, never a parameter value or a part of one:
// the policy (check) name when the caller knows it, the reserved variable,
// the size of the complete rendered expression and the limit. Konstapel
// never truncates or partly renders the parameters.
type ExpressionTooLargeError struct {
	// Policy is the policy (check) name, or "" when it is not known.
	Policy string
	// Size is the number of characters of the complete rendered expression.
	Size int
	// Limit is MaxExpressionSize.
	Limit int
}

func (e *ExpressionTooLargeError) Error() string {
	at := ""
	if e.Policy != "" {
		at = fmt.Sprintf("policy %q: ", e.Policy)
	}
	return fmt.Sprintf("%s%v: the rendered expression of the spec.variables entry %q has %d characters, more than the limit of %d characters of the Kyverno CEL parser; Konstapel does not truncate parameters: supply smaller parameters",
		at, ErrExpressionTooLarge, ParamsVariable, e.Size, e.Limit)
}

func (e *ExpressionTooLargeError) Unwrap() error { return ErrExpressionTooLarge }

// AtPolicy returns err with the policy name when err is an
// ExpressionTooLargeError, so that every caller reports the same location
// in the same text; otherwise it returns nil.
func AtPolicy(err error, policy string) error {
	var e *ExpressionTooLargeError
	if !errors.As(err, &e) {
		return nil
	}
	located := *e
	located.Policy = policy
	return &located
}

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
//     point is a \u or \U escape. Invalid UTF-8 is an error that gives
//     the path and the byte offset of the first invalid sequence, not the
//     value.
//   - An integer is a decimal int literal, a boolean is true or false.
//
// Items and members are separated by ", " and a member name by ": ". The
// literal is the complete expression of the reserved variable
// (RenderPolicy), so its length is the size that Kyverno limits. It has at
// most MaxDepth levels and MaxExpressionSize characters; a longer literal is
// an ExpressionTooLargeError with the size of the complete literal. Literal
// keeps at most MaxExpressionSize characters in memory: after the limit it
// only counts. It refuses null, floating-point numbers and every other Go
// type.
func Literal(v any) (string, error) {
	w := literalWriter{}
	if err := w.render(v); err != nil {
		return "", err
	}
	return w.b.String(), nil
}

// CheckExpression returns the error of Literal for v without the literal:
// it measures the rendered expression and keeps none of it. The resolver,
// the profile status and profile generation use it, so they refuse exactly
// the parameters that RenderPolicy refuses.
func CheckExpression(v any) error {
	w := literalWriter{measure: true}
	return w.render(v)
}

// literalWriter writes a literal and counts its characters. It keeps the
// characters only while the count is at most MaxExpressionSize and measure
// is false; the count is always complete.
type literalWriter struct {
	b       strings.Builder
	n       int
	measure bool
}

func (w *literalWriter) render(v any) error {
	if err := w.value(v, "", 1); err != nil {
		return err
	}
	if w.n > MaxExpressionSize {
		return &ExpressionTooLargeError{Size: w.n, Limit: MaxExpressionSize}
	}
	return nil
}

func (w *literalWriter) keep() bool { return !w.measure && w.n <= MaxExpressionSize }

func (w *literalWriter) writeString(s string) {
	w.n += len(s)
	if w.keep() {
		w.b.WriteString(s)
	}
}

func (w *literalWriter) writeByte(c byte) {
	w.n++
	if w.keep() {
		w.b.WriteByte(c)
	}
}

// escape writes r as \uXXXX, or as \UXXXXXXXX above U+FFFF, in lower-case
// hexadecimal digits.
func (w *literalWriter) escape(r rune) {
	var buf [10]byte
	b, width := append(buf[:0], '\\', 'u'), 4
	if r > 0xffff {
		b, width = append(buf[:0], '\\', 'U'), 8
	}
	for i := width - 1; i >= 0; i-- {
		b = append(b, "0123456789abcdef"[(r>>(4*i))&0xf])
	}
	w.n += len(b)
	if w.keep() {
		w.b.Write(b)
	}
}

func (w *literalWriter) value(v any, path string, depth int) error {
	switch x := v.(type) {
	case map[string]any:
		if depth > MaxDepth {
			return single(SourceParameters, path, "cannot render: more than %d levels of objects and arrays", MaxDepth)
		}
		keys := sortedKeys(x)
		w.writeByte('{')
		for i, k := range keys {
			if i > 0 {
				w.writeString(", ")
			}
			if err := w.str(k, path, true); err != nil {
				return err
			}
			w.writeString(": dyn(")
			if err := w.value(x[k], pointer(path, k), depth+1); err != nil {
				return err
			}
			w.writeByte(')')
		}
		w.writeByte('}')
	case []any:
		if depth > MaxDepth {
			return single(SourceParameters, path, "cannot render: more than %d levels of objects and arrays", MaxDepth)
		}
		w.writeByte('[')
		for i, e := range x {
			if i > 0 {
				w.writeString(", ")
			}
			if err := w.value(e, pointer(path, strconv.Itoa(i)), depth+1); err != nil {
				return err
			}
		}
		w.writeByte(']')
	case string:
		return w.str(x, path, false)
	case int64:
		w.writeString(strconv.FormatInt(x, 10))
	case bool:
		w.writeString(strconv.FormatBool(x))
	default:
		return single(SourceParameters, path, "cannot render %s: %s has no such value", article(kind(v)), ContractV1)
	}
	return nil
}

// str writes s as a CEL string literal of printable ASCII. name is true for
// a member name; path is then the path of the object.
func (w *literalWriter) str(s, path string, name bool) error {
	if at := invalidUTF8(s); at >= 0 {
		if name {
			return single(SourceParameters, path, "cannot render a member name of the object: the name is not valid UTF-8 at byte offset %d (the name is not shown)", at)
		}
		return single(SourceParameters, path, "cannot render the string: it is not valid UTF-8 at byte offset %d (the value is not shown)", at)
	}
	w.writeByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			w.writeByte('\\')
			w.writeByte(byte(r))
		case r >= 0x20 && r < 0x7f:
			w.writeByte(byte(r))
		default:
			w.escape(r)
		}
	}
	w.writeByte('"')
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
// parameterized policy with the literal of the effective parameters. The
// literal is the complete new expression, so Literal measures exactly the
// string that Kyverno compiles; a literal of more than MaxExpressionSize
// characters is an ExpressionTooLargeError, and the policy is not changed. It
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
