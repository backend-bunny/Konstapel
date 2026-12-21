package parameters

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// Type is a JSON type that ContractV1 supports.
type Type string

const (
	TypeObject  Type = "object"
	TypeArray   Type = "array"
	TypeString  Type = "string"
	TypeInteger Type = "integer"
	TypeBoolean Type = "boolean"
)

// Schema is a compiled parameter schema of ContractV1. It is immutable and
// safe for concurrent use. Every $ref is already expanded: a reference site
// shares the compiled node of its definition.
type Schema struct {
	root  *node
	nodes int // schema nodes after expansion
}

// node is one compiled schema. Only the fields of its type are set.
type node struct {
	typ         Type
	title       string
	description string
	examples    []any
	// def is the declared default, at defLoc in the schema document.
	// CompileSchema checks it: defSize is the length of the canonical
	// encoding of the default with the defaults inside it applied.
	def        any
	hasDefault bool
	defLoc     string
	defState   int
	defSize    int

	// object
	properties map[string]*node
	names      []string // sorted property names
	required   []string // sorted

	// array
	items       *node
	minItems    int
	maxItems    int
	uniqueItems bool

	// string; lengths count Unicode code points
	minLength int
	maxLength int
	pattern   *regexp.Regexp

	// integer
	minimum, maximum       int64
	hasMinimum, hasMaximum bool

	// string, integer and boolean
	enum     []any
	constant any
	hasConst bool
}

// keyword sets of ContractV1. A keyword outside them is refused.
var (
	annotationKeywords = []string{"default", "description", "examples", "title"}
	commonKeywords     = append([]string{"type"}, annotationKeywords...)
	rootKeywords       = []string{"$defs", "$schema"}
	typeKeywords       = map[Type][]string{
		TypeObject:  {"additionalProperties", "properties", "required"},
		TypeArray:   {"items", "maxItems", "minItems", "uniqueItems"},
		TypeString:  {"const", "enum", "maxLength", "minLength", "pattern"},
		TypeInteger: {"const", "enum", "maximum", "minimum"},
		TypeBoolean: {"const", "enum"},
	}
	typeOrder = []Type{TypeObject, TypeArray, TypeString, TypeInteger, TypeBoolean}
)

// defName is the form of a $defs name. It needs no JSON Pointer or URI
// escape in a reference.
var defName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

const defsPrefix = "#/$defs/"

// CompileSchema strictly decodes and compiles a parameter schema of
// ContractV1. The schema must be a self-contained JSON Schema 2020-12 document
// that uses only the supported subset (see docs/policy-bundles.md,
// "Parameter contract v1"), with an object at the root. It refuses, with the
// location of each problem: every keyword outside the subset, a type outside
// object, array, string, integer and boolean, an open object, a reference
// that is not "#/$defs/<name>", a recursive reference, a constraint that
// widens a hard limit or that no value can satisfy, a pattern that is not
// bounded RE2 syntax, and a document or an expansion that exceeds the hard
// limits. It never loads anything outside the document.
func CompileSchema(raw []byte) (*Schema, error) {
	v, err := decode(raw, SourceSchema, MaxSchemaBytes, maxSchemaDocumentDepth)
	if err != nil {
		return nil, err
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, single(SourceSchema, "", "a parameter schema must be a JSON object, not %s", article(kind(v)))
	}
	c := &compiler{
		errs:     issues{source: SourceSchema},
		defsRaw:  map[string]any{},
		defs:     map[string]*node{},
		state:    map[string]int{},
		patterns: map[string]*regexp.Regexp{},
	}
	if s, ok := doc["$schema"]; ok && s != Dialect {
		c.errs.add("/$schema", "$schema must be %q", Dialect)
	}
	if d, ok := doc["$defs"]; ok {
		dm, ok := d.(map[string]any)
		if !ok {
			c.errs.add("/$defs", "$defs must be an object of named schemas")
		}
		for _, name := range sortedKeys(dm) {
			if len(name) > MaxDefinitionName || !defName.MatchString(name) {
				c.errs.add(pointer("/$defs", name), "definition name %s must match %s and have at most %d bytes", quote(name), defName, MaxDefinitionName)
				continue
			}
			c.defsRaw[name] = dm[name]
		}
	}
	root := c.compile(doc, "", true)
	if root != nil && root.typ != TypeObject {
		c.errs.add("", "the root schema must declare type object, not %s", root.typ)
	}
	if _, ok := doc["default"]; ok {
		c.errs.add("/default", "the root schema cannot declare a default: a default applies only to a missing property")
	}
	// Definitions that nothing references are checked as well.
	for _, name := range sortedKeys(c.defsRaw) {
		c.definition(name)
	}
	if err := c.errs.err(); err != nil {
		return nil, err
	}
	s := &Schema{root: root}
	w := walker{errs: issues{source: SourceSchema}}
	w.walk(root, "", 0, false)
	if err := w.errs.err(); err != nil {
		return nil, err
	}
	s.nodes = w.count
	// Check every default, those of unreferenced definitions included.
	d := defaultChecker{errs: &issues{source: SourceSchema}, visited: map[*node]bool{}, byLoc: map[string]*node{}}
	d.visit(root)
	for _, name := range sortedKeys(c.defsRaw) {
		d.visit(c.defs[name])
	}
	if err := d.errs.err(); err != nil {
		return nil, err
	}
	return s, nil
}

type compiler struct {
	errs     issues
	defsRaw  map[string]any
	defs     map[string]*node
	state    map[string]int // 1 compiling, 2 compiled
	stack    []string       // definitions being compiled, outermost first
	patterns map[string]*regexp.Regexp
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// definition compiles a $defs entry once; it is nil after an error.
func (c *compiler) definition(name string) *node {
	switch c.state[name] {
	case 2:
		return c.defs[name]
	case 1:
		i := slices.Index(c.stack, name)
		chain := make([]string, 0, len(c.stack)-i+1)
		for _, n := range c.stack[i:] {
			chain = append(chain, defsPrefix+n)
		}
		chain = append(chain, defsPrefix+name)
		c.errs.add(pointer("/$defs", c.stack[len(c.stack)-1]), "recursive reference %s; %s refuses recursive schemas", strings.Join(chain, " -> "), ContractV1)
		return nil
	}
	c.state[name] = 1
	c.stack = append(c.stack, name)
	loc := pointer("/$defs", name)
	var n *node
	if m, ok := c.defsRaw[name].(map[string]any); ok {
		n = c.compile(m, loc, false)
	} else {
		c.errs.add(loc, "a definition must be a schema object; boolean schemas are not supported")
	}
	c.stack = c.stack[:len(c.stack)-1]
	c.state[name] = 2
	c.defs[name] = n
	return n
}

// reference resolves a $ref value at loc.
func (c *compiler) reference(v any, loc string) *node {
	ref, ok := v.(string)
	switch {
	case !ok:
		c.errs.add(loc, "$ref must be a string")
		return nil
	case !strings.HasPrefix(ref, "#"):
		c.errs.add(loc, "remote reference %s is not allowed; copy the schema into $defs and use \"#/$defs/<name>\"", quote(ref))
		return nil
	case !strings.HasPrefix(ref, defsPrefix) || !defName.MatchString(ref[len(defsPrefix):]):
		c.errs.add(loc, "reference %s is not supported; use \"#/$defs/<name>\"", quote(ref))
		return nil
	}
	name := ref[len(defsPrefix):]
	if _, ok := c.defsRaw[name]; !ok {
		c.errs.add(loc, "reference %s names no definition in $defs", quote(ref))
		return nil
	}
	return c.definition(name)
}

// compile compiles the schema object m at loc. It returns nil after an
// error that leaves no usable node.
func (c *compiler) compile(m map[string]any, loc string, root bool) *node {
	if ref, ok := m["$ref"]; ok {
		return c.referenceSite(m, ref, loc, root)
	}
	tv, ok := m["type"]
	if !ok {
		c.errs.add(loc, "type is required; use one of %s, or a $ref", typeList())
		return nil
	}
	t, ok := c.typeOf(tv, loc)
	if !ok {
		return nil
	}
	allowed := slices.Concat(commonKeywords, typeKeywords[t])
	if root {
		allowed = append(allowed, rootKeywords...)
	}
	for _, k := range sortedKeys(m) {
		if !slices.Contains(allowed, k) {
			c.unsupported(k, t, loc, root)
		}
	}
	n := &node{typ: t}
	c.annotations(n, m, loc)
	switch t {
	case TypeObject:
		c.object(n, m, loc)
	case TypeArray:
		c.array(n, m, loc)
	case TypeString:
		c.stringNode(n, m, loc)
	case TypeInteger:
		c.integerNode(n, m, loc)
	}
	if t != TypeObject && t != TypeArray {
		c.values(n, m, loc)
	}
	return n
}

func typeList() string {
	s := make([]string, len(typeOrder))
	for i, t := range typeOrder {
		s[i] = string(t)
	}
	return strings.Join(s, ", ")
}

func (c *compiler) typeOf(v any, loc string) (Type, bool) {
	at := pointer(loc, "type")
	s, ok := v.(string)
	if !ok {
		if _, list := v.([]any); list {
			c.errs.add(at, "type must be one type name, not a list; %s has no null and no union types", ContractV1)
		} else {
			c.errs.add(at, "type must be a string")
		}
		return "", false
	}
	t := Type(s)
	switch {
	case slices.Contains(typeOrder, t):
		return t, true
	case s == "number":
		c.errs.add(at, "type \"number\" is not supported; use \"integer\": %s has no floating-point numbers", ContractV1)
	case s == "null":
		c.errs.add(at, "type \"null\" is not supported; %s has no null values", ContractV1)
	default:
		c.errs.add(at, "type %s is not supported; use one of %s", quote(s), typeList())
	}
	return "", false
}

// unsupported reports keyword k on a node of type t.
func (c *compiler) unsupported(k string, t Type, loc string, root bool) {
	at := pointer(loc, k)
	switch {
	case !root && slices.Contains(rootKeywords, k):
		c.errs.add(at, "%s is allowed only at the root of the schema", k)
		return
	}
	for _, other := range typeOrder {
		if slices.Contains(typeKeywords[other], k) {
			c.errs.add(at, "keyword %s does not apply to type %s; keywords for type %s are %s", quote(k), t, t, keywordList(t, root))
			return
		}
	}
	c.errs.add(at, "keyword %s is not supported by %s; keywords for type %s are %s", quote(k), ContractV1, t, keywordList(t, root))
}

func keywordList(t Type, root bool) string {
	ks := slices.Concat(commonKeywords, typeKeywords[t])
	if root {
		ks = append(ks, rootKeywords...)
	}
	slices.Sort(ks)
	return strings.Join(ks, ", ")
}

// referenceSite compiles {"$ref": ...} with optional annotations. The site
// shares the definition's node, or a copy of it with the site's annotations.
func (c *compiler) referenceSite(m map[string]any, ref any, loc string, root bool) *node {
	if root {
		c.errs.add(pointer(loc, "$ref"), "the root schema must declare type object; it cannot be a $ref")
		return nil
	}
	bad := false
	for _, k := range sortedKeys(m) {
		if k != "$ref" && !slices.Contains(annotationKeywords, k) {
			c.errs.add(pointer(loc, k), "keyword %s is not allowed beside $ref; only %s are, so put constraints in the definition", quote(k), strings.Join(annotationKeywords, ", "))
			bad = true
		}
	}
	target := c.reference(ref, pointer(loc, "$ref"))
	if target == nil || bad {
		return nil
	}
	if len(m) == 1 {
		return target
	}
	n := *target
	c.annotations(&n, m, loc)
	if _, ok := m["default"]; ok && target.hasDefault {
		c.errs.add(pointer(loc, "default"), "default is declared both here and in the definition %s; declare it once", quote(ref.(string)))
	}
	return &n
}

// annotations reads title, description, examples and default. Examples are
// not checked against the schema; CompileSchema checks defaults after the
// expansion.
func (c *compiler) annotations(n *node, m map[string]any, loc string) {
	for _, k := range []string{"title", "description"} {
		if v, ok := m[k]; ok {
			s, ok := v.(string)
			if !ok {
				c.errs.add(pointer(loc, k), "%s must be a string", k)
			}
			if k == "title" {
				n.title = s
			} else {
				n.description = s
			}
		}
	}
	if v, ok := m["examples"]; ok {
		a, ok := v.([]any)
		if !ok {
			c.errs.add(pointer(loc, "examples"), "examples must be an array of values")
		}
		n.examples = a
	}
	if v, ok := m["default"]; ok {
		n.def, n.hasDefault, n.defLoc = v, true, pointer(loc, "default")
	}
}

func (c *compiler) object(n *node, m map[string]any, loc string) {
	if v, ok := m["additionalProperties"]; !ok {
		c.errs.add(loc, "an object schema must declare \"additionalProperties\": false; objects are closed in %s", ContractV1)
	} else if v != false {
		c.errs.add(pointer(loc, "additionalProperties"), "additionalProperties must be false; objects are closed in %s, so declare every property", ContractV1)
	}
	pv, ok := m["properties"]
	if !ok {
		c.errs.add(loc, "an object schema must declare properties")
	}
	props, ok := pv.(map[string]any)
	if pv != nil && !ok {
		c.errs.add(pointer(loc, "properties"), "properties must be an object of property schemas")
	}
	n.properties = map[string]*node{}
	for _, name := range sortedKeys(props) {
		at := pointer(pointer(loc, "properties"), name)
		if name == "" {
			c.errs.add(at, "a property name must not be empty")
			continue
		}
		sm, ok := props[name].(map[string]any)
		if !ok {
			c.errs.add(at, "a property must be a schema object; boolean schemas are not supported")
			continue
		}
		n.properties[name] = c.compile(sm, at, false)
		n.names = append(n.names, name)
	}
	if rv, ok := m["required"]; ok {
		at := pointer(loc, "required")
		list, ok := rv.([]any)
		if !ok {
			c.errs.add(at, "required must be an array of property names")
		}
		for i, e := range list {
			s, ok := e.(string)
			switch {
			case !ok:
				c.errs.add(pointer(at, fmt.Sprint(i)), "a required name must be a string")
			case slices.Contains(n.required, s):
				c.errs.add(pointer(at, fmt.Sprint(i)), "required lists %s more than once", quote(s))
			case props[s] == nil:
				c.errs.add(pointer(at, fmt.Sprint(i)), "required names %s, which properties does not declare", quote(s))
			default:
				n.required = append(n.required, s)
			}
		}
		slices.Sort(n.required)
	}
}

func (c *compiler) array(n *node, m map[string]any, loc string) {
	iv, ok := m["items"]
	if !ok {
		c.errs.add(loc, "an array schema must declare items: arrays are homogeneous in %s", ContractV1)
	} else if im, ok := iv.(map[string]any); !ok {
		c.errs.add(pointer(loc, "items"), "items must be one schema object; tuple and boolean schemas are not supported")
	} else {
		n.items = c.compile(im, pointer(loc, "items"), false)
	}
	n.minItems = int(c.bound(m, "minItems", loc, 0, MaxItems, 0))
	n.maxItems = int(c.bound(m, "maxItems", loc, 0, MaxItems, MaxItems))
	if n.minItems > n.maxItems {
		c.errs.add(pointer(loc, "minItems"), "minItems %d is more than maxItems %d; no array can match", n.minItems, n.maxItems)
	}
	if v, ok := m["uniqueItems"]; ok {
		b, ok := v.(bool)
		if !ok {
			c.errs.add(pointer(loc, "uniqueItems"), "uniqueItems must be a boolean")
		}
		n.uniqueItems = b
	}
}

func (c *compiler) stringNode(n *node, m map[string]any, loc string) {
	n.minLength = int(c.bound(m, "minLength", loc, 0, MaxStringBytes, 0))
	n.maxLength = int(c.bound(m, "maxLength", loc, 0, MaxStringBytes, MaxStringBytes))
	if n.minLength > n.maxLength {
		c.errs.add(pointer(loc, "minLength"), "minLength %d is more than maxLength %d; no string can match", n.minLength, n.maxLength)
	}
	if v, ok := m["pattern"]; ok {
		at := pointer(loc, "pattern")
		p, ok := v.(string)
		if !ok {
			c.errs.add(at, "pattern must be a string")
			return
		}
		re, msg := c.compilePattern(p)
		if msg != "" {
			c.errs.add(at, "%s", msg)
		}
		n.pattern = re
	}
}

func (c *compiler) compilePattern(p string) (*regexp.Regexp, string) {
	if re, ok := c.patterns[p]; ok {
		return re, ""
	}
	if len(p) > MaxPatternBytes {
		return nil, fmt.Sprintf("the pattern is %d bytes, more than the limit of %d", len(p), MaxPatternBytes)
	}
	parsed, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil, fmt.Sprintf("the pattern is not valid Go RE2 syntax (lookaround and backreferences are not supported): %v", err)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, fmt.Sprintf("the pattern is not valid Go RE2 syntax: %v", err)
	}
	if len(prog.Inst) > MaxPatternInstructions {
		return nil, fmt.Sprintf("the pattern compiles to %d RE2 instructions, more than the limit of %d; simplify it or lower its repetition counts", len(prog.Inst), MaxPatternInstructions)
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, fmt.Sprintf("the pattern is not valid Go RE2 syntax: %v", err)
	}
	c.patterns[p] = re
	return re, ""
}

func (c *compiler) integerNode(n *node, m map[string]any, loc string) {
	for _, k := range []string{"minimum", "maximum"} {
		v, ok := m[k]
		if !ok {
			continue
		}
		i, ok := v.(int64)
		if !ok {
			c.errs.add(pointer(loc, k), "%s must be an integer", k)
			continue
		}
		if k == "minimum" {
			n.minimum, n.hasMinimum = i, true
		} else {
			n.maximum, n.hasMaximum = i, true
		}
	}
	if n.hasMinimum && n.hasMaximum && n.minimum > n.maximum {
		c.errs.add(pointer(loc, "minimum"), "minimum %d is more than maximum %d; no integer can match", n.minimum, n.maximum)
	}
}

// bound reads an optional non-negative integer keyword in [0, limit].
func (c *compiler) bound(m map[string]any, k, loc string, lo, limit, absent int64) int64 {
	v, ok := m[k]
	if !ok {
		return absent
	}
	at := pointer(loc, k)
	i, ok := v.(int64)
	switch {
	case !ok:
		c.errs.add(at, "%s must be an integer", k)
	case i < lo:
		c.errs.add(at, "%s must not be negative", k)
	case i > limit:
		c.errs.add(at, "%s %d is more than the limit of %d in %s; a schema can only narrow a limit", k, i, limit, ContractV1)
	default:
		return i
	}
	return absent
}

// values reads enum and const of a scalar node and checks each value
// against the node's other constraints, so that every listed value can match.
func (c *compiler) values(n *node, m map[string]any, loc string) {
	ev, hasEnum := m["enum"]
	cv, hasConst := m["const"]
	if hasEnum && hasConst {
		c.errs.add(loc, "declare either enum or const, not both")
		return
	}
	if hasConst {
		if msg := n.scalarProblem(cv); msg != "" {
			c.errs.add(pointer(loc, "const"), "%s", msg)
			return
		}
		n.constant, n.hasConst = cv, true
		return
	}
	if !hasEnum {
		return
	}
	at := pointer(loc, "enum")
	list, ok := ev.([]any)
	if !ok || len(list) == 0 {
		c.errs.add(at, "enum must be an array with at least one value")
		return
	}
	for i, e := range list {
		if msg := n.scalarProblem(e); msg != "" {
			c.errs.add(pointer(at, fmt.Sprint(i)), "%s", msg)
			continue
		}
		if slices.ContainsFunc(list[:i], func(p any) bool { return equal(p, e) }) {
			c.errs.add(pointer(at, fmt.Sprint(i)), "enum lists %s more than once", show(e))
		}
	}
	n.enum = list
}

// walker checks the expanded schema: the node budget, the value depth and
// that no items schema declares a default.
type walker struct {
	errs  issues
	count int
	stop  bool
}

// walk visits n at the expanded location path; depth is the value nesting
// of n's parent (0 for the root). item is true for an items schema.
func (w *walker) walk(n *node, path string, depth int, item bool) {
	if w.stop {
		return
	}
	w.count++
	if w.count > MaxSchemaNodes {
		w.errs.add("", "the schema has more than %d nodes after $ref expansion; use fewer or smaller references", MaxSchemaNodes)
		w.stop = true
		return
	}
	if item && n.hasDefault {
		w.errs.add(path, "an items schema cannot declare a default (declared at %s): a default applies only to a missing property, and an array item is never missing", n.defLoc)
	}
	switch n.typ {
	case TypeObject, TypeArray:
		depth++
		if depth > MaxDepth {
			w.errs.add(path, "a value here has nesting depth %d, more than the limit of %d ($ref expansion included)", depth, MaxDepth)
			return
		}
	}
	for _, name := range n.names {
		w.walk(n.properties[name], pointer(pointer(path, "properties"), name), depth, false)
	}
	if n.items != nil {
		w.walk(n.items, pointer(path, "items"), depth, true)
	}
}
