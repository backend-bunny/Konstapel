package targeting

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Typed profile parameters (expand-workload-policy-bundles 3.1).
//
// Delivery renders a profile parameter only when the verified source policy
// declares it with a type this controller implements. The declaration is the
// source annotation AnnotationParameterTypes, a JSON object that maps each
// parameter name to its type, for example
//
//	compliance.erenius.io/parameter-types: '{"allowedRegistries":"RegistryAuthorities"}'
//
// Every declared parameter is required. The source must have exactly one
// spec.variables entry with the parameter's name; Render replaces that
// variable's expression with a CEL literal built from the validated,
// canonical value. Profile strings are data: they are validated against a
// closed grammar and then encoded as CEL string literals, so they can never
// become CEL source. Parameters of any other source policy stay rejected,
// never dropped.
//
// The canonical value is also recorded on the rendered policy
// (AnnotationParameters) and in the contribution (Contribution.Parameters),
// so drift verification and frozen replay render exactly the value that was
// delivered. Revision identity is unchanged: ConfigurationDigest already
// covers the profile's parameters, and EnforcementRevision covers it and the
// profile generation.

// ParameterType is a typed parameter kind that delivery renders.
type ParameterType string

// ParameterRegistryAuthorities is a nonempty list of registry authorities:
// a lowercase DNS host name with an optional port, as the pinned image
// reference parser (go-containerregistry pkg/name, used by the Kyverno image
// CEL library) reports it from parseImageReference(image).registry(). See
// CanonicalRegistryAuthority. It renders as a CEL list(string) of canonical
// authorities, sorted and without duplicates.
const ParameterRegistryAuthorities ParameterType = "RegistryAuthorities"

// TypedParameter is one parameter a source policy declares.
type TypedParameter struct {
	Name string        `json:"name"`
	Type ParameterType `json:"type"`
}

// Bounds of typed parameters.
const (
	// MaxRegistryAuthorities bounds one RegistryAuthorities list.
	MaxRegistryAuthorities = 64
	// MaxRegistryAuthorityLength bounds one authority: a 253-character
	// host name, a colon and a five-digit port.
	MaxRegistryAuthorityLength = 259
	// maxHostLength is the DNS limit on a host name.
	maxHostLength = 253
	// MaxTypedParameters bounds the parameters one source declares.
	MaxTypedParameters = 8
	// MaxTypedParameterBytes bounds the profile JSON of one policy's
	// typed parameters before it is decoded.
	MaxTypedParameterBytes = 64 << 10
	// MaxParameterTypesBytes bounds the declaration annotation.
	maxParameterTypesBytes = 4 << 10
)

var (
	// parameterNamePattern is a CEL identifier that is also a JSON property
	// name an administrator can write: it names the profile parameter and
	// the rendered variable.
	parameterNamePattern = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,62}$`)

	// registryLabel is one lowercase DNS label.
	registryLabel = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	// registryPort is a decimal port from 1 to 65535 without a leading zero.
	registryPort = `(?:6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3})`
	// RegistryAuthorityPattern is the grammar of one allowlist entry: the
	// host name localhost, a host name with at least one dot, or any host
	// name with an explicit port. The image reference parser treats the
	// first path component of a reference as a registry only in these
	// forms; any other first component (one label without a dot or a port)
	// is a Docker Hub repository path, so such an entry could never match.
	// It is shared by CanonicalRegistryAuthority and the generated JSON
	// Schema. Host length (at most 253) is checked separately.
	RegistryAuthorityPattern = `^(?:localhost|` + registryLabel + `(?:\.` + registryLabel + `)+|` +
		registryLabel + `(?:\.` + registryLabel + `)*:` + registryPort + `)$`
	registryAuthority = regexp.MustCompile(RegistryAuthorityPattern)
)

// DockerHubRegistry is the registry the pinned image reference parser
// reports for Docker Hub: for an unqualified reference ("nginx"), for
// "docker.io/..." and for "index.docker.io/...".
const DockerHubRegistry = "index.docker.io"

// dockerHubAlias is the one registry alias the pinned parser rewrites.
const dockerHubAlias = "docker.io"

// CanonicalRegistryAuthority validates one allowlist entry and returns its
// canonical form, the string the pinned image reference parser reports as
// the registry of an image under that authority.
//
//   - The entry is a host name with an optional ":port". URLs, schemes,
//     paths, repository prefixes, wildcards, user information, trailing
//     dots and empty ports are rejected.
//   - IPv6 addresses ("[::1]:5000", "fd00::1") are not supported (owner
//     decision 2026-12-20, v1): the error says to use a DNS host name.
//   - Letters must be lowercase (owner decision 2026-12-20, v1). The parser
//     does not change case, so the check compares exactly; an image written
//     with uppercase registry letters never matches. The error names the
//     lowercase entry to write instead.
//   - A port is part of the authority: "registry.example:5000" and
//     "registry.example" are different, and neither matches the other.
//     A port has no leading zero.
//   - "docker.io" becomes "index.docker.io", the only alias the parser
//     applies. Other Docker Hub host names are not aliases.
func CanonicalRegistryAuthority(entry string) (string, error) {
	switch {
	case entry == "":
		return "", errors.New("is empty")
	case len(entry) > MaxRegistryAuthorityLength:
		return "", fmt.Errorf("is longer than %d characters", MaxRegistryAuthorityLength)
	case !utf8.ValidString(entry):
		return "", errors.New("is not valid UTF-8")
	}
	if ipv6Literal(entry) {
		return "", errors.New("is an IPv6 address; Konstapel does not support IPv6 registry addresses: use a DNS host name of the registry, with an optional port")
	}
	if i := strings.IndexFunc(entry, func(r rune) bool { return r >= 'A' && r <= 'Z' }); i >= 0 {
		return "", fmt.Errorf("contains uppercase letters, which Konstapel does not accept in a registry host name: write it in lowercase, for example %s",
			strconv.QuoteToASCII(truncateValue(strings.ToLower(entry))))
	}
	if strings.Contains(entry, "/") {
		return "", errors.New("contains '/'; write only the registry host name and an optional port, not a URL or repository path")
	}
	if !registryAuthority.MatchString(entry) {
		return "", errors.New("is not a registry authority: write a lowercase host name with at least one dot, localhost, or a host name with a port from 1 to 65535")
	}
	host, _, _ := strings.Cut(entry, ":")
	if len(host) > maxHostLength {
		return "", fmt.Errorf("has a host name longer than %d characters", maxHostLength)
	}
	if entry == dockerHubAlias {
		return DockerHubRegistry, nil
	}
	return entry, nil
}

// PolicyParameterTypes returns the typed parameters a source policy declares
// (AnnotationParameterTypes), sorted by name, or nil when it declares none.
// A malformed declaration, an unknown type, or a declared parameter without
// exactly one spec.variables entry of the same name is an error: the source
// cannot be rendered.
func PolicyParameterTypes(m map[string]any) ([]TypedParameter, error) {
	annotations, _ := nested(m, "metadata", "annotations").(map[string]any)
	if _, recorded := annotations[AnnotationParameters]; recorded {
		return nil, fmt.Errorf("source sets annotation %s, which Konstapel owns", AnnotationParameters)
	}
	value, ok := annotations[AnnotationParameterTypes]
	if !ok {
		return nil, nil
	}
	raw, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("annotation %s must be a string", AnnotationParameterTypes)
	}
	if len(raw) > maxParameterTypesBytes {
		return nil, fmt.Errorf("annotation %s is longer than %d bytes", AnnotationParameterTypes, maxParameterTypesBytes)
	}
	obj, err := decodeObject([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("annotation %s: %w", AnnotationParameterTypes, err)
	}
	if len(obj) == 0 || len(obj) > MaxTypedParameters {
		return nil, fmt.Errorf("annotation %s must declare 1 to %d parameters", AnnotationParameterTypes, MaxTypedParameters)
	}
	variables, _ := nested(m, "spec", "variables").([]any)
	var out []TypedParameter
	for name, t := range obj {
		ts, _ := t.(string)
		switch {
		case !parameterNamePattern.MatchString(name):
			return nil, fmt.Errorf("annotation %s: parameter name %q must match %s", AnnotationParameterTypes, name, parameterNamePattern)
		case ParameterType(ts) != ParameterRegistryAuthorities:
			return nil, fmt.Errorf("annotation %s: parameter %q has unsupported type %v", AnnotationParameterTypes, name, t)
		}
		n := 0
		for _, v := range variables {
			if vm, _ := v.(map[string]any); vm["name"] == name {
				n++
			}
		}
		if n != 1 {
			return nil, fmt.Errorf("parameter %q must have exactly one spec.variables entry of the same name, found %d", name, n)
		}
		out = append(out, TypedParameter{Name: name, Type: ParameterType(ts)})
	}
	slices.SortFunc(out, func(a, b TypedParameter) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// CanonicalTypedParameters validates a profile policy's raw parameters
// against the source's typed declarations and returns them in canonical
// JSON: an object with exactly the declared names, each value in its type's
// canonical form (for RegistryAuthorities: canonical entries, sorted, without
// duplicates), sorted keys and no insignificant whitespace. Missing, empty,
// null, unknown, duplicate or malformed parameters are errors.
func CanonicalTypedParameters(policy string, declared []TypedParameter, raw []byte) (json.RawMessage, error) {
	if len(declared) == 0 {
		return nil, fmt.Errorf("policy %q declares no typed parameters", policy)
	}
	if len(raw) > MaxTypedParameterBytes {
		return nil, fmt.Errorf("policy %q parameters are longer than %d bytes", policy, MaxTypedParameterBytes)
	}
	obj := map[string]any{}
	if t := bytes.TrimSpace(raw); len(t) > 0 && !bytes.Equal(t, []byte("null")) {
		var err error
		if obj, err = decodeObject(t); err != nil {
			return nil, fmt.Errorf("policy %q parameters: %w", policy, err)
		}
	}
	known := map[string]bool{}
	for _, d := range declared {
		known[d.Name] = true
	}
	var unknown []string
	for k := range obj {
		if !known[k] {
			unknown = append(unknown, strconv.Quote(k))
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, fmt.Errorf("policy %q parameters: unknown parameters %s; the policy accepts only %s", policy, strings.Join(unknown, ", "), declaredNames(declared))
	}
	out := make(map[string]any, len(declared))
	for _, d := range declared {
		v, ok := obj[d.Name]
		if !ok {
			return nil, fmt.Errorf("policy %q requires parameter %q (%s); %s", policy, d.Name, d.Type, typeHint(d.Type))
		}
		switch d.Type {
		case ParameterRegistryAuthorities:
			list, err := canonicalRegistryAuthorities(v)
			if err != nil {
				return nil, fmt.Errorf("policy %q parameter %q: %w", policy, d.Name, err)
			}
			out[d.Name] = list
		default:
			return nil, fmt.Errorf("policy %q parameter %q has unsupported type %q", policy, d.Name, d.Type)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func canonicalRegistryAuthorities(v any) ([]string, error) {
	items, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("must be a list of registry authorities, not %s", jsonKind(v))
	}
	if len(items) == 0 {
		return nil, errors.New("must list at least one registry authority; an empty list would allow no registry")
	}
	if len(items) > MaxRegistryAuthorities {
		extra, noun := len(items)-MaxRegistryAuthorities, "entries"
		if extra == 1 {
			noun = "entry"
		}
		return nil, fmt.Errorf("lists %d registry authorities; at most %d are allowed: remove %d %s (duplicates count before they are removed)",
			len(items), MaxRegistryAuthorities, extra, noun)
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("entry %d must be a string, not %s", i, jsonKind(item))
		}
		c, err := CanonicalRegistryAuthority(s)
		if err != nil {
			return nil, fmt.Errorf("entry %d %s %s", i, strconv.QuoteToASCII(truncateValue(s)), err)
		}
		out = append(out, c)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// TypedParameterSchema is the JSON Schema of a policy's typed parameters:
// the parameter schema that bundle content must declare for a policy with
// these typed parameters (see ParameterSchemaMatches). It describes the same
// bounds as CanonicalTypedParameters, which also limits the host name length
// and is authoritative.
func TypedParameterSchema(declared []TypedParameter) []byte {
	props := map[string]any{}
	required := []string{}
	for _, d := range declared {
		required = append(required, d.Name)
		switch d.Type {
		case ParameterRegistryAuthorities:
			props[d.Name] = map[string]any{
				"type":     "array",
				"minItems": 1,
				"maxItems": MaxRegistryAuthorities,
				"items": map[string]any{
					"type":      "string",
					"minLength": 1,
					"maxLength": MaxRegistryAuthorityLength,
					"pattern":   RegistryAuthorityPattern,
				},
			}
		}
	}
	slices.Sort(required)
	b, err := json.Marshal(map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             required,
		"properties":           props,
	})
	if err != nil {
		panic(fmt.Sprintf("targeting: typed parameter schema: %v", err))
	}
	return b
}

// ParameterSchemaMatches reports whether a content parameter schema is
// exactly TypedParameterSchema(declared), compared as JSON values. Content
// that declares typed parameters must carry this schema, so the schema and
// the typed validation never disagree.
func ParameterSchemaMatches(declared []TypedParameter, schema []byte) bool {
	var have, want any
	if json.Unmarshal(schema, &have) != nil {
		return false
	}
	if json.Unmarshal(TypedParameterSchema(declared), &want) != nil {
		return false
	}
	return reflect.DeepEqual(have, want)
}

// renderTypedParameters replaces each declared variable's expression in the
// rendered object with the CEL literal of its canonical value.
func renderTypedParameters(obj map[string]any, declared []TypedParameter, canonical json.RawMessage) error {
	var values map[string]any
	if err := json.Unmarshal(canonical, &values); err != nil {
		return err
	}
	variables, _ := nested(obj, "spec", "variables").([]any)
	for _, d := range declared {
		var literal string
		switch d.Type {
		case ParameterRegistryAuthorities:
			items, _ := values[d.Name].([]any)
			strs := make([]string, len(items))
			for i, it := range items {
				strs[i], _ = it.(string)
			}
			literal = celStringList(strs)
		default:
			return fmt.Errorf("parameter %q has unsupported type %q", d.Name, d.Type)
		}
		n := 0
		for _, v := range variables {
			if vm, _ := v.(map[string]any); vm != nil && vm["name"] == d.Name {
				vm["expression"] = literal
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("parameter %q must have exactly one spec.variables entry of the same name, found %d", d.Name, n)
		}
	}
	return nil
}

// celStringList is a CEL list literal of string literals.
func celStringList(values []string) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = celStringLiteral(v)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// celStringLiteral encodes s as a double-quoted CEL string literal. Only
// printable ASCII other than '"' and '\' is written as is; '"' and '\' are
// escaped and every other rune is a \u or \U escape. Validated values never
// need an escape; the encoding is what keeps any string data.
func celStringLiteral(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r == utf8.RuneError || r >= 0xd800 && r <= 0xdfff:
			b.WriteString(`�`)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// decodeObject decodes one JSON object, rejecting duplicate keys at any
// depth and trailing data.
func decodeObject(raw []byte) (map[string]any, error) {
	if err := noDuplicateKeys(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON value")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("must be a JSON object, not %s", jsonKind(v))
	}
	return m, nil
}

// noDuplicateKeys rejects JSON with a repeated object key, which
// encoding/json would otherwise resolve silently to the last value.
func noDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := k.(string)
				if seen[key] {
					return fmt.Errorf("duplicate key %s", strconv.QuoteToASCII(truncateValue(key)))
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	return walk()
}

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case json.Number, float64:
		return "a number"
	case []any:
		return "a list"
	case map[string]any:
		return "an object"
	}
	return fmt.Sprintf("%T", v)
}

func declaredNames(declared []TypedParameter) string {
	names := make([]string, len(declared))
	for i, d := range declared {
		names[i] = strconv.Quote(d.Name)
	}
	return strings.Join(names, ", ")
}

func typeHint(t ParameterType) string {
	if t == ParameterRegistryAuthorities {
		return `set it to a nonempty list of registry host names with optional ports, for example ["registry.example.com", "registry.example.com:5000"]`
	}
	return ""
}

// ipv6Literal reports whether an entry is an IPv6 address: bracketed (the
// only form with a port, "[fd00::1]:5000") or bare ("fd00::1").
func ipv6Literal(entry string) bool {
	if strings.ContainsAny(entry, "[]") {
		return true
	}
	ip := net.ParseIP(entry)
	return ip != nil && strings.Contains(entry, ":")
}

// truncateValue bounds an untrusted value quoted in an error message.
func truncateValue(s string) string {
	const limit = 64
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}
