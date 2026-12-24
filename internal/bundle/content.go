package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/internal/verifiedcache"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// Supported declarative content. Under providerContract (EngineContract) a
// policy document is a ValidatingPolicy of policyAPIVersion; under any other
// contract it is a reporting-only check definition (ParseCheckDefinition).
// Whether that contract can be selected is decided by provider selection,
// never by bundle data.
const (
	providerContract = assessment.ProviderID + "/v1"
	policyAPIVersion = "policies.kyverno.io/v1"
	policyKind       = "ValidatingPolicy"
	// authoredOSCAL is the C2P-compatible version of authored component
	// definitions; official NIST documents keep their own (newer) version.
	authoredOSCAL = "1.1.3"
)

func schemaPath(version string) string { return "content/schemas/oscal-" + version + ".json" }

// NoDuplicateJSONKeys rejects any JSON object that repeats a key, as content
// validation does; readers of verified content (internal/coverage) use it so
// they decode the same document the validation saw.
func NoDuplicateJSONKeys(data []byte) error { return noDuplicateJSONKeys(data) }

// noDuplicateJSONKeys rejects any object that repeats a key. encoding/json
// silently keeps the last one, which would let two readers see different
// documents.
func noDuplicateJSONKeys(data []byte) error {
	type frame struct {
		keys      map[string]bool
		expectKey bool
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []*frame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, &frame{keys: map[string]bool{}, expectKey: true})
			case '[':
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].keys != nil {
					stack[n-1].expectKey = true
				}
			}
			continue
		}
		if top != nil && top.keys != nil {
			if top.expectKey {
				key := tok.(string)
				if top.keys[key] {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
				top.keys[key] = true
				top.expectKey = false
			} else {
				top.expectKey = true
			}
		}
	}
}

// materialize writes the payload to a private directory so the existing
// path-based OSCAL validation can run on exactly the shipped bytes. Paths were
// already validated by Unpack/Descriptor.Validate; they are re-checked here.
func materialize(payload fs.FS) (string, func(), error) {
	dir, err := os.MkdirTemp("", "konstapel-bundle-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	err = fs.WalkDir(payload, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		if !e.Type().IsRegular() || !fs.ValidPath(p) {
			return fmt.Errorf("%s: unsafe payload entry", p)
		}
		data, err := fs.ReadFile(payload, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return dir, cleanup, nil
}

// noExternalRefs rejects a JSON Schema that points anywhere outside itself.
func noExternalRefs(name string, v any) error {
	switch x := v.(type) {
	case map[string]any:
		if ref, ok := x["$ref"].(string); ok && !strings.HasPrefix(ref, "#") {
			return fmt.Errorf("%s: external schema reference %q is not allowed", name, ref)
		}
		for _, y := range x {
			if err := noExternalRefs(name, y); err != nil {
				return err
			}
		}
	case []any:
		for _, y := range x {
			if err := noExternalRefs(name, y); err != nil {
				return err
			}
		}
	}
	return nil
}

func isRemote(s string) bool {
	return strings.Contains(s, "://") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "mailto:")
}

// requiredLocal reports every href/source that must resolve inside the archive:
// imports, component-definition imports and control sources. Informational
// links (`links`, `rlinks`) may be remote URLs; they are never fetched.
func requiredLocal(v any, key string, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			if s, ok := y.(string); ok && (k == "source" || (k == "href" && (key == "imports" || key == "import-component-definitions"))) {
				*out = append(*out, s)
				continue
			}
			requiredLocal(y, k, out)
		}
	case []any:
		for _, y := range x {
			requiredLocal(y, key, out)
		}
	}
}

// ValidateContent checks that the unpacked payload's declarative content is
// internally consistent and agrees with the descriptor (format v2: see the
// end of this comment).
//
// For format v1 content, it checks that the payload's declarative content is
// internally consistent and agrees with the descriptor. It reads only the
// payload: no network or registry access. It does not re-verify file digests
// (VerifyPayload does) and never applies or runs any packaged content.
//
// Checked: the policy documents of the descriptor's provider contract (a
// ValidatingPolicy for EngineContract; a strict reporting-only check
// definition, without a content parameter schema, for any other); each
// declared OSCAL entry
// point exists, is valid against the schema for its declared version, and
// states that version (authored component definitions use C2P-compatible
// 1.1.3, official NIST documents keep their own); every import and source
// resolves inside the archive while informational URLs stay unfetched; no JSON
// or YAML key repeats; the NIST catalog and Moderate profile are present and
// consistent; the component definitions' control, statement and rule
// references close and use only Moderate controls (through the existing
// prototype validation, under the validation component titled with the
// contract's provider name); the descriptor's logical checks equal the mapped
// rules; and every policy document is named as the descriptor says.
//
// For format v2 content the policy checks are the same (plus the reserved
// params variable and single-validation policies). Each OSCAL document has
// unique keys and states its declared version; the packaged OSCAL schemas,
// the archive-local import rule and the fixed NIST closure do not apply.
// Instead the named baselines are verified (resolution records, resolved
// catalogs, closure bytes and mappings) by the verifier that
// internal/bundle/baselinecheck registers; without it, v2 content is refused.
func ValidateContent(d *Descriptor, payload fs.FS) error {
	return validateContent(d, payload, "")
}

// ValidateContentDir is ValidateContent for a payload that is already
// extracted to dir, such as a verified cache staging tree. It reads the files
// in place instead of copying them to a temporary directory, so it needs no
// writable space of its own. The caller must have rejected links and special
// files in dir; nothing in it is executed or applied.
func ValidateContentDir(d *Descriptor, dir string) error {
	return validateContent(d, os.DirFS(dir), dir)
}

// validateContent reads payload; root, when set, is the same payload on disk
// for the path-based OSCAL validation, otherwise it is materialized.
func validateContent(d *Descriptor, payload fs.FS, root string) error {
	engine := d.Compatibility.Provider == providerContract
	providerName, _, ok := strings.Cut(d.Compatibility.Provider, "/")
	if !ok || !providerPat.MatchString(d.Compatibility.Provider) {
		return fmt.Errorf("compatibility.provider %q must look like name/vN", d.Compatibility.Provider)
	}
	read := func(p string) ([]byte, error) {
		b, err := fs.ReadFile(payload, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		return b, nil
	}
	exists := func(p string) bool { _, err := fs.Stat(payload, p); return err == nil }

	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	v2 := d.Format == FormatV2

	// Schemas: pinned, self-contained, and one per declared OSCAL version.
	// Format v2 content proves its OSCAL closure through its baselines
	// instead (verifyBaselines).
	checkedSchema := map[string]bool{}
	for _, o := range d.OSCAL {
		if v2 {
			break
		}
		sp := schemaPath(o.Version)
		if !exists(sp) {
			fail("oscal %s declares version %s but %s is not in the archive", o.Path, o.Version, sp)
			continue
		}
		if checkedSchema[sp] {
			continue
		}
		checkedSchema[sp] = true
		raw, err := read(sp)
		if err != nil {
			fail("%v", err)
			continue
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			fail("%s: %v", sp, err)
		} else if err := noExternalRefs(sp, doc); err != nil {
			fail("%v", err)
		}
	}

	// Declared OSCAL entry points.
	inventory := make(map[string]File, len(d.Files))
	for _, f := range d.Files {
		inventory[f.Path] = f
	}
	componentDefs := []string{}
	for _, o := range d.OSCAL {
		raw, err := read(o.Path)
		if err != nil {
			fail("%v", err)
			continue
		}
		if v2 {
			// Unique keys, one root and the declared version. Imports and
			// sources of a v2 closure (locked https imports included) are
			// checked against the resolution records by verifyBaselines.
			e, err := oscalEntryV2(raw, inventory[o.Path])
			if err != nil {
				fail("%s: %v", o.Path, err)
				continue
			}
			if e.version != o.Version {
				fail("%s: document says oscal-version %q but the descriptor declares %q", o.Path, e.version, o.Version)
			}
			continue
		}
		if err := noDuplicateJSONKeys(raw); err != nil {
			fail("%s: %v", o.Path, err)
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc) != 1 {
			fail("%s: not a single-root OSCAL document", o.Path)
			continue
		}
		for root, body := range doc {
			got, _ := assessment.At(assessment.Map(body), "metadata", "oscal-version").(string)
			if got != o.Version {
				fail("%s: document says oscal-version %q but the descriptor declares %q", o.Path, got, o.Version)
			}
			if root == "component-definition" {
				componentDefs = append(componentDefs, o.Path)
				if o.Version != authoredOSCAL {
					fail("%s: authored component definitions must declare OSCAL %s, not %s", o.Path, authoredOSCAL, o.Version)
				}
			}
			var refs []string
			requiredLocal(body, root, &refs)
			for _, ref := range refs {
				switch {
				case strings.HasPrefix(ref, "#"):
				case isRemote(ref):
					fail("%s: required reference %q is external; imports and sources must resolve inside the archive", o.Path, ref)
				default:
					target := path.Clean(path.Join(path.Dir(o.Path), strings.SplitN(ref, "#", 2)[0]))
					if !exists(target) {
						fail("%s: reference %q does not resolve inside the archive", o.Path, ref)
					}
				}
			}
		}
	}
	if len(componentDefs) == 0 && !v2 {
		fail("oscal must declare a component definition")
	}

	// Policies: parse as declarative data, never apply.
	rules := map[string]string{} // rule -> policy path
	for _, p := range d.Policies {
		raw, err := read(p.Path)
		if err != nil {
			fail("%v", err)
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal(raw, &obj); err != nil { // yaml.v3 rejects duplicate keys
			fail("%s: %v", p.Path, err)
			continue
		}
		if engine {
			if obj["apiVersion"] != policyAPIVersion || obj["kind"] != policyKind {
				fail("%s: only %s %s is supported, found %v %v", p.Path, policyAPIVersion, policyKind, obj["apiVersion"], obj["kind"])
			}
			if name, _ := assessment.At(obj, "metadata", "name").(string); name != p.Name {
				fail("%s: descriptor names the policy %q but metadata.name is %q", p.Path, p.Name, name)
			}
			// The generic contract renders parameters only through the
			// reserved variable params (single-object convention).
			if d.Format == FormatV2 || d.ParameterContract == ParameterContractV1 {
				if err := parameters.CheckPolicy(obj, p.ParameterSchema != ""); err != nil {
					fail("%s: %v", p.Path, err)
				}
			}
			// Format v2 content gives each check its own single-validation
			// policy (task 5.1): no check depends on sibling reports.
			if d.Format == FormatV2 {
				if err := CheckSingleValidation(obj); err != nil {
					fail("%s: %w", p.Path, err)
				}
			}
		} else {
			if av, _ := obj["apiVersion"].(string); av == policyAPIVersion || strings.HasPrefix(av, engineGroup+"/") {
				fail("%s: %v %v is engine policy content; under %s each policy must be a reporting-only check definition", p.Path, obj["apiVersion"], obj["kind"], d.Compatibility.Provider)
			} else if def, err := ParseCheckDefinition(raw); err != nil {
				fail("%s: %v", p.Path, err)
			} else if def.Metadata.Name != p.Name {
				fail("%s: descriptor names the policy %q but metadata.name is %q", p.Path, p.Name, def.Metadata.Name)
			}
			if p.ParameterSchema != "" {
				fail("policy %q: a reporting-only check definition declares no parameter schema; its check kind's descriptor schema is its parameter contract", p.Name)
			}
		}
		for _, c := range p.Checks {
			if c.CheckID != c.RuleID {
				fail("policy %q: checkID %q must equal ruleID %q (the C2P convention the provider matches on)", p.Name, c.CheckID, c.RuleID)
			}
			rules[c.RuleID] = p.Path
		}
		if engine && p.ParameterSchema != "" {
			if d.ParameterContract == ParameterContractV1 {
				// A format v2 descriptor: the closed subset and limits of
				// the generic contract, not the v1 typed-parameter schema.
				if raw, err := read(p.ParameterSchema); err != nil {
					fail("policy %q parameter schema: %v", p.Name, err)
				} else if _, err := parameters.CompileSchema(raw); err != nil {
					fail("policy %q parameter schema %s:\n%v", p.Name, p.ParameterSchema, err)
				}
			} else if _, err := compileParameterSchema(p, payload); err != nil {
				fail("%v", err)
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	if v2 {
		// The named baselines replace the fixed NIST closure: resolution
		// records, resolved catalogs and mappings.
		return verifyBaselines(d, payload)
	}

	// Reference closure and Moderate membership through the existing validation.
	if root == "" {
		dir, cleanup, err := materialize(payload)
		if err != nil {
			return err
		}
		defer cleanup()
		root = dir
	}
	mapped := map[string]bool{}
	for _, rel := range componentDefs {
		_, ms, err := assessment.ValidateDefinitionFor(root, rel, rules, providerName)
		if err != nil {
			fail("%v", err)
			continue
		}
		for _, m := range ms {
			mapped[m.Rule] = true
		}
	}
	for r := range rules {
		if !mapped[r] {
			fail("descriptor check %q is not mapped by any declared component definition", r)
		}
	}
	return errors.Join(errs...)
}

// oscalEntryVerifier names and versions the cached entry check of a format
// v2 OSCAL document (oscalEntryOf). Its result is a function of the
// document bytes alone. Change the version when oscalEntryOf or
// noDuplicateJSONKeys changes what it accepts or returns.
const oscalEntryVerifier = "bundle.oscal-entry/v1"

// verifiedCatalogEntries caches the successful entry check of the catalogs
// and resolved catalogs of format v2 content by verifier, SHA-256 and size
// (owner decision of 2026-12-24): each read of frozen format v2 content
// validates it again, and decoding the catalogs was most of that work.
// Every lookup hashes the bytes and checks the digest of the file
// inventory first. The comparison with the declared version, and every
// other content check, runs on each call.
var verifiedCatalogEntries = verifiedcache.New(oscalEntryVerifier, 64, 128<<20, func(e oscalEntry) oscalEntry { return e })

// oscalEntry is the result of the entry check of an OSCAL document: its
// root model and the oscal-version of its metadata ("" when there is none).
type oscalEntry struct{ root, version string }

var errNotSingleRoot = errors.New("not a single-root OSCAL document")

// oscalEntryOf checks that raw repeats no key and is one JSON object with
// one member, and returns that member's name and oscal-version.
func oscalEntryOf(raw []byte) (oscalEntry, error) {
	if err := noDuplicateJSONKeys(raw); err != nil {
		return oscalEntry{}, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc) != 1 {
		return oscalEntry{}, errNotSingleRoot
	}
	var e oscalEntry
	for root, body := range doc {
		e.root = root
		e.version, _ = assessment.At(assessment.Map(body), "metadata", "oscal-version").(string)
	}
	return e, nil
}

// oscalEntryV2 is oscalEntryOf for an OSCAL document of format v2 content
// with its inventory entry f. The result of a catalog or resolved catalog
// is cached (verifiedCatalogEntries) when the bytes have the inventoried
// SHA-256. ValidateContent does not verify the inventory, so other bytes
// are checked without the cache.
func oscalEntryV2(raw []byte, f File) (oscalEntry, error) {
	if f.Role != RoleCatalog && f.Role != RoleResolvedCatalog {
		return oscalEntryOf(raw)
	}
	e, err := verifiedCatalogEntries.Verify(raw, f.SHA256, oscalEntryOf)
	if errors.Is(err, verifiedcache.ErrDigestMismatch) {
		return oscalEntryOf(raw)
	}
	return e, err
}

// baselineVerifier verifies the named baselines of format v2 content. The
// package internal/bundle/baselinecheck registers it (SetBaselineVerifier);
// it cannot be called from here directly because that package imports this
// one.
var baselineVerifier func(d *Descriptor, payload fs.FS) error

// SetBaselineVerifier registers the verifier of format v2 baselines. Only
// internal/bundle/baselinecheck calls it, from its init function.
func SetBaselineVerifier(f func(d *Descriptor, payload fs.FS) error) { baselineVerifier = f }

// verifyBaselines verifies the baselines of format v2 content. It fails
// closed: a program that does not link the verifier refuses v2 content
// instead of accepting it without its baselines.
func verifyBaselines(d *Descriptor, payload fs.FS) error {
	if baselineVerifier == nil {
		return fmt.Errorf("format %s content needs the baseline verifier (internal/bundle/baselinecheck), which this program does not link", FormatV2)
	}
	return baselineVerifier(d, payload)
}

// denyLoader refuses every external load: parameter schemas must be
// self-contained.
type denyLoader struct{}

func (denyLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("external schema load %q is not allowed", url)
}

func compileParameterSchema(p Policy, payload fs.FS) (*jsonschema.Schema, error) {
	raw, err := fs.ReadFile(payload, p.ParameterSchema)
	if err != nil {
		return nil, fmt.Errorf("policy %q parameter schema: %w", p.Name, err)
	}
	return compileSchemaBytes(p.ParameterSchema, raw)
}

// compileSchemaBytes compiles a parameter schema; name labels errors.
func compileSchemaBytes(name string, raw []byte) (*jsonschema.Schema, error) {
	if err := noDuplicateJSONKeys(raw); err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	if err := noExternalRefs(name, doc); err != nil {
		return nil, err
	}
	if m, _ := doc.(map[string]any); m == nil || m["type"] != "object" {
		return nil, fmt.Errorf("%s: a parameter schema must describe an object", name)
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(denyLoader{})
	const url = "bundle:///parameters.json"
	if err := c.AddResource(url, doc); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	s, err := c.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return s, nil
}

// ValidatePolicyParameters is ValidateParameters for a policy whose schema
// bytes were already read from verified content: schema is the policy's
// parameter schema (nil when it declares none) and params the profile's raw
// JSON parameters (empty or null meaning none). The semantics are exactly
// ValidateParameters': a policy without a schema accepts no parameters, and
// with one the parameters must be a JSON object valid against it (the schema
// decides whether unknown properties are allowed).
func ValidatePolicyParameters(policy string, schema, params []byte) error {
	values := map[string]any{}
	if raw := bytes.TrimSpace(params); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		if err := noDuplicateJSONKeys(raw); err != nil {
			return fmt.Errorf("policy %q parameters: %w", policy, err)
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("policy %q parameters: %w", policy, err)
		}
		m, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("policy %q parameters must be a JSON object", policy)
		}
		values = m
	}
	if schema == nil {
		if len(values) > 0 {
			return fmt.Errorf("policy %q declares no parameters", policy)
		}
		return nil
	}
	s, err := compileSchemaBytes("policy "+policy+" parameter schema", schema)
	if err != nil {
		return err
	}
	if err := s.Validate(values); err != nil {
		return fmt.Errorf("policy %q parameters: %w", policy, err)
	}
	return nil
}

// ValidateParameters validates a profile's parameters for one bundled policy
// against that policy's declared schema. A policy without a schema accepts no
// parameters at all, so unknown parameters never reach the engine.
func ValidateParameters(d *Descriptor, payload fs.FS, policy string, params map[string]any) error {
	for _, p := range d.Policies {
		if p.Name != policy {
			continue
		}
		if p.ParameterSchema == "" {
			if len(params) > 0 {
				return fmt.Errorf("policy %q declares no parameters", policy)
			}
			return nil
		}
		s, err := compileParameterSchema(p, payload)
		if err != nil {
			return err
		}
		if params == nil {
			params = map[string]any{}
		}
		if err := s.Validate(params); err != nil {
			return fmt.Errorf("policy %q parameters: %w", policy, err)
		}
		return nil
	}
	return fmt.Errorf("bundle %q has no policy %q", d.Name, policy)
}
