package fixtures

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// maxReported bounds the problems that one Prepare error lists.
const maxReported = 64

// The synthetic identity of a test rendering. targeting.Render needs a
// binding, a profile and a revision; tests have none, so they use fixed
// values. The fixed values keep the rendered bytes a function of the
// project and the renderer alone.
const (
	testIdentity = "konstapel-bundle-test"
	testRevision = "bundle-test"
)

// inputDirs are the project directories whose files are inputs of a test.
// bundle.yaml is the other input. OSCAL documents, the import lock and
// license files do not change a fixture result; validation and the build
// check them.
var inputDirs = []string{"policies", "schemas", TestsDir}

// Plan is a prepared test run of a project: the inputs, and for each
// policy its rendered configurations, resources and invalid-parameter
// fixtures. Prepare makes it; Run runs it; CheckResult compares a result
// with it.
type Plan struct {
	// Dir is the project directory.
	Dir string
	// Definition is the source definition read with the inputs.
	Definition *bundle.ProjectDefinition
	// Inputs are bundle.yaml and every file below policies/, schemas/ and
	// tests/, in path order.
	Inputs []Input
	// Policies are in definition order.
	Policies []PolicyPlan
}

// Input is one input file with its SHA-256.
type Input = buildrecord.Input

// PolicyPlan is the plan of one policy.
type PolicyPlan struct {
	Name    string
	Path    string
	RuleID  string
	CheckID string
	// Schema is the project path of the parameter schema, if any.
	Schema         string
	Configurations []ConfigurationPlan
	Invalid        []InvalidPlan
}

// ConfigurationPlan is one rendered configuration.
type ConfigurationPlan struct {
	Name string
	// Parameters is the project path of the parameter file, if any.
	Parameters string
	// Effective is the canonical JSON of the effective parameters; empty
	// for a policy without a parameter schema.
	Effective []byte
	// PolicyName is the name of the rendered policy.
	PolicyName string
	// Rendered is the JSON of the rendered policy (targeting.Render).
	Rendered []byte
	// Cases are the resources in manifest order: the pass files, then the
	// fail files, each in document order.
	Cases []Case
}

// Case is one resource with its expected result.
type Case struct {
	// File is the project path of the resource file, and Document the
	// index of the resource among the documents of the file.
	File     string
	Document int
	// Expected is Pass or Fail.
	Expected   string
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	// JSON is the resource as Kyverno gets it: the decoded document with
	// metadata.namespace set ("default" when the file has none).
	JSON []byte
}

// Resource is the identity that Kyverno reports for the case:
// apiVersion/kind/namespace/name.
func (c Case) Resource() string {
	return c.APIVersion + "/" + c.Kind + "/" + c.Namespace + "/" + c.Name
}

// InvalidPlan is one invalid-parameter fixture and the error with which
// the contract refused it.
type InvalidPlan struct {
	Name       string
	Parameters string
	Rejection  string
}

// Prepare loads the project in dir, reads every input one time and checks
// the policies and their fixtures. It renders each configuration with
// targeting.Render and checks each invalid-parameter fixture against the
// contract. It runs no tool. Every problem is in the error, at most
// maxReported of them.
func Prepare(dir string) (*Plan, error) {
	if _, err := bundle.LoadProject(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open bundle project: %w", err)
	}
	defer root.Close()
	files, inputs, err := readInputs(root)
	if err != nil {
		return nil, err
	}
	def, err := bundle.ParseProject(files[bundle.ProjectFile])
	if err != nil {
		return nil, err
	}
	p := &Plan{Dir: dir, Definition: def, Inputs: inputs}
	r := &reporter{}
	if def.Compatibility.Provider != bundle.EngineContract {
		r.fail("%s: compatibility.provider %q: bundle projects support only %s (Kyverno ValidatingPolicy checks)",
			bundle.ProjectFile, def.Compatibility.Provider, bundle.EngineContract)
		return nil, r.err()
	}
	referenced := map[string]bool{}
	for _, pol := range def.Policies {
		pp, ok := preparePolicy(def, pol, files, referenced, r)
		if ok {
			p.Policies = append(p.Policies, pp)
		}
	}
	// Every file below tests/ belongs to the fixtures of one policy.
	for _, in := range inputs {
		if strings.HasPrefix(in.Path, TestsDir+"/") && !referenced[in.Path] {
			r.fail("%s: the file is not a fixture of a policy; name it in the %s of its policy, or remove it", in.Path, ManifestFile)
		}
	}
	if err := r.err(); err != nil {
		return nil, err
	}
	return p, nil
}

// reporter collects problems.
type reporter struct {
	errs []error
	more int
}

func (r *reporter) fail(format string, a ...any) {
	if len(r.errs) == maxReported {
		r.more++
		return
	}
	r.errs = append(r.errs, fmt.Errorf(format, a...))
}

func (r *reporter) err() error {
	if len(r.errs) == 0 {
		return nil
	}
	errs := r.errs
	if r.more > 0 {
		errs = append(errs[:len(errs):len(errs)], fmt.Errorf("and %d more problems", r.more))
	}
	return &ProjectError{Errs: errs}
}

// ProjectError lists the problems of a project.
type ProjectError struct{ Errs []error }

func (e *ProjectError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "the bundle project has %d problems:", len(e.Errs))
	for _, err := range e.Errs {
		b.WriteString("\n  " + strings.ReplaceAll(err.Error(), "\n", "\n    "))
	}
	return b.String()
}

func (e *ProjectError) Unwrap() []error { return e.Errs }

// readInputs reads bundle.yaml and every file below inputDirs. It refuses
// symbolic links and files that are not regular, and bounds the count and
// the sizes.
func readInputs(root *os.Root) (map[string][]byte, []Input, error) {
	paths := []string{bundle.ProjectFile}
	fsys := root.FS()
	for _, d := range inputDirs {
		info, err := root.Lstat(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if !info.IsDir() {
			return nil, nil, fmt.Errorf("%s must be a directory", d)
		}
		err = fs.WalkDir(fsys, d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch {
			case e.Type()&fs.ModeSymlink != 0:
				return fmt.Errorf("%s is a symbolic link; a project file must be a regular file", p)
			case e.IsDir():
				return nil
			case !e.Type().IsRegular():
				return fmt.Errorf("%s is not a regular file", p)
			}
			if len(paths) > MaxInputFiles {
				return fmt.Errorf("more than %d files below %s", MaxInputFiles, strings.Join(inputDirs, "/, "))
			}
			paths = append(paths, p)
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	slices.Sort(paths)
	files := make(map[string][]byte, len(paths))
	inputs := make([]Input, 0, len(paths))
	total := 0
	for _, p := range paths {
		limit := int64(MaxFileBytes)
		if p == bundle.ProjectFile {
			limit = bundle.MaxProjectBytes
		}
		raw, err := readFile(root, p, limit)
		if err != nil {
			return nil, nil, err
		}
		if total += len(raw); total > MaxInputBytes {
			return nil, nil, fmt.Errorf("the files below %s are more than %d bytes", strings.Join(inputDirs, "/, "), MaxInputBytes)
		}
		files[p] = raw
		inputs = append(inputs, Input{Path: p, SHA256: hexSum(raw)})
	}
	return files, inputs, nil
}

func readFile(root *os.Root, p string, limit int64) ([]byte, error) {
	info, err := root.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, limit)
	}
	return raw, nil
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// preparePolicy checks one policy and its fixtures. It marks each fixture
// file it uses in referenced.
func preparePolicy(def *bundle.ProjectDefinition, pol bundle.ProjectPolicy, files map[string][]byte, referenced map[string]bool, r *reporter) (PolicyPlan, bool) {
	start := len(r.errs) + r.more
	pp := PolicyPlan{Name: pol.Name, Path: pol.Path, Schema: pol.ParameterSchema}
	if len(pol.Checks) == 1 {
		pp.RuleID, pp.CheckID = pol.Checks[0].RuleID, pol.Checks[0].CheckID
		if pp.CheckID != pp.RuleID {
			r.fail("policy %s: checkID %q must equal ruleID %q", pol.Name, pp.CheckID, pp.RuleID)
		}
	}
	src, ok := checkPolicy(pol, files, r)
	var schema *parameters.Schema
	if pol.ParameterSchema != "" {
		raw, present := files[pol.ParameterSchema]
		if !present {
			r.fail("policy %s: parameter schema %s does not exist", pol.Name, pol.ParameterSchema)
			ok = false
		} else if s, err := parameters.CompileSchema(raw); err != nil {
			r.fail("policy %s: %s:\n%v", pol.Name, pol.ParameterSchema, err)
			ok = false
		} else {
			schema = s
			src.ParameterSchema = raw
		}
	}

	base := TestsDir + "/" + pol.Name
	mpath := base + "/" + ManifestFile
	raw, present := files[mpath]
	if !present {
		r.fail("policy %s: the fixture manifest %s does not exist; each check needs at least one pass and one fail resource", pol.Name, mpath)
		return pp, false
	}
	referenced[mpath] = true
	m, err := ParseManifest(raw)
	if err != nil {
		r.fail("%s: %v", mpath, err)
		// The manifest names no file: do not also report each file of
		// the directory as unreferenced.
		for p := range files {
			if strings.HasPrefix(p, base+"/") {
				referenced[p] = true
			}
		}
		return pp, false
	}
	if schema != nil && len(m.InvalidParameters) == 0 {
		r.fail("%s: the policy has a parameter schema: name at least one invalidParameters fixture that the schema refuses", mpath)
	}
	if pol.ParameterSchema == "" && len(m.InvalidParameters) > 0 {
		r.fail("%s: invalidParameters: the policy has no parameter schema, so it accepts no parameters", mpath)
	}
	read := func(ref string) ([]byte, string, bool) {
		p := base + "/" + ref
		referenced[p] = true
		raw, present := files[p]
		if !present {
			r.fail("%s: %s does not exist", mpath, p)
		}
		return raw, p, present
	}

	passes, fails := 0, 0
	for _, c := range m.Configurations {
		cp := ConfigurationPlan{Name: c.Name}
		at := fmt.Sprintf("%s: configuration %s", mpath, c.Name)
		var params []byte
		switch {
		case pol.ParameterSchema != "" && c.Parameters == "":
			r.fail("%s: the policy has a parameter schema: name the parameters file of the configuration", at)
		case pol.ParameterSchema == "" && c.Parameters != "":
			r.fail("%s: the policy has no parameter schema, so the configuration must not name parameters", at)
		case c.Parameters != "":
			raw, p, present := read(c.Parameters)
			cp.Parameters = p
			if present && schema != nil {
				if _, canonical, err := schema.EffectiveJSON(raw); err != nil {
					r.fail("%s: %s:\n%v", at, p, err)
				} else {
					params, cp.Effective = canonical, canonical
				}
			}
		}
		for _, set := range []struct {
			expected string
			files    []string
		}{{Pass, c.Pass}, {Fail, c.Fail}} {
			for _, ref := range set.files {
				raw, p, present := read(ref)
				if !present {
					continue
				}
				cases, err := parseResources(p, raw, set.expected)
				if err != nil {
					r.fail("%s: %v", at, err)
					continue
				}
				cp.Cases = append(cp.Cases, cases...)
			}
		}
		if len(cp.Cases) > MaxResources {
			r.fail("%s: %d resources is more than the limit of %d", at, len(cp.Cases), MaxResources)
		}
		// kyverno test matches a result by namespace and name and ignores
		// the kind, so two kinds with one name would double the results.
		ids := map[string]string{}
		for _, k := range cp.Cases {
			id := k.Namespace + "/" + k.Name
			this := fmt.Sprintf("%s %s is in %s#%d", k.Kind, id, k.File, k.Document)
			if prev, dup := ids[id]; dup {
				r.fail("%s: %s and %s; give each resource of a configuration its own namespace and name, also for different kinds", at, this, prev)
			}
			ids[id] = this
			if k.Expected == Pass {
				passes++
			} else {
				fails++
			}
		}
		if ok && (schema != nil) == (params != nil) {
			if err := render(def, pol, src, params, &cp); err != nil {
				r.fail("%s: render: %v", at, err)
			}
		}
		pp.Configurations = append(pp.Configurations, cp)
	}
	if passes == 0 || fails == 0 {
		r.fail("%s: the check needs at least one resource that must pass and one that must fail (now %d pass, %d fail)", mpath, passes, fails)
	}

	for _, v := range m.InvalidParameters {
		raw, p, present := read(v.Parameters)
		if !present || !ok || schema == nil {
			continue
		}
		rejection := rejectionOf(def, pol, src, schema, raw)
		switch {
		case rejection == "":
			r.fail("%s: invalidParameters %s: the contract accepts %s; an invalid-parameter fixture must be refused", mpath, v.Name, p)
		case v.Error != "" && !strings.Contains(rejection, v.Error):
			r.fail("%s: invalidParameters %s: the error does not contain %q:\n%s", mpath, v.Name, v.Error, rejection)
		}
		pp.Invalid = append(pp.Invalid, InvalidPlan{Name: v.Name, Parameters: p, Rejection: rejection})
	}
	return pp, len(r.errs)+r.more == start
}

// checkPolicy checks the shape of one policy file and returns its source
// for targeting.Render.
func checkPolicy(pol bundle.ProjectPolicy, files map[string][]byte, r *reporter) (targeting.PolicySource, bool) {
	raw, present := files[pol.Path]
	if !present {
		r.fail("policy %s: %s does not exist", pol.Name, pol.Path)
		return targeting.PolicySource{}, false
	}
	fail := func(format string, a ...any) {
		r.fail("policy %s: %s: "+format, append([]any{pol.Name, pol.Path}, a...)...)
	}
	// Strict decode: one document, no repeated key (yaml.v3), the same
	// check as content validation.
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var strict map[string]any
	if err := dec.Decode(&strict); err != nil {
		fail("%v", err)
		return targeting.PolicySource{}, false
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		fail("the file must contain exactly one YAML document")
		return targeting.PolicySource{}, false
	}
	m, err := targeting.ParsePolicyManifest(raw)
	if err != nil {
		fail("%v", err)
		return targeting.PolicySource{}, false
	}
	ok := true
	check := func(err error) {
		if err != nil {
			fail("%v", err)
			ok = false
		}
	}
	if m["apiVersion"] != parameters.PolicyAPIVersion || m["kind"] != parameters.PolicyKind {
		fail("only %s %s is supported, found %v %v", parameters.PolicyAPIVersion, parameters.PolicyKind, m["apiVersion"], m["kind"])
		return targeting.PolicySource{}, false
	}
	if meta, _ := m["metadata"].(map[string]any); meta == nil || meta["name"] != pol.Name {
		var name any
		if meta != nil {
			name = meta["name"]
		}
		fail("bundle.yaml names the policy %q but metadata.name is %v", pol.Name, name)
		ok = false
	}
	check(bundle.CheckSingleValidation(m))
	check(parameters.CheckPolicy(m, pol.ParameterSchema != ""))
	if s, err := targeting.PolicyScopeOf(m, targeting.StandardWorkloadScopes); err != nil {
		check(err)
	} else if s != targeting.ScopeNamespaced {
		fail("spec.matchConstraints.resourceRules must name only namespaced workload resources; Konstapel targets checks by namespace")
		ok = false
	}
	if spec, _ := m["spec"].(map[string]any); spec != nil {
		if mc, _ := spec["matchConstraints"].(map[string]any); mc != nil {
			if _, set := mc["namespaceSelector"]; set {
				fail("spec.matchConstraints.namespaceSelector is set; Konstapel owns the namespace scope, so remove it")
				ok = false
			}
		}
	}
	return targeting.PolicySource{
		Manifest:            m,
		SourceDigest:        "sha256:" + hexSum(raw),
		ParametersValidated: true,
		ParameterContract:   parameters.ContractV1,
	}, ok
}

// contribution is the synthetic contribution of a test rendering: Audit
// mode, every namespace, and the canonical effective parameters.
func contribution(def *bundle.ProjectDefinition, pol bundle.ProjectPolicy, params []byte) targeting.Contribution {
	id := targeting.ObjectRevision{Name: testIdentity, UID: testIdentity}
	return targeting.Contribution{
		Cluster:    testIdentity,
		Binding:    id,
		Profile:    id,
		Policy:     pol.Name,
		BundleName: def.Name,
		Mode:       v1alpha1.ModeAudit,
		Parameters: params,
		Revision:   testRevision,
	}
}

// render renders a configuration with the shared renderer.
func render(def *bundle.ProjectDefinition, pol bundle.ProjectPolicy, src targeting.PolicySource, params []byte, cp *ConfigurationPlan) error {
	c := contribution(def, pol, params)
	obj, err := targeting.Render(c, src)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		return err
	}
	cp.PolicyName, cp.Rendered = obj.GetName(), raw
	return nil
}

// rejectionOf returns the error with which the contract refuses raw as the
// parameters of the policy, or "" when it accepts them: the effective
// value (defaults, validation, size) and then the rendering (the CEL
// literal limit), as for a profile.
func rejectionOf(def *bundle.ProjectDefinition, pol bundle.ProjectPolicy, src targeting.PolicySource, schema *parameters.Schema, raw []byte) string {
	_, canonical, err := schema.EffectiveJSON(raw)
	if err == nil {
		var cp ConfigurationPlan
		err = render(def, pol, src, canonical, &cp)
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

// parseResources decodes the Kubernetes resources of a fixture file. Each
// non-empty document is one resource with apiVersion, kind and
// metadata.name; a missing metadata.namespace becomes "default", as the
// Kyverno CLI assumes.
func parseResources(file string, raw []byte, expected string) ([]Case, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var out []Case
	for i := 0; ; i++ {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if err := bundle.PlainYAML(&n); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		if len(n.Content) == 0 || (len(n.Content) == 1 && n.Content[0].Tag == "!!null") {
			continue // an empty document, for example after a final "---"
		}
		var doc map[string]any
		if err := n.Decode(&doc); err != nil {
			return nil, fmt.Errorf("%s: document %d: a resource must be a mapping: %w", file, i, err)
		}
		apiVersion, _ := doc["apiVersion"].(string)
		kind, _ := doc["kind"].(string)
		meta, _ := doc["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		if apiVersion == "" || kind == "" || name == "" {
			return nil, fmt.Errorf("%s: document %d: a resource needs apiVersion, kind and metadata.name", file, i)
		}
		if kind == "List" || strings.HasSuffix(kind, "List") {
			return nil, fmt.Errorf("%s: document %d: %s is a list; write each resource as its own document", file, i, kind)
		}
		ns := "default"
		if v, set := meta["namespace"]; set {
			s, isString := v.(string)
			if !isString || s == "" {
				return nil, fmt.Errorf("%s: document %d: metadata.namespace must be a non-empty string", file, i)
			}
			ns = s
		}
		meta["namespace"] = ns
		js, err := json.Marshal(doc)
		if err != nil {
			return nil, fmt.Errorf("%s: document %d: %w", file, i, err)
		}
		out = append(out, Case{File: file, Document: i, Expected: expected, APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name, JSON: js})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s contains no resource", file)
	}
	return out, nil
}
