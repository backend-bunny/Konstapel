// Package profilegen generates a reviewable ComplianceProfile proposal for
// a built bundle (enable-independent-bundle-authoring task 3.4).
//
// Generation is offline. It reads a local OCI image layout, requires the
// manifest digest that the profile pins and one named baseline, and returns
// YAML: an explicit list of the selected checks and, for each check with a
// parameter schema, its effective parameter values. It never applies the
// profile, creates a ComplianceBinding or contacts a cluster, a registry or
// any other network service. The mode (Audit or Deny) and the namespaces stay
// settings of a binding that the administrator writes separately.
//
// The checks use the runtime code paths, so a proposal does not pass a check
// that the controller then refuses: the layout is read with
// bundle.OpenLayout, bundle.ValidateContent and content.ReadPayload, the
// baseline with targeting.SelectBaseline, and the effective values with
// targeting.EffectiveParameters (the one defaulting path of the resolver,
// the profile status and the preview).
//
// Only the standalone konstapel program links this package.
package profilegen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// MaxValuesBytes bounds a values document.
const MaxValuesBytes = 4 << 20

// Options select the content, the baseline, the checks and the values.
type Options struct {
	// Layout is the directory of the OCI image layout (konstapel bundle
	// build). Required.
	Layout string
	// Digest is the manifest digest that the profile pins. Required: it
	// must be the manifest digest of Layout.
	Digest string
	// Baseline names one named baseline of the bundle. Required.
	Baseline string
	// Policies selects a subset of the checks that the baseline maps.
	// Empty selects every check that the baseline maps now; the output
	// still lists each one by name.
	Policies []string
	// Values are the supplied parameter values of each selected check, by
	// check name. Each value is a JSON object.
	Values map[string]json.RawMessage
	// Name is metadata.name of the profile. Empty selects
	// "<bundle name>-<baseline>".
	Name string
}

// Result is a generated proposal.
type Result struct {
	// Profile is the proposal.
	Profile v1alpha1.ComplianceProfile
	// YAML is the reviewable document: a comment header and the profile.
	YAML []byte
	// Bundle and Version identify the content.
	Bundle, Version string
	// NotSelected are checks that the baseline maps and the selection does
	// not include, sorted.
	NotSelected []string
	// Unmapped are checks of the bundle that the baseline does not map,
	// sorted. A profile with this baseline cannot select them.
	Unmapped []string
}

// Problems lists every problem of a selection or of its values. No
// proposal is generated when there is one.
type Problems struct {
	List []string
}

func (p *Problems) Error() string { return strings.Join(p.List, "\n") }

// ParseValues reads a values document: a YAML or JSON object with one
// entry for each check, whose value is the object of supplied parameter
// values. Repeated keys and non-object values are refused.
func ParseValues(raw []byte) (map[string]json.RawMessage, error) {
	if len(raw) > MaxValuesBytes {
		return nil, fmt.Errorf("the values document has more than %d bytes", MaxValuesBytes)
	}
	j, err := yaml.YAMLToJSONStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("the values document is not valid YAML or JSON: %w", err)
	}
	j = bytes.TrimSpace(j)
	if len(j) == 0 || bytes.Equal(j, []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(j, &m); err != nil {
		return nil, errors.New("the values document must be an object with one entry for each check")
	}
	for _, name := range slices.Sorted(maps.Keys(m)) {
		v := bytes.TrimSpace(m[name])
		if len(v) == 0 || v[0] != '{' {
			return nil, fmt.Errorf("the values of check %q must be an object", name)
		}
	}
	return m, nil
}

// Generate verifies the layout and returns the proposal, or *Problems for
// an invalid selection or invalid values, or another error for content that
// cannot be read.
func Generate(o Options) (*Result, error) {
	switch {
	case o.Layout == "":
		return nil, errors.New("the OCI image layout is required")
	case o.Digest == "":
		return nil, errors.New("the manifest digest is required: a profile pins the bundle by its digest")
	case !strings.HasPrefix(o.Digest, "sha256:") || len(o.Digest) != len("sha256:")+64 || strings.Trim(o.Digest[len("sha256:"):], "0123456789abcdef") != "":
		return nil, fmt.Errorf("digest %q is not a sha256: digest of 64 lowercase hexadecimal characters", o.Digest)
	case o.Baseline == "":
		return nil, errors.New("the baseline is required: Konstapel does not select a baseline for a profile")
	}
	d, payload, digest, err := bundle.OpenLayout(o.Layout, bundle.FormatV2)
	if err != nil {
		return nil, fmt.Errorf("layout %s: %w", o.Layout, err)
	}
	if digest != o.Digest {
		return nil, fmt.Errorf("layout %s has the manifest digest %s, not %s", o.Layout, digest, o.Digest)
	}
	if err := bundle.ValidateContent(d, payload); err != nil {
		return nil, fmt.Errorf("layout %s: content validation: %w", o.Layout, err)
	}
	ref := v1alpha1.BundleReference{Name: d.Name, Digest: digest}
	c, err := content.ReadPayload(ref, d, payload)
	if err != nil {
		return nil, fmt.Errorf("layout %s: %w", o.Layout, err)
	}
	sel := targeting.SelectBaseline(o.Baseline, &c.Bundle)
	if sel.Problem != "" {
		return nil, &Problems{List: []string{sel.Problem}}
	}
	name := o.Name
	if name == "" {
		name = d.Name + "-" + o.Baseline
	}
	var problems []string
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		problems = append(problems, fmt.Sprintf("profile name %q: %s", name, strings.Join(errs, "; ")))
	}

	byName := make(map[string]targeting.BundlePolicy, len(c.Bundle.Policies))
	var mapped, unmapped []string
	for _, bp := range c.Bundle.Policies {
		byName[bp.Name] = bp
		if sel.Unmapped(bp.Name) == "" {
			mapped = append(mapped, bp.Name)
		} else {
			unmapped = append(unmapped, bp.Name)
		}
	}
	slices.Sort(mapped)
	slices.Sort(unmapped)

	selected := mapped
	if len(o.Policies) > 0 {
		seen := map[string]bool{}
		selected = nil
		for _, p := range o.Policies {
			switch _, ok := byName[p]; {
			case seen[p]:
				problems = append(problems, fmt.Sprintf("check %q is selected more than one time", p))
			case !ok:
				problems = append(problems, fmt.Sprintf("bundle %s %s has no check %q", d.Name, d.Version, p))
			case sel.Unmapped(p) != "":
				problems = append(problems, sel.Unmapped(p))
			default:
				selected = append(selected, p)
			}
			seen[p] = true
		}
		slices.Sort(selected)
	}
	if len(selected) == 0 && len(problems) == 0 {
		problems = append(problems, fmt.Sprintf("baseline %q maps no check of bundle %s %s", o.Baseline, d.Name, d.Version))
	}
	if len(selected) > 256 {
		problems = append(problems, fmt.Sprintf("%d checks are selected; a profile can select at most 256", len(selected)))
	}
	isSelected := map[string]bool{}
	for _, p := range selected {
		isSelected[p] = true
	}
	for _, p := range slices.Sorted(maps.Keys(o.Values)) {
		if !isSelected[p] {
			problems = append(problems, fmt.Sprintf("values are supplied for check %q, which is not selected", p))
		}
	}

	prof := v1alpha1.ComplianceProfile{}
	prof.APIVersion = v1alpha1.GroupVersion.String()
	prof.Kind = "ComplianceProfile"
	prof.Name = name
	prof.Spec = v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: o.Baseline}
	for _, p := range selected {
		bp := byName[p]
		pol := v1alpha1.ProfilePolicy{Name: p, Exceptions: v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden}}
		if bp.Scope != targeting.ScopeNamespaced {
			problems = append(problems, fmt.Sprintf("check %q has the scope %s; a binding cannot apply it to namespaces", p, bp.Scope))
		}
		supplied, has := o.Values[p]
		switch {
		case bp.GenericParameters:
			if has {
				pol.Parameters = &apiextensionsv1.JSON{Raw: bytes.Clone(supplied)}
			}
			eff, err := targeting.EffectiveParameters(bp, pol)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			pol.Parameters = &apiextensionsv1.JSON{Raw: eff}
		case len(bp.ParameterTypes) > 0:
			problems = append(problems, fmt.Sprintf("check %q declares typed parameters; generation supports only the generic parameter contract", p))
		case has:
			problems = append(problems, fmt.Sprintf("check %q has no parameter schema, so it accepts no parameters", p))
		}
		prof.Spec.Policies = append(prof.Spec.Policies, pol)
	}
	if len(problems) > 0 {
		return nil, &Problems{List: problems}
	}

	var notSelected []string
	for _, p := range mapped {
		if !isSelected[p] {
			notSelected = append(notSelected, p)
		}
	}
	doc, err := encode(prof, d, digest)
	if err != nil {
		return nil, err
	}
	return &Result{Profile: prof, YAML: doc, Bundle: d.Name, Version: d.Version, NotSelected: notSelected, Unmapped: unmapped}, nil
}

// encode writes the proposal: a comment header and the profile without
// status or server-set metadata.
func encode(p v1alpha1.ComplianceProfile, d *bundle.Descriptor, digest string) ([]byte, error) {
	type meta struct {
		Name string `json:"name"`
	}
	doc := struct {
		APIVersion string                         `json:"apiVersion"`
		Kind       string                         `json:"kind"`
		Metadata   meta                           `json:"metadata"`
		Spec       v1alpha1.ComplianceProfileSpec `json:"spec"`
	}{p.APIVersion, p.Kind, meta{p.Name}, p.Spec}
	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "# ComplianceProfile proposal from \"konstapel bundle profile\".\n")
	fmt.Fprintf(&b, "# Bundle %s %s, manifest digest %s, baseline %s.\n", d.Name, d.Version, digest, p.Spec.Baseline)
	b.WriteString("# The command did not apply this profile. Review it before you apply it.\n")
	b.WriteString("# spec.policies lists each selected check. The parameters are the effective\n")
	b.WriteString("# values: the supplied values and the defaults of the bundle schema.\n")
	b.WriteString("# A ComplianceBinding sets the mode (Audit or Deny) and the namespaces.\n")
	b.Write(body)
	return b.Bytes(), nil
}
