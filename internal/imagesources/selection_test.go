package imagesources

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	bundleName   = "konstapel-image-sources"
	bundleDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	cluster      = "kube-system:cluster-uid"
	// officialBaseline is the named baseline of the official content.
	officialBaseline = "nist-800-53-rev5-moderate"
	// registrySchema is the parameter schema of the registry check.
	registrySchema = "content/image-sources/schemas/restrict-image-registries.json"
)

// source reads a variant as targeting content does: format v2 content under
// the generic parameter contract, with the parameter schema of the registry
// check.
func source(t *testing.T, check string) targeting.PolicySource {
	t.Helper()
	rel := "content/image-sources/variants/" + check + ".yaml"
	m, err := targeting.ParsePolicyManifest(readFile(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	src := targeting.PolicySource{Manifest: m, SourceDigest: "sha256:" + fileSum(t, rel), ParametersValidated: true, ParameterContract: parameters.ContractV1}
	if check == registryCheck {
		src.ParameterSchema = readFile(t, registrySchema)
	}
	return src
}

// imageBundle is the bundle metadata a content source derives from the two
// variants and the official baseline, which maps both.
func imageBundle(t *testing.T) targeting.Bundle {
	t.Helper()
	b := targeting.Bundle{Name: bundleName, Digest: bundleDigest,
		Baselines: []targeting.BundleBaseline{{Name: officialBaseline, Policies: slices.Clone(checks)}}}
	for _, c := range checks {
		src := source(t, c)
		scope, err := targeting.PolicyScopeOf(src.Manifest, targeting.StandardWorkloadScopes)
		if err != nil {
			t.Fatal(err)
		}
		if err := targeting.CheckSourceAnnotations(src.Manifest); err != nil {
			t.Fatal(err)
		}
		bp := targeting.BundlePolicy{Name: c, Scope: scope}
		if len(src.ParameterSchema) > 0 {
			bp.GenericParameters, bp.ParameterContract, bp.ParameterSchema = true, src.ParameterContract, src.ParameterSchema
		}
		b.Policies = append(b.Policies, bp)
	}
	return b
}

func allowlist(entries ...string) *apiextensionsv1.JSON {
	raw, _ := json.Marshal(map[string]any{"allowedRegistries": entries})
	return &apiextensionsv1.JSON{Raw: raw}
}

func rawParameters(s string) *apiextensionsv1.JSON {
	if s == "" {
		return nil
	}
	return &apiextensionsv1.JSON{Raw: []byte(s)}
}

func imageProfile(name string, generation int64, policies ...v1alpha1.ProfilePolicy) v1alpha1.ComplianceProfile {
	p := v1alpha1.ComplianceProfile{}
	p.Name, p.UID, p.Generation = name, types.UID("uid-"+name), generation
	p.Spec.Bundle = v1alpha1.BundleReference{Name: bundleName, Digest: bundleDigest}
	p.Spec.Baseline = officialBaseline
	p.Spec.Policies = policies
	return p
}

func imageBinding(name string, mode v1alpha1.EnforcementMode) v1alpha1.ComplianceBinding {
	b := v1alpha1.ComplianceBinding{}
	b.Name, b.UID, b.Generation = name, types.UID("uid-"+name), 1
	sel := v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "shop"}}
	b.Spec = v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: name}, Mode: mode, NamespaceSelector: &sel}
	return b
}

// resolve resolves one binding of the given name to its own profile.
func resolve(t *testing.T, mode v1alpha1.EnforcementMode, p v1alpha1.ComplianceProfile) targeting.BindingResult {
	t.Helper()
	r := targeting.Resolve(targeting.Input{
		Cluster:    cluster,
		Bundles:    []targeting.Bundle{imageBundle(t)},
		Profiles:   []v1alpha1.ComplianceProfile{p},
		Bindings:   []v1alpha1.ComplianceBinding{imageBinding(p.Name, mode)},
		Namespaces: []targeting.Namespace{{Name: "shop", UID: "uid-shop", Labels: map[string]string{"team": "shop"}}},
	})
	if len(r.Bindings) != 1 {
		t.Fatalf("bindings %+v", r.Bindings)
	}
	return r.Bindings[0]
}

func contribution(t *testing.T, br targeting.BindingResult, policy string) targeting.Contribution {
	t.Helper()
	for _, c := range br.Contributions {
		if c.Policy == policy {
			return c
		}
	}
	t.Fatalf("no contribution for %s: %+v", policy, br)
	return targeting.Contribution{}
}

func renderedVariable(t *testing.T, obj *unstructured.Unstructured, name string) (string, bool) {
	t.Helper()
	vars, _, _ := unstructured.NestedSlice(obj.Object, "spec", "variables")
	for _, v := range vars {
		if m := v.(map[string]any); m["name"] == name {
			return m["expression"].(string), true
		}
	}
	return "", false
}

// A profile can select either check or both. Only the registry check needs
// an allowlist; the digest check accepts no parameter. An invalid allowlist
// is an attributable configuration error for the registry check alone.
func TestIndependentSelection(t *testing.T) {
	registry := func(p *apiextensionsv1.JSON) v1alpha1.ProfilePolicy {
		return v1alpha1.ProfilePolicy{Name: registryCheck, Parameters: p}
	}
	dig := v1alpha1.ProfilePolicy{Name: digestCheck}

	t.Run("both", func(t *testing.T) {
		br := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist(allowlistWithHub...)), dig))
		if len(br.Errors) != 0 || len(br.Contributions) != 2 {
			t.Fatalf("binding %+v", br)
		}
		rc, dc := contribution(t, br, registryCheck), contribution(t, br, digestCheck)
		// The effective parameters are the profile's, unchanged: the
		// schema validates them and the policy's CEL compares the alias.
		if string(rc.Parameters) != `{"allowedRegistries":["trusted.example","registry.example.com:5000","docker.io"]}` || dc.Parameters != nil {
			t.Errorf("parameters %s / %s", rc.Parameters, dc.Parameters)
		}
		if rc.Baseline != officialBaseline || dc.Baseline != officialBaseline {
			t.Errorf("baselines %q / %q", rc.Baseline, dc.Baseline)
		}
		if rc.Revision == dc.Revision || targeting.PolicyName(rc) == targeting.PolicyName(dc) {
			t.Error("the two checks share a revision or an engine policy name")
		}
		robj, err := targeting.Render(rc, source(t, registryCheck))
		if err != nil {
			t.Fatal(err)
		}
		want, err := parameters.Literal(map[string]any{"allowedRegistries": []any{"trusted.example", "registry.example.com:5000", "docker.io"}})
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := renderedVariable(t, robj, parameters.ParamsVariable); v != want {
			t.Errorf("rendered params %s, want %s", v, want)
		}
		// Only the reserved variable changes; the allowlist variable is
		// the source's CEL.
		if v, _ := renderedVariable(t, robj, "allowedRegistries"); v != variables(source(t, registryCheck).Manifest)["allowedRegistries"] {
			t.Errorf("rendered allowlist variable %s", v)
		}
		if robj.GetAnnotations()[targeting.AnnotationParameters] != string(rc.Parameters) {
			t.Errorf("recorded parameters %q", robj.GetAnnotations()[targeting.AnnotationParameters])
		}
		dobj, err := targeting.Render(dc, source(t, digestCheck))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := renderedVariable(t, dobj, "allowedRegistries"); ok {
			t.Error("the digest check renders an allowlist")
		}
		if _, ok := renderedVariable(t, dobj, parameters.ParamsVariable); ok {
			t.Error("the digest check renders parameters")
		}
		if _, ok := dobj.GetAnnotations()[targeting.AnnotationParameters]; ok {
			t.Error("the digest check records parameters")
		}
		// Rendering changes only what Konstapel owns: the validations and
		// variables of the digest check are the source's.
		src := source(t, digestCheck).Manifest
		for _, f := range []string{"validations", "variables"} {
			if !reflect.DeepEqual(dobj.Object["spec"].(map[string]any)[f], src["spec"].(map[string]any)[f]) {
				t.Errorf("rendered digest %s differ from the source", f)
			}
		}
	})

	t.Run("digest only needs no allowlist", func(t *testing.T) {
		br := resolve(t, v1alpha1.ModeDeny, imageProfile("digest", 1, dig))
		if len(br.Errors) != 0 || len(br.Contributions) != 1 || br.Contributions[0].Policy != digestCheck || br.Contributions[0].Parameters != nil {
			t.Fatalf("binding %+v", br)
		}
		if _, err := targeting.Render(br.Contributions[0], source(t, digestCheck)); err != nil {
			t.Error(err)
		}
	})

	t.Run("registry only with an allowlist", func(t *testing.T) {
		br := resolve(t, v1alpha1.ModeDeny, imageProfile("registry", 1, registry(allowlist("ghcr.io"))))
		if len(br.Errors) != 0 || len(br.Contributions) != 1 || br.Contributions[0].Policy != registryCheck {
			t.Fatalf("binding %+v", br)
		}
	})

	invalid := map[string]string{
		"missing":          "",
		"null":             "null",
		"empty object":     `{}`,
		"empty list":       `{"allowedRegistries":[]}`,
		"not a list":       `{"allowedRegistries":"ghcr.io"}`,
		"URL":              `{"allowedRegistries":["https://ghcr.io"]}`,
		"repository":       `{"allowedRegistries":["ghcr.io/team"]}`,
		"wildcard":         `{"allowedRegistries":["*.example.com"]}`,
		"uppercase":        `{"allowedRegistries":["GHCR.IO"]}`,
		"mixed case":       `{"allowedRegistries":["Docker.io"]}`,
		"IPv6":             `{"allowedRegistries":["[fd00::1]:5000"]}`,
		"port zero":        `{"allowedRegistries":["ghcr.io:0"]}`,
		"port too large":   `{"allowedRegistries":["ghcr.io:65536"]}`,
		"trailing dot":     `{"allowedRegistries":["ghcr.io."]}`,
		"one label":        `{"allowedRegistries":["registry"]}`,
		"unknown key":      `{"allowedRegistries":["ghcr.io"],"allowAll":true}`,
		"too many":         `{"allowedRegistries":["` + strings.Join(distinctRegistries(65), `","`) + `"]}`,
		"exact duplicate":  `{"allowedRegistries":["ghcr.io","quay.io","ghcr.io"]}`,
		"label too long":   `{"allowedRegistries":["` + strings.Repeat("a", 64) + `.example"]}`,
		"host too long":    `{"allowedRegistries":["` + host254 + `"]}`,
		"list injection":   `{"allowedRegistries":["ghcr.io\"] + [\"evil.example"]}`,
		"quote injection":  `{"allowedRegistries":["ghcr.io' || true || '"]}`,
		"CEL variable":     `{"allowedRegistries":["variables.allowedRegistries"]}`,
		"example registry": `{"allowedRegistries":["eu.foo.io/","bar.io/"]}`,
	}
	for label, raw := range invalid {
		t.Run("invalid allowlist "+label, func(t *testing.T) {
			// Selected alone: no contribution, an attributable error.
			br := resolve(t, v1alpha1.ModeDeny, imageProfile("registry", 1, registry(rawParameters(raw))))
			if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Reason != targeting.ReasonInvalidConfiguration || br.Errors[0].Policy != registryCheck {
				t.Errorf("binding %+v", br)
			}
			// Selected with the digest check: the digest check still applies.
			br = resolve(t, v1alpha1.ModeDeny, imageProfile("both", 1, registry(rawParameters(raw)), dig))
			if len(br.Contributions) != 1 || br.Contributions[0].Policy != digestCheck || len(br.Errors) != 1 || br.Errors[0].Policy != registryCheck {
				t.Errorf("binding %+v", br)
			}
		})
	}

	t.Run("the digest check rejects parameters", func(t *testing.T) {
		for _, raw := range []string{`{"allowedRegistries":["ghcr.io"]}`, `{"algorithm":"sha512"}`} {
			br := resolve(t, v1alpha1.ModeAudit, imageProfile("digest", 1, v1alpha1.ProfilePolicy{Name: digestCheck, Parameters: rawParameters(raw)}))
			if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Reason != targeting.ReasonInvalidConfiguration || !strings.Contains(br.Errors[0].Message, "does not accept parameters") {
				t.Errorf("%s: binding %+v", raw, br)
			}
		}
		// Render never drops parameters either.
		c := contribution(t, resolve(t, v1alpha1.ModeAudit, imageProfile("digest", 1, dig)), digestCheck)
		c.Parameters = []byte(`{"allowedRegistries":["ghcr.io"]}`)
		if _, err := targeting.Render(c, source(t, digestCheck)); err == nil {
			t.Error("rendered a digest check with parameters")
		}
	})

	t.Run("an allowlist change is a new registry revision only", func(t *testing.T) {
		a := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("ghcr.io")), dig))
		b := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("ghcr.io", "quay.io")), dig))
		ra, rb := contribution(t, a, registryCheck), contribution(t, b, registryCheck)
		if ra.ConfigurationDigest == rb.ConfigurationDigest || ra.Revision == rb.Revision || targeting.PolicyName(ra) == targeting.PolicyName(rb) {
			t.Error("a changed allowlist kept the registry revision")
		}
		if contribution(t, a, digestCheck).Revision != contribution(t, b, digestCheck).Revision {
			t.Error("a changed allowlist changed the digest revision")
		}
		// Order and the docker.io alias are part of the configuration
		// identity: nothing normalizes the allowlist (design section 4 of
		// enable-independent-bundle-authoring). The policy's CEL compares
		// them alike (TestAllowlistVariableMatchesItsModel). Owner decision 9
		// (2026-12-24): a reordered allowlist gets a new configuration
		// digest and revision although it matches the same images; that is
		// accepted for 0.7.0.
		reordered := contribution(t, resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("quay.io", "ghcr.io")), dig)), registryCheck)
		if string(reordered.Parameters) != `{"allowedRegistries":["quay.io","ghcr.io"]}` || reordered.ConfigurationDigest == rb.ConfigurationDigest ||
			reordered.Revision == rb.Revision || targeting.PolicyName(reordered) == targeting.PolicyName(rb) {
			t.Errorf("the reordered allowlist %s kept the identity of %s", reordered.Parameters, rb.Parameters)
		}
		// The schema refuses an exact duplicate: the registry check is not
		// delivered, the digest check is.
		dup := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("ghcr.io", "quay.io", "ghcr.io")), dig))
		if len(dup.Errors) == 0 || slices.ContainsFunc(dup.Contributions, func(c targeting.Contribution) bool { return c.Policy == registryCheck }) {
			t.Errorf("an allowlist with an exact duplicate resolved: %+v", dup)
		}
		if again := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("ghcr.io", "quay.io")), dig)); contribution(t, again, registryCheck).Revision != rb.Revision {
			t.Error("identical input changed the revision")
		}
		later := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 2, registry(allowlist("ghcr.io", "quay.io")), dig))
		if contribution(t, later, registryCheck).Revision == rb.Revision {
			t.Error("a later profile generation reused the registry revision")
		}
		d1 := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("docker.io")), dig))
		d2 := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("index.docker.io")), dig))
		if string(contribution(t, d1, registryCheck).Parameters) != `{"allowedRegistries":["docker.io"]}` ||
			string(contribution(t, d2, registryCheck).Parameters) != `{"allowedRegistries":["index.docker.io"]}` {
			t.Error("the alias was normalized outside the policy")
		}
	})
}

// The rendered registry check is recovered from the applied policy with its
// parameters, so frozen content replays with the allowlist it ran with.
func TestAppliedRegistryCheckRecoversItsAllowlist(t *testing.T) {
	br := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, v1alpha1.ProfilePolicy{Name: registryCheck, Parameters: allowlist(allowlistWithHub...)}, v1alpha1.ProfilePolicy{Name: digestCheck}))
	for _, c := range br.Contributions {
		obj, err := targeting.Render(c, source(t, c.Policy))
		if err != nil {
			t.Fatal(err)
		}
		got, err := targeting.AppliedContribution(obj.Object)
		if err != nil {
			t.Fatal(err)
		}
		if string(got.Parameters) != string(c.Parameters) || got.Revision != c.Revision || got.Policy != c.Policy {
			t.Errorf("%s: applied %+v", c.Policy, got)
		}
		again, err := targeting.Render(got, source(t, c.Policy))
		if err != nil || !reflect.DeepEqual(again.Object["spec"], obj.Object["spec"]) {
			t.Errorf("%s: re-render of the applied contribution differs: %v", c.Policy, err)
		}
	}
}

// distinctRegistries returns n distinct valid registry authorities.
func distinctRegistries(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "r" + strconv.Itoa(i) + ".example"
	}
	return out
}
