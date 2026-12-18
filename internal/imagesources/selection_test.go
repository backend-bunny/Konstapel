package imagesources

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	bundleName   = "konstapel-image-sources"
	bundleDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	cluster      = "kube-system:cluster-uid"
)

// source reads a variant as targeting content does.
func source(t *testing.T, check string) targeting.PolicySource {
	t.Helper()
	rel := "content/image-sources/variants/" + check + ".yaml"
	m, err := targeting.ParsePolicyManifest(readFile(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	return targeting.PolicySource{Manifest: m, SourceDigest: "sha256:" + fileSum(t, rel)}
}

// imageBundle is the bundle metadata a content source derives from the two
// variants (packaging is task 3.3).
func imageBundle(t *testing.T) targeting.Bundle {
	t.Helper()
	b := targeting.Bundle{Name: bundleName, Digest: bundleDigest}
	for _, c := range checks {
		m := source(t, c).Manifest
		scope, err := targeting.PolicyScopeOf(m, targeting.StandardWorkloadScopes)
		if err != nil {
			t.Fatal(err)
		}
		declared, err := targeting.PolicyParameterTypes(m)
		if err != nil {
			t.Fatal(err)
		}
		b.Policies = append(b.Policies, targeting.BundlePolicy{Name: c, Scope: scope, Parameters: len(declared) > 0, ParameterTypes: declared})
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
		if string(rc.Parameters) != `{"allowedRegistries":["index.docker.io","registry.example.com:5000","trusted.example"]}` || dc.Parameters != nil {
			t.Errorf("parameters %s / %s", rc.Parameters, dc.Parameters)
		}
		if rc.Revision == dc.Revision || targeting.PolicyName(rc) == targeting.PolicyName(dc) {
			t.Error("the two checks share a revision or an engine policy name")
		}
		robj, err := targeting.Render(rc, source(t, registryCheck))
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := renderedVariable(t, robj, "allowedRegistries"); v != `["index.docker.io", "registry.example.com:5000", "trusted.example"]` {
			t.Errorf("rendered allowlist %s", v)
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
		"port zero":        `{"allowedRegistries":["ghcr.io:0"]}`,
		"one label":        `{"allowedRegistries":["registry"]}`,
		"unknown key":      `{"allowedRegistries":["ghcr.io"],"allowAll":true}`,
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
		// Order, duplicates and the docker.io alias render the same
		// canonical value. (The revision covers the profile text, and an
		// edit is a new profile generation in any case.)
		c := resolve(t, v1alpha1.ModeAudit, imageProfile("both", 1, registry(allowlist("quay.io", "ghcr.io", "ghcr.io")), dig))
		if string(contribution(t, c, registryCheck).Parameters) != string(rb.Parameters) {
			t.Error("an equivalent allowlist renders a different value")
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
		if string(contribution(t, d1, registryCheck).Parameters) != string(contribution(t, d2, registryCheck).Parameters) {
			t.Error("docker.io and index.docker.io render differently")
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
