package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// paramsCapture is a capture of one engine policy rendered under the generic
// parameter contract from the shipped image-sources registry check and its
// parameter schema, and its sources. The typed RegistryAuthorities
// parameters that this check used before are removed (task 6.1 of
// enable-independent-bundle-authoring).
func paramsCapture(t *testing.T) (CaptureV2, map[string]targeting.PolicySource) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repo(t), "content/image-sources/variants/restrict-image-registries.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile(filepath.Join(repo(t), "content/image-sources/schemas/restrict-image-registries.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := targeting.ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	src := targeting.PolicySource{Manifest: m, SourceDigest: "sha256:" + hex.EncodeToString(sum[:]), ParametersValidated: true,
		ParameterContract: parameters.ContractV1, ParameterSchema: schema}
	bp := targeting.BundlePolicy{Name: "restrict-image-registries", Scope: targeting.ScopeNamespaced, GenericParameters: true,
		ParameterContract: parameters.ContractV1, ParameterSchema: schema}
	params, err := targeting.EffectiveParameters(bp, v1alpha1.ProfilePolicy{Name: bp.Name,
		Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"allowedRegistries": ["quay.io", "docker.io"]}`)}})
	if err != nil {
		t.Fatal(err)
	}
	c := targeting.Contribution{
		Cluster: "kube-system:cluster-uid", Binding: targeting.ObjectRevision{Name: "images", UID: "binding-uid", Generation: 1},
		Profile: targeting.ObjectRevision{Name: "images", UID: "profile-uid", Generation: 2}, Policy: "restrict-image-registries",
		BundleName: "fixture", BundleDigest: "sha256:" + strings.Repeat("1", 64), ConfigurationDigest: "sha256:" + strings.Repeat("c", 64),
		Mode: v1alpha1.ModeDeny, NamespaceSelector: v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "shop"}},
		Exceptions: v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden},
		Revision:   "sha256:" + strings.Repeat("d", 64), Parameters: params,
	}
	obj, err := targeting.Render(c, src)
	if err != nil {
		t.Fatal(err)
	}
	checks, err := PolicyChecks(obj.Object, nil)
	if err != nil {
		t.Fatal(err)
	}
	return CaptureV2{
		EnginePolicies: []assessment.Object{obj.Object},
		Checks:         checks,
		Contributions:  []targeting.Contribution{c},
		Subjects: []targeting.EvidenceSubject{{Cluster: c.Cluster, Namespace: "shop", NamespaceUID: "ns-uid", BindingName: c.Binding.Name, BindingUID: c.Binding.UID,
			Revision: c.Revision, EnginePolicy: targeting.PolicyName(c), LogicalPolicy: c.Policy, Mode: c.Mode, Checks: []string{},
			BundleName: c.BundleName, BundleDigest: c.BundleDigest, ConfigurationDigest: c.ConfigurationDigest, SourceDigest: src.SourceDigest}},
	}, map[string]targeting.PolicySource{src.SourceDigest: src}
}

// Frozen replay: the capture records the canonical effective parameters
// with its contribution, so the engine policy re-renders from the frozen
// source exactly as delivered, after a strict decode of the serialized
// capture. Nothing normalizes the allowlist: the profile's order and the
// alias docker.io stay, and the policy's own CEL compares the alias.
func TestParametersReplayFromCapture(t *testing.T) {
	c, sources := paramsCapture(t)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"parameters":{"allowedRegistries":["quay.io","docker.io"]}`) {
		t.Fatalf("capture does not record the parameters: %s", raw)
	}
	var frozen CaptureV2
	if err := decodeStrict(raw, &frozen); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnginePolicies(frozen, sources); err != nil {
		t.Fatal(err)
	}
	setVariable := func(c *CaptureV2, name, expr string) {
		for _, v := range assessment.At(c.EnginePolicies[0], "spec", "variables").([]any) {
			if vm := assessment.Map(v); vm["name"] == name {
				vm["expression"] = expr
			}
		}
	}
	for name, mutate := range map[string]func(*CaptureV2){
		"parameters dropped from the contribution": func(c *CaptureV2) { c.Contributions[0].Parameters = nil },
		"another allowlist in the contribution": func(c *CaptureV2) {
			c.Contributions[0].Parameters = json.RawMessage(`{"allowedRegistries":["evil.example"]}`)
		},
		"non-canonical parameters": func(c *CaptureV2) {
			c.Contributions[0].Parameters = json.RawMessage(`{"allowedRegistries": ["quay.io","docker.io"]}`)
		},
		"reordered parameters": func(c *CaptureV2) {
			c.Contributions[0].Parameters = json.RawMessage(`{"allowedRegistries":["docker.io","quay.io"]}`)
		},
		"widened rendered params": func(c *CaptureV2) {
			setVariable(c, parameters.ParamsVariable, `{"allowedRegistries": dyn(["evil.example", "quay.io", "docker.io"])}`)
		},
		"expression in the params variable": func(c *CaptureV2) {
			setVariable(c, parameters.ParamsVariable, `{"allowedRegistries": dyn([parseImageReference(object.spec.containers[0].image).registry()])}`)
		},
		"edited allowlist variable": func(c *CaptureV2) {
			setVariable(c, "allowedRegistries", `["evil.example"]`)
		},
		"edited recorded annotation": func(c *CaptureV2) {
			assessment.Map(assessment.At(c.EnginePolicies[0], "metadata", "annotations"))[targeting.AnnotationParameters] = `{"allowedRegistries":["evil.example"]}`
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := clone(frozen)
			mutate(&x)
			if VerifyEnginePolicies(x, sources) == nil {
				t.Fatal("tampered parameters verified")
			}
		})
	}
}

// An applied engine policy that is no longer desired verifies from its own
// recorded parameters, and fails when they were edited.
func TestParametersVerifyAppliedPolicy(t *testing.T) {
	c, sources := paramsCapture(t)
	p := c.EnginePolicies[0]
	applied, err := targeting.AppliedContribution(p)
	if err != nil {
		t.Fatal(err)
	}
	src := sources[c.Subjects[0].SourceDigest]
	if err := VerifyEnginePolicy(p, applied, src); err != nil {
		t.Fatal(err)
	}
	x := clone(c)
	assessment.Map(assessment.At(x.EnginePolicies[0], "metadata", "annotations"))[targeting.AnnotationParameters] = `{"allowedRegistries":["evil.example"]}`
	edited, err := targeting.AppliedContribution(x.EnginePolicies[0])
	if err != nil {
		t.Fatal(err)
	}
	if VerifyEnginePolicy(x.EnginePolicies[0], edited, src) == nil {
		t.Fatal("an engine policy whose recorded parameters differ from its rendered variable verified")
	}
}
