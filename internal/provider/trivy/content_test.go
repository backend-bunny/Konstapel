package trivy_test

// Task 1.5: Trivy's two checks and its minimumSeverity parameter, expressed
// in the shared reporting-only check content of add-assessment-provider-contract
// group 6 (Decision 8 there) and judged by the shared Registry.Select. Nothing
// here is a Trivy format, validator or registry: the bundle is built by the
// provider-neutral bundletest.Reporting and validated by bundle.ValidateContent.
// Task 2.1 replaced the test-local candidate descriptor with trivy.Descriptor();
// task 5.3 replaced the test-built definitions with the real files of
// bundles/konstapel-trivy-image-checks/content/checks.
// It is not registered in installed.Registry() (task 2.1 gates that on the
// live group of task 6.2), so production compatibility still refuses the
// contract; these tests use a registry built with it.
//
// The descriptor has one check kind per check. That is what lets the shared
// seams express the two checks without a Trivy-specific convention; see
// TestOneTrivyKindWouldAcceptAnIgnoredThreshold for why one shared kind does not.

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The check names are content's choice; the kinds are the descriptor's.
const (
	checkAPIVersion = trivy.CheckAPIVersion
	coverageKind    = trivy.CoverageKind
	exposureKind    = trivy.ExposureKind
	coverageCheck   = "trivy-image-scan-coverage"
	exposureCheck   = "trivy-image-vulnerability-exposure"
)

func reportingKind(kind string, params provider.ParameterContract) provider.CheckKind {
	return provider.CheckKind{Kind: kind, Delivery: false, Modes: []v1alpha1.EnforcementMode{v1alpha1.ModeAudit}, Parameters: params}
}

func registryWith(t *testing.T, d provider.Descriptor) *provider.Registry {
	t.Helper()
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), d)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// checksDir holds the real check definitions of the Trivy bundle (task 5.3):
// ordinary shared reporting-only check documents, one file per check, named
// by the check. Task 5.4 packages them; nothing here is a Trivy format.
const checksDir = "../../../bundles/konstapel-trivy-image-checks/content/checks"

// checkFile reads one real check definition.
func checkFile(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(checksDir, name+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func trivyChecks(t *testing.T) []bundletest.ReportingCheck {
	t.Helper()
	return []bundletest.ReportingCheck{
		{Name: coverageCheck, Definition: checkFile(t, coverageCheck)},
		{Name: exposureCheck, Definition: checkFile(t, exposureCheck)},
	}
}

// trivyBundle builds and unpacks a reporting-only bundle through the shared
// bundle tooling and validates it with the shared content validator.
func trivyBundle(t *testing.T, checks []bundletest.ReportingCheck) (*bundle.Descriptor, map[string][]byte, error) {
	t.Helper()
	a, err := bundletest.Reporting("../../..", bundletest.ReportingOptions{Name: "trivy-image-checks", Contract: trivy.Contract, Checks: checks})
	if err != nil {
		t.Fatal(err)
	}
	d, files, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPayload(files); err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for p, f := range files {
		out[p] = f.Data
	}
	return d, out, bundle.ValidateContent(d, files)
}

// Both checks are ordinary reporting-only check definitions in the shared
// payload: the shared validator accepts them, each names its own declared
// kind, the expected resources are namespaced workloads, nothing in content
// carries or declares the threshold, and compatibility comes from the
// selectable contracts alone.
func TestTrivyChecksAreSharedReportingContent(t *testing.T) {
	d, files, err := trivyBundle(t, trivyChecks(t))
	if err != nil {
		t.Fatalf("shared validation rejects the Trivy checks: %v", err)
	}
	if d.Format != bundle.FormatV1 || d.Compatibility.Provider != trivy.Contract || len(d.Policies) != 2 {
		t.Fatalf("descriptor: format %s provider %s policies %d", d.Format, d.Compatibility.Provider, len(d.Policies))
	}
	desc := trivy.Descriptor()
	want := map[string]string{coverageCheck: coverageKind, exposureCheck: exposureKind}
	for _, p := range d.Policies {
		if p.ParameterSchema != "" {
			t.Errorf("%s declares a content parameter schema %s; the threshold's contract is the descriptor's", p.Name, p.ParameterSchema)
		}
		def, err := bundle.ParseCheckDefinition(files[p.Path])
		if err != nil {
			t.Fatal(err)
		}
		if def.Metadata.Name != p.Name || def.CheckKind() != want[p.Name] {
			t.Errorf("%s: name %s kind %s, want kind %s", p.Name, def.Metadata.Name, def.CheckKind(), want[p.Name])
		}
		if !slices.ContainsFunc(desc.Checks, func(k provider.CheckKind) bool { return k.Kind == def.CheckKind() }) {
			t.Errorf("%s: kind %s is not declared by trivy.Descriptor()", p.Name, def.CheckKind())
		}
		var gvrs []schema.GroupVersionResource
		for _, r := range def.Spec.Resources {
			gvrs = append(gvrs, schema.GroupVersionResource{Group: r.Group, Version: r.Version, Resource: r.Resource})
		}
		if s := targeting.CheckScopeOf(gvrs, targeting.StandardWorkloadScopes); s != targeting.ScopeNamespaced {
			t.Errorf("%s: scope %s, want %s", p.Name, s, targeting.ScopeNamespaced)
		}
	}
	for path, raw := range files {
		if strings.Contains(string(raw), "minimumSeverity") {
			t.Errorf("%s carries the threshold; it belongs to the profile, validated against the descriptor", path)
		}
	}

	if v := (content.Compatibility{Controller: "0.3.0", Providers: installed.Registry().Contracts()}).Check(d); v.Compatible {
		t.Error("the production registry accepts konstapel-trivy/v1 before registration (task 2.1 defers it to the 6.2 live group)")
	}
	if v := (content.Compatibility{Controller: "0.3.0", Providers: registryWith(t, desc).Contracts()}).Check(d); !v.Compatible {
		t.Errorf("a registry with trivy.Descriptor() rejects the content: %v", v.Reasons)
	}
}

// The threshold cannot hide in content: a value or a content schema is the
// shared validator's existing rejection, not a Trivy rule.
func TestTrivyThresholdIsNotContent(t *testing.T) {
	withValue := trivyChecks(t)
	withValue[1].Definition += "  minimumSeverity: Critical\n"
	withSchema := trivyChecks(t)
	withSchema[1].ParameterSchema = string(trivy.MinimumSeveritySchema())
	for name, c := range map[string]struct {
		checks []bundletest.ReportingCheck
		want   string
	}{
		"threshold value in the definition": {withValue, "field minimumSeverity not found"},
		"content parameter schema":          {withSchema, "declares no parameter schema"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := trivyBundle(t, c.checks); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func params(raw string) *apiextensionsv1.JSON {
	if raw == "" {
		return nil
	}
	return &apiextensionsv1.JSON{Raw: []byte(raw)}
}

func selection(mode v1alpha1.EnforcementMode, coverage, exposure string) provider.Selection {
	return provider.Selection{Provider: trivy.Contract, Mode: mode, Checks: []provider.CheckSelection{
		{Name: coverageCheck, Kind: coverageKind, Parameters: params(coverage)},
		{Name: exposureCheck, Kind: exposureKind, Parameters: params(exposure)},
	}}
}

type rejection struct {
	Check  string
	Reason provider.SelectionReason
}

func rejections(t *testing.T, r *provider.Registry, sel provider.Selection) []rejection {
	t.Helper()
	plan, errs := r.Select(sel)
	if plan != nil {
		t.Fatalf("a rejected selection has a plan: %+v", plan)
	}
	var out []rejection
	for _, e := range errs {
		out = append(out, rejection{e.Check, e.Reason})
	}
	return out
}

// minimumSeverity is the exposure kind's descriptor schema, applied by the
// shared selection: valid thresholds give a reporting-only Audit plan, and
// anything else is an existing selection reason mapped to an existing
// binding reason.
func TestTrivyMinimumSeverityIsADescriptorParameter(t *testing.T) {
	r := registryWith(t, trivy.Descriptor())
	for _, exposure := range []string{"", `{}`, `{"minimumSeverity":"Low"}`, `{"minimumSeverity":"Medium"}`, `{"minimumSeverity":"High"}`, `{"minimumSeverity":"Critical"}`} {
		plan, errs := r.Select(selection(v1alpha1.ModeAudit, "", exposure))
		if len(errs) > 0 || plan.Provider != trivy.Contract || plan.Delivery || len(plan.Checks) != 2 {
			t.Errorf("exposure parameters %q: plan %+v, errors %v", exposure, plan, errs)
		}
	}

	invalid := rejection{exposureCheck, provider.ReasonInvalidParameters}
	for _, bad := range []string{`{"minimumSeverity":"HIGH"}`, `{"minimumSeverity":"Unknown"}`, `{"minimumSeverity":"None"}`,
		`{"minimumSeverity":3}`, `{"minimumSeverity":"High","ignoreUnfixed":true}`, `[]`} {
		if got := rejections(t, r, selection(v1alpha1.ModeAudit, "", bad)); !slices.Equal(got, []rejection{invalid}) {
			t.Errorf("exposure parameters %s: %v", bad, got)
		}
	}
	// The coverage kind accepts no parameters: a threshold on it is
	// rejected, never silently ignored.
	if got := rejections(t, r, selection(v1alpha1.ModeAudit, `{"minimumSeverity":"High"}`, "")); !slices.Equal(got, []rejection{{coverageCheck, provider.ReasonInvalidParameters}}) {
		t.Errorf("threshold on coverage: %v", got)
	}
	if got := rejections(t, r, selection(v1alpha1.ModeDeny, "", "")); !slices.Equal(got, []rejection{
		{coverageCheck, provider.ReasonUnsupportedMode}, {exposureCheck, provider.ReasonUnsupportedMode}}) {
		t.Errorf("Deny: %v", got)
	}
	mixed := selection(v1alpha1.ModeAudit, "", "")
	mixed.Checks = append(mixed.Checks, provider.CheckSelection{Name: "disallow-privileged-containers", Kind: kyverno.CheckKind})
	if got := rejections(t, r, mixed); !slices.Contains(got, rejection{"", provider.ReasonMixedProviders}) {
		t.Errorf("mixed Trivy and Kyverno checks: %v", got)
	}

	// Through the resolver's selector, each reaches an existing binding reason.
	sel := r.TargetingSelector()
	for name, c := range map[string]struct {
		req  targeting.SelectionRequest
		want targeting.Reason
	}{
		"Deny":          {targeting.SelectionRequest{Provider: trivy.Contract, Mode: v1alpha1.ModeDeny, Checks: []targeting.SelectedCheck{{Name: exposureCheck, Kind: exposureKind}}}, v1alpha1.ReasonInvalidConfiguration},
		"bad threshold": {targeting.SelectionRequest{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit, Checks: []targeting.SelectedCheck{{Name: exposureCheck, Kind: exposureKind, Parameters: params(`{"minimumSeverity":"Severe"}`)}}}, v1alpha1.ReasonInvalidConfiguration},
		"mixed":         {targeting.SelectionRequest{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit, Checks: []targeting.SelectedCheck{{Name: exposureCheck, Kind: exposureKind}, {Name: "disallow-privileged-containers", Kind: kyverno.CheckKind}}}, v1alpha1.ReasonInvalidConfiguration},
		"unknown kind":  {targeting.SelectionRequest{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit, Checks: []targeting.SelectedCheck{{Name: exposureCheck, Kind: checkAPIVersion + "/ImageSignature"}}}, v1alpha1.ReasonUnsupportedScope},
	} {
		v := sel(c.req)
		if v.Delivery || len(v.Errors) == 0 || !slices.ContainsFunc(v.Errors, func(e targeting.ResolutionError) bool { return e.Reason == c.want }) {
			t.Errorf("%s: verdict %+v, want reason %s", name, v, c.want)
		}
	}
	if v := sel(targeting.SelectionRequest{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit, Checks: []targeting.SelectedCheck{
		{Name: coverageCheck, Kind: coverageKind}, {Name: exposureCheck, Kind: exposureKind, Parameters: params(`{"minimumSeverity":"Medium"}`)}}}); len(v.Errors) > 0 || v.Delivery {
		t.Errorf("valid Trivy selection: %+v", v)
	}
}

// The design's original wording, one check kind owning both logical checks,
// also fits the content format, but then the descriptor schema is the
// contract of both checks: selection accepts a threshold on the coverage check
// that its evaluation would ignore, and the evaluator could tell the checks
// apart only by their content-chosen names. Both would be a Trivy-specific
// convention beside the shared format, so task 2.1 declares one kind per check.
func TestOneTrivyKindWouldAcceptAnIgnoredThreshold(t *testing.T) {
	const shared = checkAPIVersion + "/ImageVulnerability"
	d := trivy.Descriptor()
	d.Checks = []provider.CheckKind{reportingKind(shared, provider.ParameterContract{Source: provider.ParametersFromDescriptor, Schema: trivy.MinimumSeveritySchema()})}
	r := registryWith(t, d)
	plan, errs := r.Select(provider.Selection{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit, Checks: []provider.CheckSelection{
		{Name: coverageCheck, Kind: shared, Parameters: params(`{"minimumSeverity":"Critical"}`)},
		{Name: exposureCheck, Kind: shared},
	}})
	if len(errs) > 0 || plan == nil {
		t.Fatalf("plan %+v, errors %v", plan, errs)
	}
	// The plan, like the definitions, holds only the names and the one kind:
	// nothing a shared seam carries says which check is coverage.
	if len(plan.Checks) != 2 || plan.Checks[0].Kind != shared || plan.Checks[1].Kind != shared {
		t.Fatalf("plan checks %+v", plan.Checks)
	}
}

// The real definition files are exactly the two checks: one file per check
// kind, named by the check, parsed by the shared strict parser, with the
// kind its descriptor declares, expecting only namespaced workload owners
// and carrying nothing the shared format does not define (the threshold, a
// schema, an image or a command would each be rejected, see
// TestTrivyThresholdIsNotContent).
func TestTrivyDefinitionFilesAreTheTwoChecks(t *testing.T) {
	entries, err := os.ReadDir(checksDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{coverageCheck + ".yaml", exposureCheck + ".yaml"}; !slices.Equal(names, want) {
		t.Fatalf("definition files %v, want %v", names, want)
	}
	desc := trivy.Descriptor()
	r := registryWith(t, desc)
	want := map[string]string{coverageCheck: coverageKind, exposureCheck: exposureKind}
	for name, kind := range want {
		def, err := bundle.ParseCheckDefinition([]byte(checkFile(t, name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if def.CheckKind() != kind || def.Metadata.Name != name {
			t.Errorf("%s: kind %s name %s", name, def.CheckKind(), def.Metadata.Name)
		}
		// The kind the resolver reads from the content selects the plan.
		plan, errs := r.Select(provider.Selection{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit,
			Checks: []provider.CheckSelection{{Name: name, Kind: def.CheckKind()}}})
		if len(errs) > 0 || plan == nil || len(plan.Checks) != 1 || plan.Delivery {
			t.Errorf("%s: plan %+v, errors %v", name, plan, errs)
		}
		// An undeclared kind in otherwise identical content validates as
		// data, then selection rejects it: content never defines a kind.
		other := strings.Replace(checkFile(t, name), "kind: "+kind[strings.LastIndex(kind, "/")+1:], "kind: ImageSignature", 1)
		d, files, err := trivyBundle(t, []bundletest.ReportingCheck{{Name: name, Definition: other}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		def, err = bundle.ParseCheckDefinition(files[d.Policies[0].Path])
		if err != nil {
			t.Fatal(err)
		}
		if got := rejections(t, r, provider.Selection{Provider: trivy.Contract, Mode: v1alpha1.ModeAudit,
			Checks: []provider.CheckSelection{{Name: name, Kind: def.CheckKind()}}}); !slices.Equal(got, []rejection{{name, provider.ReasonUnsupportedCheck}}) {
			t.Errorf("%s with an undeclared kind: %v", name, got)
		}
	}
}

// Task 5.3 adds no Trivy-specific bundle format, validator or executable:
// the provider package takes no part in bundle parsing (it does not import
// the bundle packages), no command or script is named for Trivy bundles, and
// the bundle's only code is shared.
func TestNoTrivySpecificBundleFormatValidatorOrExecutable(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_test.go") || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if strings.Contains(imp.Path.Value, "/internal/bundle") {
				t.Errorf("%s imports %s: bundle content is judged by the shared tooling, not by the provider package", e.Name(), imp.Path.Value)
			}
		}
	}
	for _, dir := range []string{"../../../cmd", "../../../scripts/bundles"} {
		es, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if strings.Contains(strings.ToLower(e.Name()), "trivy") {
				t.Errorf("%s/%s: a Trivy-specific executable or bundle script", dir, e.Name())
			}
		}
	}
	// The bundle directory holds data only: no code, no scripts.
	err = filepath.WalkDir("../../../bundles/konstapel-trivy-image-checks", func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			switch filepath.Ext(p) {
			case ".yaml", ".json":
			default:
				t.Errorf("%s: bundle sources are declarative YAML or JSON only", p)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
