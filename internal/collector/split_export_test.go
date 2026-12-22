package collector

// C2P export of the split hardening revision (split-hardening-policy-validations
// task 3.2), cluster-free.
//
// konstapel-linux-hardening 0.2.0 is built from this checkout's
// definition.json and frozen exactly as a run freezes an applied OCI bundle.
// One Audit binding contributes its seven single-validation policies; every
// engine policy is rendered from the frozen variant and the capture is frozen
// through FreezeScope, the production Kyverno inventory path. The subjects are
// the outcome matrix of TestLiveBundlesHardeningSplitMatrix (both pass, first
// fails, second fails, both fail for each split pair) as a Pod and a
// Deployment, plus an explicitly Windows Pod and Deployment. Their reports
// carry the per-check outcomes that the live test (3.1) shows Kyverno producing
// for these cases: one PolicyReport per subject, one result per engine policy.
// The tests then read the published package back. Everything is
// deterministic, so no saved fixture is needed.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	splitDefinition = "bundles/konstapel-linux-hardening/definition.json"
	splitVariants   = "content/linux-hardening/split/variants.json"
	// splitOriginalMapping maps the original (vendored, 0.1.0) checks.
	splitOriginalMapping = "content/linux-hardening/component-definition.json"
	splitCluster         = "kube-system:split-fixture"
	splitBinding         = "uid-sm-audit"
	splitNamespaceUID    = "uid-sm-audit-ns"
	// privilegedCheck has no Windows guard (upstream policy): it assesses
	// Windows workloads too.
	privilegedCheck = "disallow-privileged-containers"
)

// splitPairs are the split checks by original policy: validation 0, then 1.
var splitPairs = map[string][2]string{
	"disallow-capabilities-strict": {"require-drop-all-capabilities", "restrict-added-capabilities"},
	"restrict-seccomp-strict":      {"restrict-pod-seccomp-profile", "require-container-seccomp-profile"},
}

// splitCase is one outcome combination: the checks it fails.
type splitCase struct {
	name    string
	fails   []string
	windows bool
}

func splitCases() []splitCase {
	caps, sec := splitPairs["disallow-capabilities-strict"], splitPairs["restrict-seccomp-strict"]
	return []splitCase{
		{name: "both-pass"},
		{name: "caps-first-fail", fails: []string{caps[0]}},
		{name: "caps-second-fail", fails: []string{caps[1]}},
		{name: "caps-both-fail", fails: []string{caps[0], caps[1]}},
		{name: "seccomp-first-fail", fails: []string{sec[0]}},
		{name: "seccomp-second-fail", fails: []string{sec[1]}},
		{name: "seccomp-both-fail", fails: []string{sec[0], sec[1]}},
		{name: "windows", windows: true},
	}
}

// splitFixture is the frozen 0.2.0 bundle, a closed capture of the matrix
// over it, and the subjects' cases.
type splitFixture struct {
	dir     string
	frozen  *bundle.Frozen
	checks  []string                          // logical checks, in definition order
	contrib map[string]targeting.Contribution // by logical check
	capture CaptureV2
	caseOf  map[string]splitCase // workload UID -> case
	at      time.Time            // source evaluation time of every result
	// unindexed results carry no cel.validationIndex, as Kyverno 1.19.2
	// background reports for the single-validation split policies do
	// (TestLiveBundlesHardeningSplitMatrix).
	unindexed bool
}

func splitBundle(t *testing.T) (string, *bundle.Frozen) {
	t.Helper()
	return frozenDefinition(t, splitDefinition, "0.2.0")
}

// frozenDefinition builds the bundle definition at path from this checkout,
// requires its version, and freezes it exactly as a run freezes an applied
// OCI bundle.
func frozenDefinition(t *testing.T, path, version string) (string, *bundle.Frozen) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repo(t), path))
	if err != nil {
		t.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		t.Fatal(err)
	}
	def.Source.Revision = strings.Repeat("e", 40)
	a, err := bundle.Build(def, os.DirFS(repo(t)), time.Date(2026, 11, 13, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if a.Descriptor.Version != version {
		t.Fatalf("%s builds %s@%s, want %s", path, a.Descriptor.Name, a.Descriptor.Version, version)
	}
	dir := filepath.Join(t.TempDir(), "frozen")
	f, err := bundle.WriteFrozen(dir, a.Manifest, a.Layer, bundletest.Identity(a, "rule-rev-1", "trust-rev-1", time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatal(err)
	}
	return dir, f
}

func splitWorkload(kind, name, uid string, windows bool) (ListedObject, error) {
	spec := assessment.Object{"containers": []any{assessment.Object{"name": "c", "image": "registry.example/app:1"}}}
	if windows {
		spec["os"] = assessment.Object{"name": "windows"}
	}
	meta := assessment.Object{"name": name, "namespace": "sm-audit", "uid": uid, "labels": assessment.Object{"app": name}}
	switch kind {
	case "Pod":
		return ListedObject{Resource: "/v1/pods", NamespaceUID: splitNamespaceUID,
			Object: assessment.Object{"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}}, nil
	case "Deployment":
		return ListedObject{Resource: "apps/v1/deployments", NamespaceUID: splitNamespaceUID,
			Object: assessment.Object{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta,
				"spec": assessment.Object{"replicas": float64(0), "template": assessment.Object{"metadata": assessment.Object{"labels": assessment.Object{"app": name}}, "spec": spec}}}}, nil
	}
	return ListedObject{}, fmt.Errorf("kind %s", kind)
}

func newSplitFixture(t *testing.T) splitFixture {
	t.Helper()
	dir, f := splitBundle(t)
	return newCaseFixture(t, dir, f, splitCases())
}

// newCaseFixture is one Audit binding over every policy of the frozen bundle
// f, and each case as a Pod and a Deployment in its selected namespace.
func newCaseFixture(t *testing.T, dir string, f *bundle.Frozen, cases []splitCase) splitFixture {
	t.Helper()
	return newParamCaseFixture(t, dir, f, cases, nil)
}

// newParamCaseFixture is newCaseFixture with profile parameters by policy,
// as a profile writes them. A policy with a parameter schema under the
// generic parameter contract is delivered and rendered with its canonical
// effective parameters, which its configuration digest covers, as delivery
// does.
func newParamCaseFixture(t *testing.T, dir string, f *bundle.Frozen, cases []splitCase, params map[string]json.RawMessage) splitFixture {
	t.Helper()
	x := splitFixture{dir: dir, frozen: f, contrib: map[string]targeting.Contribution{}, caseOf: map[string]splitCase{}}
	namespaces := []targeting.Namespace{
		{Name: "sm-audit", UID: splitNamespaceUID, Labels: map[string]string{"env": "sm-audit"}},
		{Name: "other", UID: "uid-other-ns", Labels: map[string]string{"env": "other"}},
	}
	selector := v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"env": "sm-audit"}}
	var subjects []targeting.EvidenceSubject
	var rendered []assessment.Object
	// Content with named baselines is applied under the one baseline that
	// it declares, as a profile names it.
	var baseline string
	switch len(f.Descriptor.Baselines) {
	case 0:
	case 1:
		baseline = f.Descriptor.Baselines[0].Name
	default:
		t.Fatalf("frozen bundle declares %d baselines; the fixture applies one", len(f.Descriptor.Baselines))
	}
	for _, p := range f.Descriptor.Policies {
		if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name {
			t.Fatalf("%s policy %s declares checks %+v, want exactly itself", f.Identity.Version, p.Name, p.Checks)
		}
		file, ok := f.Payload[p.Path]
		if !ok {
			t.Fatalf("frozen bundle lacks %s", p.Path)
		}
		m, err := targeting.ParsePolicyManifest(file.Data)
		if err != nil {
			t.Fatal(err)
		}
		pp := v1alpha1.ProfilePolicy{Name: p.Name}
		src := targeting.PolicySource{Manifest: m, SourceDigest: "sha256:" + assessment.Hash(file.Data)}
		var effective json.RawMessage
		var cfg string
		if f.Descriptor.ParameterContract != "" {
			src.ParametersValidated, src.ParameterContract = true, f.Descriptor.ParameterContract
		}
		if raw, ok := params[p.Name]; ok {
			pp.Parameters = &apiextensionsv1.JSON{Raw: raw}
		}
		if p.ParameterSchema != "" {
			// The generic parameter contract: delivery renders the
			// canonical effective parameters, which the configuration
			// digest covers.
			schema, ok := f.Payload[p.ParameterSchema]
			if !ok {
				t.Fatalf("frozen bundle lacks %s", p.ParameterSchema)
			}
			src.ParameterSchema = schema.Data
			bp := targeting.BundlePolicy{Name: p.Name, Scope: targeting.ScopeNamespaced, GenericParameters: true,
				ParameterContract: src.ParameterContract, ParameterSchema: schema.Data}
			if effective, err = targeting.EffectiveParameters(bp, pp); err != nil {
				t.Fatal(err)
			}
			cfg = targeting.EffectiveConfigurationDigest(src.ParameterContract, effective, pp.Exceptions)
		} else if cfg, err = targeting.ConfigurationDigest(pp); err != nil {
			t.Fatal(err)
		}
		c := targeting.Contribution{Cluster: splitCluster, Policy: p.Name,
			Binding:    targeting.ObjectRevision{Name: "sm-audit", UID: splitBinding, Generation: 1},
			Profile:    targeting.ObjectRevision{Name: "sm-split", UID: "uid-sm-split", Generation: 1},
			BundleName: f.Identity.Name, BundleDigest: f.Identity.Digests.OCI, Baseline: baseline, ConfigurationDigest: cfg,
			Mode: v1alpha1.ModeAudit, NamespaceSelector: selector, Parameters: effective}
		c.Revision = targeting.EnforcementRevision(targeting.EnforcementInput{Cluster: c.Cluster, BindingUID: c.Binding.UID, BindingEpoch: 1,
			ProfileUID: c.Profile.UID, ProfileGeneration: 1, Policy: p.Name, BundleDigest: c.BundleDigest, ConfigurationDigest: cfg,
			Mode: c.Mode, NamespaceSelector: selector})
		u, err := targeting.Render(c, src)
		if err != nil {
			t.Fatal(err)
		}
		applied, ss, err := targeting.AppliedEvidence(u.Object, namespaces)
		if err != nil {
			t.Fatal(err)
		}
		if applied.Revision != c.Revision || len(ss) != 1 {
			t.Fatalf("%s: applied contribution %+v, subjects %+v", p.Name, applied, ss)
		}
		x.checks = append(x.checks, p.Name)
		x.contrib[p.Name] = c
		subjects = append(subjects, ss...)
		rendered = append(rendered, u.Object)
	}
	targeting.SortSubjects(subjects)

	var listed []ListedObject
	n := 0
	for _, c := range cases {
		for _, kind := range []string{"Pod", "Deployment"} {
			n++
			uid := fmt.Sprintf("uid-%02d-%s-%s", n, strings.ToLower(kind), c.name)
			o, err := splitWorkload(kind, "sm-"+c.name, uid, c.windows)
			if err != nil {
				t.Fatal(err)
			}
			listed = append(listed, o)
			x.caseOf[uid] = c
		}
	}
	// Not in any selected namespace: never expected.
	other, _ := splitWorkload("Pod", "unselected", "uid-unselected", false)
	other.NamespaceUID = "uid-other-ns"
	assessment.Map(other.Object["metadata"])["namespace"] = "other"
	listed = append(listed, other)

	started := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	c, err := FreezeScope(splitCluster, started, "sha256:"+assessment.Hash([]byte(f.Identity.Digests.OCI)), subjects, nil, rendered, listed)
	if err != nil {
		t.Fatal(err)
	}
	c.Window.Closed = started.Add(5 * time.Minute)
	c.Contributions = make([]targeting.Contribution, 0, len(x.checks))
	for _, ch := range x.checks {
		c.Contributions = append(c.Contributions, x.contrib[ch])
	}
	x.at = started.Add(time.Minute)
	x.capture = c
	x.capture.Reports = x.reports(nil)
	if err := x.capture.Validate(); err != nil {
		t.Fatal(err)
	}
	return x
}

// reports is one PolicyReport per subject with one result per engine policy,
// in check order, failing exactly the case's failing checks. skip omits a
// subject's report (by UID) or one of its results ("UID/check").
func (x splitFixture) reports(skip map[string]bool) []assessment.Object {
	var out []assessment.Object
	for _, w := range x.capture.Workloads {
		c, ok := x.caseOf[w.UID]
		if !ok || skip[w.UID] {
			continue
		}
		var rs []assessment.Object
		for _, ch := range x.checks {
			if skip[w.UID+"/"+ch] {
				continue
			}
			outcome := "pass"
			if slices.Contains(c.fails, ch) {
				outcome = "fail"
			}
			r := result(targeting.PolicyName(x.contrib[ch]), 0, w.UID, outcome, x.at)
			if x.unindexed {
				delete(r, "properties")
			}
			rs = append(rs, r)
		}
		out = append(out, report("report-"+w.UID, w.Namespace, w.UID, rs...))
	}
	return out
}

func (x splitFixture) export(t *testing.T, c CaptureV2, ev Evaluation, bs []Boundary) (ExportRequest, publication.Descriptor) {
	t.Helper()
	m := frozenMember(x.dir, x.frozen, true)
	req := exportReq(t, c, ev, repo(t))
	req.Run.BindingUID, req.Scope.BindingUID = splitBinding, splitBinding
	req.Content, req.TrustedRoot = &RunContent{Desired: &m.Ref, Members: []ContentMember{m}}, repo(t)
	if c.RecordsPayload4() {
		// Format v2 content records its named baseline, which only payload 4
		// records, with the frozen evaluation inputs of this evaluation.
		in := FreezeEvaluationInputs(maxAge, bs)
		req.Inputs = &in
	}
	d, err := Export(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if d.PackageKind != publication.KindAssessment {
		t.Fatalf("package %s: %+v", d.PackageKind, d.Diagnostic)
	}
	if err := VerifyPackage(req.Out); err != nil {
		t.Fatalf("the package does not verify offline: %v", err)
	}
	if err := VerifyContent(req.Out, d.Revisions.Content); err != nil {
		t.Fatal(err)
	}
	return req, d
}

// oscalSubjects are the package's result subjects by logical check, and
// each observation's description by check.
func oscalSubjects(t *testing.T, dir string) (map[string][]assessment.Object, map[string]string) {
	t.Helper()
	r := firstResult(t, dir)
	by, desc := map[string][]assessment.Object{}, map[string]string{}
	obs, _ := r["observations"].([]any)
	for _, o := range obs {
		om := assessment.Map(o)
		check := assessment.Str(om["title"])
		desc[check] = assessment.Str(om["description"])
		ss, _ := om["subjects"].([]any)
		for _, s := range ss {
			by[check] = append(by[check], assessment.Map(s))
		}
	}
	return by, desc
}

// controlStatements is, per check, the statements a component definition
// maps it to.
func controlStatements(t *testing.T, raw []byte) map[string][]string {
	t.Helper()
	var doc struct {
		CD struct {
			Components []struct {
				Type                   string `json:"type"`
				ControlImplementations []struct {
					ImplementedRequirements []struct {
						ControlID  string `json:"control-id"`
						Statements []struct {
							StatementID string `json:"statement-id"`
							Props       []struct{ Name, Value string }
						} `json:"statements"`
					} `json:"implemented-requirements"`
				} `json:"control-implementations"`
			} `json:"components"`
		} `json:"component-definition"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, c := range doc.CD.Components {
		for _, ci := range c.ControlImplementations {
			for _, ir := range ci.ImplementedRequirements {
				for _, s := range ir.Statements {
					for _, p := range s.Props {
						if p.Name == "Rule_Id" && !slices.Contains(out[p.Value], s.StatementID) {
							out[p.Value] = append(out[p.Value], s.StatementID)
						}
					}
				}
			}
		}
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out
}

type splitVariant struct {
	Check, File, SHA256, SourceSha256 string
	SplitFrom                         *struct {
		Check      string
		Validation int
	}
}

func readSplitVariants(t *testing.T) []splitVariant {
	t.Helper()
	var v struct{ Variants []splitVariant }
	if err := json.Unmarshal(mustRead(t, filepath.Join(repo(t), splitVariants)), &v); err != nil {
		t.Fatal(err)
	}
	return v.Variants
}

// A stable mixed-outcome run over the split revision exports, through C2P,
// one independently attributable observation per selected check and subject:
// its own engine policy, binding UID, enforcement revision, validation index
// 0 and report result. Each split check maps exactly its original
// validation's statements, with the provenance variants.json records, and
// explicitly Windows workloads are outside every Linux-only check.
func TestExportSplitHardeningMixedOutcomes(t *testing.T) {
	for _, unindexed := range []bool{true, false} {
		t.Run(map[bool]string{true: "unindexed", false: "indexed"}[unindexed], func(t *testing.T) {
			x := newSplitFixture(t)
			x.unindexed = unindexed
			x.capture.Reports = x.reports(nil)
			for _, r := range x.capture.Reports {
				for _, res := range r["results"].([]any) {
					if _, has := assessment.At(assessment.Map(res), "properties", "cel.validationIndex").(string); has == unindexed {
						t.Fatalf("result %v: cel.validationIndex present %v, want %v", res, has, !unindexed)
					}
				}
			}
			testSplitMixedOutcomes(t, x)
		})
	}
}

func testSplitMixedOutcomes(t *testing.T, x splitFixture) {
	for _, pair := range splitPairs {
		for _, ch := range pair {
			if !slices.Contains(x.checks, ch) {
				t.Fatalf("0.2.0 does not ship %s: %v", ch, x.checks)
			}
		}
	}
	// Exact expected-check count: seven checks on each of the 16 selected
	// subjects (eight cases as a Pod and a Deployment); the unselected Pod is
	// not expected. Fails: two subjects per case x (1+1+2+1+1+2). The six
	// Linux-only checks are not applicable to the two Windows subjects; the
	// privileged check assesses them and passes.
	const subjects, fails, notApplicable = 16, 16, 12
	const expected = 7 * subjects
	if len(x.checks) != 7 || len(x.capture.Expected) != expected {
		t.Fatalf("%d checks, %d expected observations, want 7 and %d", len(x.checks), len(x.capture.Expected), expected)
	}
	ev := evaluate(t, x.capture, nil, maxAge)
	want := publication.OutcomeCounts{Pass: expected - fails - notApplicable, Fail: fails, NotApplicable: notApplicable}
	if ev.Evidence.Completeness != publication.Complete || ev.Evidence.Expected != expected || ev.Evidence.Missing != 0 || ev.Outcomes != want {
		t.Fatalf("evidence %+v outcomes %+v, want complete %d with %+v", ev.Evidence, ev.Outcomes, expected, want)
	}
	req, d := x.export(t, x.capture, ev, nil)
	if d.Evidence != ev.Evidence || d.Outcomes != ev.Outcomes {
		t.Fatalf("descriptor %+v %+v, evaluation %+v %+v", d.Evidence, d.Outcomes, ev.Evidence, ev.Outcomes)
	}
	if rc := d.Revisions.Content; rc == nil || len(rc.Applied) != 1 || !rc.Applied[0].Frozen || rc.Applied[0].ManifestDigest != x.frozen.Identity.Digests.OCI {
		t.Fatalf("content %+v", d.Revisions.Content)
	}

	// The frozen package retains exactly this snapshot, in the payload the
	// capture needs (payload 4 for format v2 content with its baseline).
	doc, err := ReadCapture(mustRead(t, filepath.Join(req.Out, CaptureFile)), installedReaders)
	if err != nil {
		t.Fatal(err)
	}
	if want := FrozenPayloadVersion(x.capture); doc.Header.PayloadVersion != want {
		t.Fatalf("capture %s, want payload %d", doc.Header, want)
	}
	snap, err := ReadSnapshot(doc, installedReaders, mustRead(t, filepath.Join(req.Out, EvaluationFile)))
	if err != nil {
		t.Fatal(err)
	}
	if err := snap.Validate(); err != nil {
		t.Fatal(err)
	}
	pc, pe := snap.Capture, snap.Evaluation
	if !SameEvaluation(pe, ev) || len(pc.Expected) != expected {
		t.Fatal("the package does not retain the run's capture and evaluation")
	}
	if again, err := doc.Reevaluate(installedReaders); err != nil || !SameEvaluation(again, ev) {
		t.Fatalf("replay does not reproduce the stored evaluation: %v", err)
	}

	// Provenance: each exported check's source is the variant variants.json
	// records, its engine policy keeps the recorded upstream source, and it
	// maps exactly the statements its original validation mapped.
	member := filepath.Join(req.Out, filepath.FromSlash(publication.ContentPath(x.frozen.Identity.Digests.OCI)))
	splitMap := controlStatements(t, mustRead(t, filepath.Join(member, "content/oscal/linux-hardening/split/component-definition.json")))
	originalMap := controlStatements(t, mustRead(t, filepath.Join(repo(t), splitOriginalMapping)))
	sourceOf := map[string]string{}
	for _, v := range readSplitVariants(t) {
		if v.SplitFrom == nil || splitPairs[v.SplitFrom.Check][v.SplitFrom.Validation] != v.Check {
			t.Fatalf("variants.json %s: split provenance %+v does not name its original validation", v.Check, v.SplitFrom)
		}
		sourceOf[v.Check] = "sha256:" + v.SHA256
		if !slices.Equal(splitMap[v.Check], originalMap[v.SplitFrom.Check]) || len(splitMap[v.Check]) == 0 {
			t.Errorf("%s maps %v; its original %s validation %d maps %v", v.Check, splitMap[v.Check], v.SplitFrom.Check, v.SplitFrom.Validation, originalMap[v.SplitFrom.Check])
		}
		for _, p := range pc.EnginePolicies {
			if assessment.Str(assessment.At(p, "metadata", "name")) == targeting.PolicyName(x.contrib[v.Check]) {
				if got := assessment.Str(assessment.At(p, "metadata", "annotations", "compliance.erenius.io/source-sha256")); got != v.SourceSha256 {
					t.Errorf("%s engine policy upstream source %s, variants.json %s", v.Check, got, v.SourceSha256)
				}
			}
		}
	}
	if len(sourceOf) != 4 {
		t.Fatalf("variants.json records %d split variants, want 4", len(sourceOf))
	}
	for _, old := range []string{"disallow-capabilities-strict", "restrict-seccomp-strict"} {
		if _, ok := splitMap[old]; ok {
			t.Errorf("the 0.2.0 mapping still maps the superseded %s", old)
		}
	}
	ssp := string(mustRead(t, filepath.Join(req.Out, "system-security-plan.json")))
	for _, st := range []string{"ac-6_smt", "cm-6_smt.b", "cm-7_smt.b"} {
		if !strings.Contains(ssp, `"`+st+`"`) {
			t.Errorf("the SSP does not implement %s", st)
		}
	}

	// Attribution, per OSCAL subject.
	by, desc := oscalSubjects(t, req.Out)
	if len(by) != len(x.checks) {
		t.Fatalf("observations for %d checks, want %d", len(by), len(x.checks))
	}
	results := map[string]int{} // report / result index -> subjects
	for _, ch := range x.checks {
		c := x.contrib[ch]
		ss := by[ch]
		linuxOnly := ch != privilegedCheck
		if want := map[bool]int{true: subjects - 2, false: subjects}[linuxOnly]; len(ss) != want {
			t.Errorf("%s: %d subjects, want %d", ch, len(ss), want)
		}
		seen := map[string]bool{}
		for _, s := range ss {
			p := func(name string) string { v, _ := prop(s, name); return v }
			uid := p("resource-uid")
			sc, ok := x.caseOf[uid]
			if !ok || seen[uid] {
				t.Errorf("%s: unexpected or repeated subject %s", ch, uid)
				continue
			}
			seen[uid] = true
			if sc.windows && linuxOnly {
				t.Errorf("%s assesses Windows subject %s", ch, uid)
			}
			if p("evidence-state") != string(Attributable) || p("binding-uid") != splitBinding || p("enforcement-revision") != c.Revision ||
				p("engine-policy") != targeting.PolicyName(c) || p("validation-index") != "0" || p("mode") != string(v1alpha1.ModeAudit) ||
				p("cluster-id") != splitCluster || p("namespace-uid") != splitNamespaceUID {
				t.Errorf("%s %s: not attributed to its own policy, revision, binding and index 0: %v", ch, uid, s["props"])
			}
			if src, split := sourceOf[ch]; split && p("source-sha256") != src {
				t.Errorf("%s %s: source %s, variants.json %s", ch, uid, p("source-sha256"), src)
			}
			if p("source-report-uid") != "report-"+uid {
				t.Errorf("%s %s: from report %s", ch, uid, p("source-report-uid"))
			}
			results[p("source-report-uid")+"/"+p("source-result-index")]++
			outcome := "pass"
			if slices.Contains(sc.fails, ch) {
				outcome = "fail"
			}
			if p("source-outcome") != outcome {
				t.Errorf("%s %s (%s): outcome %q, want %q", ch, uid, sc.name, p("source-outcome"), outcome)
			}
		}
		for uid, sc := range x.caseOf {
			if sc.windows && linuxOnly && !strings.Contains(desc[ch], "out of scope (declares Windows)") {
				t.Errorf("%s does not state that Windows subject %s is out of scope", ch, uid)
			}
		}
	}
	for r, n := range results {
		if n != 1 {
			t.Errorf("report result %s backs %d subjects, want 1", r, n)
		}
	}
	if len(results) != expected-notApplicable {
		t.Errorf("%d distinct report results, want %d", len(results), expected-notApplicable)
	}

	// Findings: failing split checks are not-satisfied findings against
	// mapped statements only.
	findings, _ := firstResult(t, req.Out)["findings"].([]any)
	targets := map[string]string{}
	for _, f := range findings {
		fm := assessment.Map(f)
		targets[assessment.Str(assessment.At(fm, "target", "target-id"))] = assessment.Str(assessment.At(fm, "target", "status", "state"))
	}
	for _, st := range []string{"ac-6_smt", "cm-6_smt.b", "cm-7_smt.b"} {
		if targets[st] != "not-satisfied" {
			t.Errorf("finding for %s is %q, want not-satisfied: %v", st, targets[st], targets)
		}
	}
	for id := range targets {
		if !slices.Contains([]string{"ac-6_smt", "cm-6_smt.b", "cm-7_smt.b"}, id) {
			t.Errorf("finding targets unmapped %s", id)
		}
	}
}

// Absent, stale and changed-subject evidence over the split revision stays
// incomplete: the affected observations are never attributable and never
// exported as passes, and each split check's sibling keeps its own state.
func TestExportSplitHardeningIncompleteEvidence(t *testing.T) {
	for _, unindexed := range []bool{true, false} {
		t.Run(map[bool]string{true: "unindexed", false: "indexed"}[unindexed], func(t *testing.T) {
			x := newSplitFixture(t)
			x.unindexed = unindexed
			x.capture.Reports = x.reports(nil)
			testSplitIncompleteEvidence(t, x)
		})
	}
}

func testSplitIncompleteEvidence(t *testing.T, x splitFixture) {
	var pod, deployment Workload // the caps-second-fail Pod and Deployment
	for _, w := range x.capture.Workloads {
		if x.caseOf[w.UID].name == "caps-second-fail" {
			if strings.HasSuffix(w.Resource, "/pods") {
				pod = w
			} else {
				deployment = w
			}
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*CaptureV2) []Boundary
		// affected are the observations, by workload UID, that must not be
		// attributable, with the state they must have.
		affected map[string][]string
		state    ObservationState
	}{
		{name: "absent report", state: Missing, affected: map[string][]string{pod.UID: x.checks},
			edit: func(c *CaptureV2) []Boundary { c.Reports = x.reports(map[string]bool{pod.UID: true}); return nil }},
		{name: "absent sibling result", state: Missing, affected: map[string][]string{pod.UID: {"restrict-added-capabilities"}},
			edit: func(c *CaptureV2) []Boundary {
				c.Reports = x.reports(map[string]bool{pod.UID + "/restrict-added-capabilities": true})
				return nil
			}},
		{name: "stale evidence", state: Rejected, affected: map[string][]string{pod.UID: x.checks},
			edit: func(c *CaptureV2) []Boundary {
				// Observed continuously in this state, but evaluated longer
				// ago than the evidence-age limit.
				old := x
				old.at = c.Window.Started.Add(-maxAge - time.Hour)
				fresh := x.reports(map[string]bool{pod.UID: true})
				for _, r := range old.reports(nil) {
					if assessment.Str(assessment.At(r, "metadata", "uid")) == "report-"+pod.UID {
						fresh = append(fresh, r)
					}
				}
				c.Reports = fresh
				return []Boundary{{WorkloadUID: pod.UID, StateSHA256: pod.StateSHA256, Since: c.Window.Started.Add(-24 * time.Hour)}}
			}},
		{name: "stale targeting scope", affected: map[string][]string{},
			edit: func(c *CaptureV2) []Boundary {
				// An overlapping binding in scope could not be resolved: its
				// checks are unknown, so complete split evidence elsewhere
				// cannot make the run complete.
				c.Stale = []targeting.StaleScope{{Binding: targeting.ObjectRevision{Name: "sm-audit-overlap", UID: "uid-sm-audit-overlap", Generation: 1},
					Reason: targeting.ReasonContentUnavailable, Message: "bundle content unavailable"}}
				return nil
			}},
		{name: "subject changed mid-window", state: Unresolved, affected: map[string][]string{deployment.UID: x.checks},
			edit: func(c *CaptureV2) []Boundary {
				cur := deployment
				cur.StateSHA256 = "sha256:" + strings.Repeat("c", 64)
				c.ScopeChanges = []ScopeChange{{Kind: WorkloadUpdated, Observed: c.Window.Started.Add(2 * time.Minute), Namespace: cur.Namespace, NamespaceUID: cur.NamespaceUID, Previous: &deployment, Current: &cur}}
				return nil
			}},
		{name: "subject removed mid-window", state: Unresolved, affected: map[string][]string{pod.UID: x.checks},
			edit: func(c *CaptureV2) []Boundary {
				c.ScopeChanges = []ScopeChange{{Kind: WorkloadRemoved, Observed: c.Window.Started.Add(2 * time.Minute), Namespace: pod.Namespace, NamespaceUID: pod.NamespaceUID, Previous: &pod}}
				return nil
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := x.capture
			c.Reports = slices.Clone(c.Reports)
			bs := tc.edit(&c)
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			ev := evaluate(t, c, bs, maxAge)
			n := 0
			for _, checks := range tc.affected {
				n += len(checks)
			}
			if ev.Evidence.Completeness != publication.Incomplete || ev.Evidence.Expected != len(c.Expected) || ev.Outcomes.Pass+ev.Outcomes.Fail+ev.Outcomes.NotApplicable != len(c.Expected)-n {
				t.Fatalf("evidence %+v outcomes %+v: want incomplete with %d unattributed", ev.Evidence, ev.Outcomes, n)
			}
			req, d := x.export(t, c, ev, bs)
			if d.Evidence.Completeness != publication.Incomplete || d.Outcomes != ev.Outcomes {
				t.Fatalf("descriptor %+v %+v", d.Evidence, d.Outcomes)
			}
			by, _ := oscalSubjects(t, req.Out)
			got := 0
			for ch, ss := range by {
				for _, s := range ss {
					uid, _ := prop(s, "resource-uid")
					state, _ := prop(s, "evidence-state")
					if !slices.Contains(tc.affected[uid], ch) {
						if state != string(Attributable) {
							t.Errorf("%s %s: unaffected observation is %s", ch, uid, state)
						}
						continue
					}
					got++
					_, evaluated := prop(s, "evaluated-on")
					_, outcome := prop(s, "source-outcome")
					if state != string(tc.state) || evaluated || outcome {
						t.Errorf("%s %s: %s (evaluated %v, outcome %v), want %s without a result", ch, uid, state, evaluated, outcome, tc.state)
					}
				}
			}
			if got != n {
				t.Errorf("%d affected subjects exported, want %d", got, n)
			}
		})
	}
}
