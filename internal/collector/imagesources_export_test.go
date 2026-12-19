package collector

// C2P export and replay of the image-source bundle
// (expand-workload-policy-bundles task 3.4), cluster-free.
//
// konstapel-image-sources is built from this checkout's definition.json and
// frozen exactly as a run freezes an applied OCI bundle. One Audit binding
// contributes its two single-validation policies; the registry check is
// delivered with a typed allowedRegistries profile parameter, the digest
// check without parameters. The subjects are the outcome matrix of
// TestLiveBundlesImageSourcesMatrix (both pass, each check as the sole
// failure, both fail and an explicitly Windows workload) as a Pod and a
// Deployment. Their reports carry the per-check outcomes that the live test
// shows Kyverno producing: one PolicyReport per subject, one unindexed result
// per engine policy. The package records its frozen evaluation inputs and
// its frozen parameters, so replay re-evaluates it offline and re-renders
// every engine policy from the packaged content. Everything is
// deterministic, so no saved fixture is needed.

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	imageDefinition = "bundles/konstapel-image-sources/definition.json"
	imageRegistry   = "restrict-image-registries"
	imageDigest     = "require-image-digest"
	// imageProfileParameters is the allowlist as a profile writes it:
	// unsorted and with a duplicate. Delivery renders its canonical form.
	imageProfileParameters   = `{"allowedRegistries":["trusted.example","registry.example.com:5000","trusted.example"]}`
	imageCanonicalParameters = `{"allowedRegistries":["registry.example.com:5000","trusted.example"]}`
	// imageAllowlistLiteral is the CEL literal delivery renders.
	imageAllowlistLiteral = `["registry.example.com:5000", "trusted.example"]`
)

var imageChecks = []string{imageRegistry, imageDigest}

// imageMappings is the reviewed partial mapping table, statement -> checks.
var imageMappings = map[string][]string{
	"cm-6_smt.b": {imageDigest, imageRegistry},
	"cm-7_smt.b": {imageRegistry},
}

func imageCases() []splitCase {
	return []splitCase{
		{name: "both-pass"},
		{name: "registry-fail", fails: []string{imageRegistry}},
		{name: "digest-fail", fails: []string{imageDigest}},
		{name: "both-fail", fails: slices.Clone(imageChecks)},
		{name: "windows", windows: true},
	}
}

func newImageFixture(t *testing.T) splitFixture {
	t.Helper()
	dir, f := frozenDefinition(t, imageDefinition, "0.1.0")
	x := newParamCaseFixture(t, dir, f, imageCases(), map[string]json.RawMessage{imageRegistry: json.RawMessage(imageProfileParameters)})
	x.unindexed = true
	x.capture.Reports = x.reports(nil)
	if !slices.Equal(x.checks, imageChecks) {
		t.Fatalf("the bundle ships %v, want %v", x.checks, imageChecks)
	}
	return x
}

// allowlistVariable is the allowedRegistries variable expression of an
// engine policy, and whether it has one.
func allowlistVariable(p assessment.Object) (string, bool) {
	vs, _ := assessment.At(p, "spec", "variables").([]any)
	for _, v := range vs {
		if vm := assessment.Map(v); vm["name"] == "allowedRegistries" {
			return assessment.Str(vm["expression"]), true
		}
	}
	return "", false
}

// A stable mixed-outcome run exports one independently attributable
// observation per check and Linux subject, the reviewed mapping table and one
// finding per failing statement. The package freezes the canonical registry
// allowlist with the registry contribution and its rendered engine policy,
// and none with the digest check; replay re-renders both from the packaged
// content, and an edited frozen allowlist does not verify.
func TestExportImageSourcesMixedOutcomes(t *testing.T) {
	x := newImageFixture(t)
	// 2 checks x 10 subjects (5 cases as a Pod and a Deployment). Fails: two
	// subjects per case x (1 + 1 + 2). The two Windows subjects are not
	// applicable to both checks.
	const subjects, fails, notApplicable = 10, 8, 4
	const expected = 2 * subjects
	ev, req, _ := hostExport(t, x, x.capture, nil)
	want := publication.OutcomeCounts{Pass: expected - fails - notApplicable, Fail: fails, NotApplicable: notApplicable}
	if len(x.capture.Expected) != expected || ev.Evidence.Completeness != publication.Complete || ev.Evidence.Expected != expected || ev.Evidence.Missing != 0 || ev.Outcomes != want {
		t.Fatalf("%d expected, evidence %+v outcomes %+v, want complete %d with %+v", len(x.capture.Expected), ev.Evidence, ev.Outcomes, expected, want)
	}

	member := filepath.Join(req.Out, filepath.FromSlash(publication.ContentPath(x.frozen.Identity.Digests.OCI)))
	mapped := controlStatements(t, mustRead(t, filepath.Join(member, "content/image-sources/component-definition.json")))
	byStatement := map[string][]string{}
	for check, sts := range mapped {
		for _, st := range sts {
			byStatement[st] = append(byStatement[st], check)
		}
	}
	for st := range byStatement {
		slices.Sort(byStatement[st])
	}
	if len(byStatement) != len(imageMappings) {
		t.Errorf("packaged mapping %v, want %v", byStatement, imageMappings)
	}
	for st, checks := range imageMappings {
		if !slices.Equal(byStatement[st], checks) {
			t.Errorf("%s maps %v, want %v", st, byStatement[st], checks)
		}
	}

	by, desc := oscalSubjects(t, req.Out)
	if len(by) != len(x.checks) {
		t.Fatalf("observations for %d checks, want %d", len(by), len(x.checks))
	}
	results := map[string]int{} // report / result index -> subjects
	for _, ch := range x.checks {
		c := x.contrib[ch]
		if len(by[ch]) != subjects-2 {
			t.Errorf("%s: %d subjects, want %d", ch, len(by[ch]), subjects-2)
		}
		if !strings.Contains(desc[ch], "out of scope (declares Windows)") {
			t.Errorf("%s does not state that the Windows subjects are out of scope", ch)
		}
		seen := map[string]bool{}
		for _, s := range by[ch] {
			p := func(name string) string { v, _ := prop(s, name); return v }
			uid := p("resource-uid")
			sc, ok := x.caseOf[uid]
			if !ok || seen[uid] || sc.windows {
				t.Errorf("%s: unexpected, repeated or Windows subject %s", ch, uid)
				continue
			}
			seen[uid] = true
			if p("evidence-state") != string(Attributable) || p("binding-uid") != splitBinding || p("enforcement-revision") != c.Revision ||
				p("engine-policy") != targeting.PolicyName(c) || p("validation-index") != "0" || p("source-report-uid") != "report-"+uid {
				t.Errorf("%s %s: not attributed to its own policy, revision, binding, index 0 and report: %v", ch, uid, s["props"])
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
	}
	if len(results) != expected-notApplicable {
		t.Errorf("%d distinct report results, want %d", len(results), expected-notApplicable)
	}
	for r, n := range results {
		if n != 1 {
			t.Errorf("report result %s backs %d subjects, want 1", r, n)
		}
	}
	targets := hostFindings(t, req.Out)
	for st := range imageMappings {
		if !slices.Equal(targets[st], []string{"not-satisfied"}) {
			t.Errorf("findings for %s: %v, want one not-satisfied", st, targets[st])
		}
	}
	for id := range targets {
		if _, ok := imageMappings[id]; !ok {
			t.Errorf("finding targets unmapped %s", id)
		}
	}

	// The frozen parameters.
	doc, err := ReadCapture(mustRead(t, filepath.Join(req.Out, CaptureFile)), installedReaders)
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := doc.Frozen()
	if err != nil {
		t.Fatal(err)
	}
	c := frozen.Capture
	if c.Contributions[0].Revision == c.Contributions[1].Revision || c.Contributions[0].ConfigurationDigest == c.Contributions[1].ConfigurationDigest {
		t.Errorf("the two checks share a revision or configuration: %+v", c.Contributions)
	}
	for _, cb := range c.Contributions {
		var policy assessment.Object
		for _, p := range c.EnginePolicies {
			if assessment.Str(assessment.At(p, "metadata", "name")) == targeting.PolicyName(cb) {
				policy = p
			}
		}
		if policy == nil {
			t.Fatalf("the capture has no engine policy %s", targeting.PolicyName(cb))
		}
		annotation, recorded := assessment.Map(assessment.At(policy, "metadata", "annotations"))[targeting.AnnotationParameters]
		variable, hasVariable := allowlistVariable(policy)
		switch cb.Policy {
		case imageRegistry:
			if string(cb.Parameters) != imageCanonicalParameters || annotation != imageCanonicalParameters || variable != imageAllowlistLiteral {
				t.Errorf("registry check freezes parameters %s, annotation %v and variable %q, want %s rendered as %s",
					cb.Parameters, annotation, variable, imageCanonicalParameters, imageAllowlistLiteral)
			}
		case imageDigest:
			if len(cb.Parameters) != 0 || recorded || hasVariable {
				t.Errorf("digest check freezes parameters %s, annotation %v, variable %v; it has no parameter", cb.Parameters, recorded, hasVariable)
			}
		}
	}
	sources, err := PackageSources(req.Out, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnginePolicies(c, sources); err != nil {
		t.Fatalf("the frozen engine policies do not re-render from the packaged content: %v", err)
	}
	for name, edit := range map[string]func(*CaptureV2){
		"another frozen allowlist": func(c *CaptureV2) {
			for i := range c.Contributions {
				if c.Contributions[i].Policy == imageRegistry {
					c.Contributions[i].Parameters = json.RawMessage(`{"allowedRegistries":["evil.example"]}`)
				}
			}
		},
		"a widened rendered allowlist": func(c *CaptureV2) {
			for _, p := range c.EnginePolicies {
				vs, _ := assessment.At(p, "spec", "variables").([]any)
				for _, v := range vs {
					if vm := assessment.Map(v); vm["name"] == "allowedRegistries" {
						vm["expression"] = `["evil.example", "registry.example.com:5000", "trusted.example"]`
					}
				}
			}
		},
		"parameters on the digest check": func(c *CaptureV2) {
			for i := range c.Contributions {
				if c.Contributions[i].Policy == imageDigest {
					c.Contributions[i].Parameters = json.RawMessage(imageCanonicalParameters)
				}
			}
		},
	} {
		x := clone(c)
		edit(&x)
		if raw, _ := json.Marshal(x); bytes.Equal(raw, mustJSON(t, c)) {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if VerifyEnginePolicies(x, sources) == nil {
			t.Errorf("%s: the edited capture verified", name)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Findings come only from failing checks, once per statement: with both
// checks passing no finding claims a statement, and when only the digest
// check fails only cm-6_smt.b gets a finding.
func TestExportImageSourcesSharedStatementOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fails []string
		want  map[string][]string
	}{
		{"both pass", nil, map[string][]string{}},
		{"only digest fails", []string{imageDigest}, map[string][]string{"cm-6_smt.b": {"not-satisfied"}}},
		{"only registry fails", []string{imageRegistry}, map[string][]string{"cm-6_smt.b": {"not-satisfied"}, "cm-7_smt.b": {"not-satisfied"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newImageFixture(t)
			for uid, c := range x.caseOf {
				c.fails = nil
				if c.name == "both-fail" {
					c.fails = tc.fails
				}
				x.caseOf[uid] = c
			}
			x.capture.Reports = x.reports(nil)
			ev, req, _ := hostExport(t, x, x.capture, nil)
			if ev.Evidence.Completeness != publication.Complete || ev.Outcomes.Fail != 2*len(tc.fails) {
				t.Fatalf("evidence %+v outcomes %+v", ev.Evidence, ev.Outcomes)
			}
			if got := hostFindings(t, req.Out); len(got) != len(tc.want) {
				t.Errorf("findings %v, want %v", got, tc.want)
			} else {
				for st, states := range tc.want {
					if !slices.Equal(got[st], states) {
						t.Errorf("findings for %s: %v, want %v", st, got[st], states)
					}
				}
			}
		})
	}
}

// The #362 gate: a missing passing or failing sibling result, a missing
// report and stale evidence stay Missing or Rejected without an outcome in
// the exported package, and the other check keeps its own outcome.
func TestExportImageSourcesIncompleteEvidence(t *testing.T) {
	testCaseIncompleteEvidence(t, newImageFixture(t), "registry-fail", "both-pass", imageDigest, imageRegistry)
}
