package collector

// C2P export and replay of the host-isolation bundle
// (expand-workload-policy-bundles task 2.3), cluster-free.
//
// konstapel-host-isolation is built from this checkout's definition.json and
// frozen exactly as a run freezes an applied OCI bundle. One Audit binding
// contributes its five single-validation policies. The subjects are the
// outcome matrix of TestLiveBundlesHostIsolationMatrix (all pass, each check
// as the sole failure, mixed failures, all fail and an explicitly Windows
// workload) as a Pod and a Deployment. Their reports carry the per-check
// outcomes that the live test shows Kyverno producing for these cases: one
// PolicyReport per subject, one unindexed result per engine policy. The
// package records its frozen evaluation inputs (capture payload 3), so
// replay re-evaluates it offline. Everything is deterministic, so no saved
// fixture is needed.

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const hostDefinition = "bundles/konstapel-host-isolation/definition.json"

var hostChecks = []string{"disallow-host-network", "disallow-host-pid", "disallow-host-ipc", "disallow-host-path", "disallow-host-ports"}

// hostMappings is the owner-confirmed partial mapping table (2026-12-20),
// statement -> checks. cm-6_smt.b is shared by all five checks.
var hostMappings = map[string][]string{
	"ac-6_smt":   {"disallow-host-ipc", "disallow-host-network", "disallow-host-path", "disallow-host-pid"},
	"cm-6_smt.b": {"disallow-host-ipc", "disallow-host-network", "disallow-host-path", "disallow-host-pid", "disallow-host-ports"},
	"cm-7_smt.b": {"disallow-host-network", "disallow-host-ports"},
}

func hostCases() []splitCase {
	cases := []splitCase{{name: "all-pass"}}
	for _, c := range hostChecks {
		cases = append(cases, splitCase{name: "sole-" + strings.TrimPrefix(c, "disallow-"), fails: []string{c}})
	}
	return append(cases,
		splitCase{name: "mixed-network-ipc", fails: []string{"disallow-host-network", "disallow-host-ipc"}},
		splitCase{name: "mixed-pid-path-ports", fails: []string{"disallow-host-pid", "disallow-host-path", "disallow-host-ports"}},
		splitCase{name: "all-fail", fails: slices.Clone(hostChecks)},
		splitCase{name: "windows", windows: true},
	)
}

func newHostFixture(t *testing.T) splitFixture {
	t.Helper()
	dir, f := frozenDefinition(t, hostDefinition, "0.1.0")
	x := newCaseFixture(t, dir, f, hostCases())
	x.unindexed = true
	x.capture.Reports = x.reports(nil)
	if !slices.Equal(x.checks, hostChecks) {
		t.Fatalf("the bundle ships %v, want %v", x.checks, hostChecks)
	}
	return x
}

// hostExport evaluates c with boundaries bs through its frozen inputs and
// exports it as a payload 3 package, which must verify and replay offline to
// exactly the stored evaluation.
func hostExport(t *testing.T, x splitFixture, c CaptureV2, bs []Boundary) (Evaluation, ExportRequest, publication.Descriptor) {
	t.Helper()
	p := CaptureV3{Version: FrozenPayloadVersion(c), Capture: c, EvaluationInputs: FreezeEvaluationInputs(maxAge, bs)}
	ev, err := p.Reevaluate()
	if err != nil {
		t.Fatal(err)
	}
	m := frozenMember(x.dir, x.frozen, true)
	req := exportReq(t, c, ev, repo(t))
	req.Run.BindingUID, req.Scope.BindingUID = splitBinding, splitBinding
	req.Content, req.TrustedRoot = &RunContent{Desired: &m.Ref, Members: []ContentMember{m}}, repo(t)
	req.Inputs = &p.EvaluationInputs
	d, err := Export(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if d.PackageKind != publication.KindAssessment || d.Evidence != ev.Evidence || d.Outcomes != ev.Outcomes {
		t.Fatalf("package %s %+v %+v, evaluation %+v %+v", d.PackageKind, d.Evidence, d.Outcomes, ev.Evidence, ev.Outcomes)
	}
	if err := VerifyPackage(req.Out); err != nil {
		t.Fatalf("the package does not verify offline: %v", err)
	}
	if err := VerifyContent(req.Out, d.Revisions.Content); err != nil {
		t.Fatal(err)
	}
	if rc := d.Revisions.Content; rc == nil || len(rc.Applied) != 1 || !rc.Applied[0].Frozen || rc.Applied[0].ManifestDigest != x.frozen.Identity.Digests.OCI {
		t.Fatalf("content %+v", d.Revisions.Content)
	}
	doc, err := ReadCapture(mustRead(t, filepath.Join(req.Out, CaptureFile)), installedReaders)
	if err != nil {
		t.Fatal(err)
	}
	if want := FrozenPayloadVersion(c); doc.Header.PayloadVersion != want {
		t.Fatalf("capture %s, want payload %d", doc.Header, want)
	}
	s, err := ReadSnapshot(doc, installedReaders, mustRead(t, filepath.Join(req.Out, EvaluationFile)))
	if err != nil {
		t.Fatal(err)
	}
	again, err := doc.Reevaluate(installedReaders)
	if err != nil || !SameEvaluation(again, s.Evaluation) || !SameEvaluation(s.Evaluation, ev) {
		t.Fatalf("replay does not reproduce the stored evaluation: %v", err)
	}
	return ev, req, d
}

// hostFindings is the package's findings: target statement -> states.
func hostFindings(t *testing.T, dir string) map[string][]string {
	t.Helper()
	findings, _ := firstResult(t, dir)["findings"].([]any)
	out := map[string][]string{}
	for _, f := range findings {
		fm := assessment.Map(f)
		id := assessment.Str(assessment.At(fm, "target", "target-id"))
		out[id] = append(out[id], assessment.Str(assessment.At(fm, "target", "status", "state")))
	}
	return out
}

// A stable mixed-outcome run exports one independently attributable
// observation per selected check and Linux subject: its own engine policy,
// binding UID, enforcement revision, validation index 0, report result and
// outcome. Windows subjects are out of scope of every check. The mapping is
// exactly the reviewed table, and a shared statement gets one finding, not
// one per check.
func TestExportHostIsolationMixedOutcomes(t *testing.T) {
	x := newHostFixture(t)
	// 5 checks x 20 subjects (10 cases as a Pod and a Deployment). Fails:
	// two subjects per case x (5x1 + 2 + 3 + 5). The two Windows subjects
	// are not applicable to all five checks.
	const subjects, fails, notApplicable = 20, 30, 10
	const expected = 5 * subjects
	ev, req, _ := hostExport(t, x, x.capture, nil)
	want := publication.OutcomeCounts{Pass: expected - fails - notApplicable, Fail: fails, NotApplicable: notApplicable}
	if len(x.capture.Expected) != expected || ev.Evidence.Completeness != publication.Complete || ev.Evidence.Expected != expected || ev.Evidence.Missing != 0 || ev.Outcomes != want {
		t.Fatalf("%d expected, evidence %+v outcomes %+v, want complete %d with %+v", len(x.capture.Expected), ev.Evidence, ev.Outcomes, expected, want)
	}

	member := filepath.Join(req.Out, filepath.FromSlash(publication.ContentPath(x.frozen.Identity.Digests.OCI)))
	mapped := controlStatements(t, mustRead(t, filepath.Join(member, "content/oscal/host-isolation/component-definition.json")))
	byStatement := map[string][]string{}
	for check, sts := range mapped {
		for _, st := range sts {
			byStatement[st] = append(byStatement[st], check)
		}
	}
	for st := range byStatement {
		slices.Sort(byStatement[st])
	}
	if len(byStatement) != len(hostMappings) {
		t.Errorf("packaged mapping %v, want %v", byStatement, hostMappings)
	}
	for st, checks := range hostMappings {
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
	for st := range hostMappings {
		if !slices.Equal(targets[st], []string{"not-satisfied"}) {
			t.Errorf("findings for %s: %v, want one not-satisfied", st, targets[st])
		}
	}
	for id := range targets {
		if _, ok := hostMappings[id]; !ok {
			t.Errorf("finding targets unmapped %s", id)
		}
	}
}

// Shared mappings do not multiply control credit. Findings come only from
// failing checks, once per statement: with every check passing no finding
// claims a statement, and when only disallow-host-ports fails the shared
// cm-6_smt.b gets one finding beside cm-7_smt.b, not one per mapped check.
// A sole host-network failure claims ac-6_smt, cm-6_smt.b and cm-7_smt.b
// (owner decision 2026-12-20); a sole host-PID failure never claims
// cm-7_smt.b.
func TestExportHostIsolationSharedStatementOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fails []string
		want  map[string][]string
	}{
		{"all pass", nil, map[string][]string{}},
		{"only host ports fail", []string{"disallow-host-ports"}, map[string][]string{"cm-6_smt.b": {"not-satisfied"}, "cm-7_smt.b": {"not-satisfied"}}},
		{"only host network fails", []string{"disallow-host-network"}, map[string][]string{"ac-6_smt": {"not-satisfied"}, "cm-6_smt.b": {"not-satisfied"}, "cm-7_smt.b": {"not-satisfied"}}},
		{"only host pid fails", []string{"disallow-host-pid"}, map[string][]string{"ac-6_smt": {"not-satisfied"}, "cm-6_smt.b": {"not-satisfied"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newHostFixture(t)
			for uid, c := range x.caseOf {
				c.fails = nil
				if c.name == "all-fail" {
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

// Absent sibling results, an absent report and stale evidence stay in the
// exported package as Missing or Rejected observations without an outcome:
// never a pass, never removed from the denominator. The run is Incomplete,
// every other observation keeps its own attributable outcome, and the
// package replays to the same evaluation.
func TestExportHostIsolationIncompleteEvidence(t *testing.T) {
	testCaseIncompleteEvidence(t, newHostFixture(t), "mixed-network-ipc", "all-pass", "disallow-host-pid", "disallow-host-network")
}

// testCaseIncompleteEvidence removes, from the Pod of case mixedCase, the
// result of its passing check passing and of its failing check failing,
// removes the whole report of the Pod of case passCase, and ages the
// evidence of the mixedCase Pod past the evidence-age limit; each export
// must keep exactly the affected observations unattributed.
func testCaseIncompleteEvidence(t *testing.T, x splitFixture, mixedCase, passCase, passing, failing string) {
	t.Helper()
	var mixed, pass Workload
	for _, w := range x.capture.Workloads {
		if !strings.HasSuffix(w.Resource, "/pods") {
			continue
		}
		switch x.caseOf[w.UID].name {
		case mixedCase:
			mixed = w
		case passCase:
			pass = w
		}
	}
	if mixed.UID == "" || pass.UID == "" || slices.Contains(x.caseOf[mixed.UID].fails, passing) || !slices.Contains(x.caseOf[mixed.UID].fails, failing) {
		t.Fatalf("case %s must fail %s and pass %s, and case %s must exist", mixedCase, failing, passing, passCase)
	}
	base, _, _ := hostExport(t, x, x.capture, nil)
	for _, tc := range []struct {
		name     string
		uid      string
		affected []string
		state    ObservationState
		edit     func(*CaptureV2) []Boundary
	}{
		{name: "absent passing sibling", uid: mixed.UID, affected: []string{passing}, state: Missing,
			edit: func(c *CaptureV2) []Boundary {
				c.Reports = x.reports(map[string]bool{mixed.UID + "/" + passing: true})
				return nil
			}},
		{name: "absent failing sibling", uid: mixed.UID, affected: []string{failing}, state: Missing,
			edit: func(c *CaptureV2) []Boundary {
				c.Reports = x.reports(map[string]bool{mixed.UID + "/" + failing: true})
				return nil
			}},
		{name: "absent report", uid: pass.UID, affected: x.checks, state: Missing,
			edit: func(c *CaptureV2) []Boundary { c.Reports = x.reports(map[string]bool{pass.UID: true}); return nil }},
		{name: "stale evidence", uid: mixed.UID, affected: x.checks, state: Rejected,
			edit: func(c *CaptureV2) []Boundary {
				// Observed continuously in this state, but evaluated longer
				// ago than the evidence-age limit.
				old := x
				old.at = c.Window.Started.Add(-maxAge - time.Hour)
				fresh := x.reports(map[string]bool{mixed.UID: true})
				for _, r := range old.reports(nil) {
					if assessment.Str(assessment.At(r, "metadata", "uid")) == "report-"+mixed.UID {
						fresh = append(fresh, r)
					}
				}
				c.Reports = fresh
				return []Boundary{{WorkloadUID: mixed.UID, StateSHA256: mixed.StateSHA256, Since: c.Window.Started.Add(-24 * time.Hour)}}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := x.capture
			bs := tc.edit(&c)
			ev, req, _ := hostExport(t, x, c, bs)
			before := map[string]Observation{}
			for _, o := range base.Observations {
				before[o.Key] = o
			}
			expected := map[string]Expected{}
			for _, e := range c.Expected {
				expected[e.Key()] = e
			}
			want := base.Outcomes
			for _, o := range ev.Observations {
				e := expected[o.Key]
				if e.Workload.UID == tc.uid && slices.Contains(tc.affected, e.Contribution.LogicalPolicy) {
					if o.State != tc.state || o.Outcome != "" {
						t.Errorf("%s %s: %s %q, want %s without an outcome", e.Workload.Name, e.Contribution.LogicalPolicy, o.State, o.Outcome, tc.state)
					}
					switch before[o.Key].Outcome {
					case "pass":
						want.Pass--
					case "fail":
						want.Fail--
					}
					continue
				}
				if b := before[o.Key]; o.State != Attributable || o.Outcome != b.Outcome || o.Applicability != b.Applicability {
					t.Errorf("sibling %s %s: %s %q, was %s %q", e.Workload.Name, e.Contribution.LogicalPolicy, o.State, o.Outcome, b.State, b.Outcome)
				}
			}
			if ev.Evidence.Completeness != publication.Incomplete || ev.Evidence.Expected != base.Evidence.Expected ||
				ev.Evidence.Attributable != base.Evidence.Attributable-len(tc.affected) || ev.Outcomes != want {
				t.Fatalf("evidence %+v outcomes %+v: want incomplete with %d unattributed and %+v", ev.Evidence, ev.Outcomes, len(tc.affected), want)
			}
			by, _ := oscalSubjects(t, req.Out)
			got := 0
			for ch, ss := range by {
				for _, s := range ss {
					uid, _ := prop(s, "resource-uid")
					state, _ := prop(s, "evidence-state")
					if uid != tc.uid || !slices.Contains(tc.affected, ch) {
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
			if got != len(tc.affected) {
				t.Errorf("%d affected subjects exported, want %d", got, len(tc.affected))
			}
		})
	}
}
