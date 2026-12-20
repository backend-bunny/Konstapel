package usercmd

// add-kubectl-plugin 5.3: the compact and the verbose status text. Both are
// renderings of the report model that the JSON also uses. The golden files in
// testdata/status hold, for each scenario, the compact text, the verbose text
// and the JSON. KONSTAPEL_UPDATE_GOLDEN=1 rewrites them. The JSON goldens
// are the output of the model of status_report.go, which 5.3 does not change.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

func compactRun(name, uid string, ev v1alpha1.EvidenceSummary, out v1alpha1.OutcomeCounts, export string) *v1alpha1.AssessmentRun {
	r := statusRun(name, uid, "prod", "b-prod")
	r.Spec.Trigger = &v1alpha1.RunTrigger{Type: v1alpha1.TriggerScheduled}
	r.Status.Scope = &v1alpha1.FrozenScope{NamespaceCount: 12, Revision: "rev-9"}
	r.Status.Window = &v1alpha1.CaptureWindow{Started: mt(-3 * time.Hour), Closed: mtp(-2 * time.Hour)}
	r.Status.Summary = &v1alpha1.AssessmentSummary{Evidence: ev, Outcomes: out, Export: v1alpha1.ExportState(export), OldestEvaluation: mtp(-150 * time.Minute)}
	r.Status.Scan = &v1alpha1.RunScanStatus{Authorization: v1alpha1.RunScanNotAuthorized, Reason: v1alpha1.ScanNotAuthorizedDisabled,
		BindingGeneration: 3, Trigger: v1alpha1.TriggerScheduled}
	r.Status.Publication = &v1alpha1.PublicationStatus{Phase: "Committed", Availability: "Available", Cleanup: v1alpha1.PublicationCleanup{State: "NotDue"},
		PublishedAt: mtp(-2 * time.Hour), Destination: &v1alpha1.PublicationDestination{ID: "central"}}
	return r
}

func okConditions(observed int64) []metav1.Condition {
	return []metav1.Condition{{Type: "Resolved", Status: "True", Reason: "Resolved", ObservedGeneration: observed},
		{Type: "EngineReady", Status: "True", Reason: "AllReady", ObservedGeneration: observed}}
}

func compactScenarios() map[string]*StatusObservation {
	sc := map[string]*StatusObservation{}

	// The reported case. RECONSTRUCTED FROM OBSERVED CLI OUTPUT, NOT A
	// CAPTURED JSON REPORT. The owner observed this text on 2026-12-18:
	// "kubectl konstapel status binding linux-hardening-audit: Targets: 47
	// namespaces; Resolved=True; EngineReady=True. Current evidence:
	// Incomplete; expected 3899, attributable 0, missing 1023, rejected 2876,
	// unresolved 0, stale scopes 0. Outcomes unavailable. Latest historical
	// run: Completed; evidence Incomplete; expected 3899, attributable 0,
	// missing 1001, rejected 2842, unresolved 56, stale scopes 0.
	// Publication: Committed, Available. Query complete." The counts and the
	// state distinctions are the observed values. The names, the UIDs and the
	// timestamps are normalized. The current view and the latest run differ
	// in their counts, so the basis does not name the latest run.
	const incBinding = "linux-hardening-audit"
	curEv := evidenceOf("Incomplete", 3899, 0)
	curEv.Missing, curEv.Rejected = 1023, 2876
	runEv := evidenceOf("Incomplete", 3899, 0)
	runEv.Missing, runEv.Rejected, runEv.Unresolved = 1001, 2842, 56
	inc := statusBinding(incBinding, "b-lha", &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-9", "r-9"),
		Current: currentOf(v1alpha1.BasisUsable, curEv, v1alpha1.OutcomeCounts{})})
	inc.Status.Assessment.Current.Basis.Run = nil
	inc.Status.Assessment.Current.Limitations = []string{"the provider reported no attributable evidence", "the provider reported no attributable evidence"}
	inc.Status.Conditions = okConditions(3)
	incRun := compactRun("run-9", "r-9", runEv, v1alpha1.OutcomeCounts{}, "Diagnostic")
	incRun.Spec.BindingRef.Name = incBinding
	incRun.Status.Binding = &v1alpha1.ResolvedBinding{Name: incBinding, UID: "b-lha"}
	incRun.Status.Scope.NamespaceCount = 47
	o := observe(inc, incRun)
	o.Runs[0].Roles = []RunRole{RoleLatestRun}
	sc["incomplete-3899"] = o
	ov := *o
	ov.View, ov.Name, ov.Runs = StatusOverview, "", nil
	sc["incomplete-3899-overview"] = &ov

	// Missing, expired and changed basis in one overview.
	mk := func(name string, state v1alpha1.CurrentBasisState, reason string) v1alpha1.ComplianceBinding {
		b := statusBinding(name, "b-"+name, &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-1", "r-1"),
			Current: currentOf(state, v1alpha1.EvidenceSummary{}, v1alpha1.OutcomeCounts{})})
		b.Status.Assessment.Current.Basis.Reason = reason
		b.Status.Conditions = okConditions(3)
		return *b
	}
	noAssess := mk("missing", v1alpha1.BasisNoAssessment, "")
	noAssess.Status.Assessment.LatestRun = nil
	none := statusBinding("none", "b-none", nil)
	changed := mk("changed", v1alpha1.BasisChanged, "the policy inputs changed after the run")
	changed.Status.Assessment.Current.Basis.ChangedAt = mtp(-20 * time.Minute)
	expired := mk("expired", v1alpha1.BasisExpired, "the evidence is older than maxEvidenceAge")
	expired.Status.Assessment.Current.Basis.EarliestExpiry = mtp(-time.Hour)
	elapsed := statusBinding("elapsed", "b-elapsed", &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-1", "r-1"),
		Current: currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 6, 6), v1alpha1.OutcomeCounts{Pass: 6})})
	elapsed.Status.Assessment.Current.NextExpiry = mtp(-time.Minute)
	elapsed.Status.Conditions = okConditions(3)
	sc["basis-states"] = &StatusObservation{View: StatusOverview, ReadAt: statusNow,
		Bindings: []v1alpha1.ComplianceBinding{changed, *elapsed, expired, noAssess, *none}}

	// Stale generations: the status and a condition record an older generation.
	stale := statusBinding("prod", "b-prod", &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-1", "r-1"),
		Current: currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 6, 6), v1alpha1.OutcomeCounts{Pass: 4, Fail: 2})})
	stale.Status.ObservedGeneration = 2
	stale.Status.Conditions = []metav1.Condition{{Type: "Resolved", Status: "True", Reason: "Resolved", ObservedGeneration: 3},
		{Type: "EngineReady", Status: "False", Reason: "PolicyNotReady", Message: "1 policy is not ready", ObservedGeneration: 2}}
	sc["stale-generations"] = observe(stale)

	// Denied reads: the binding is read, the run is denied. Overview: the
	// list failed after one page.
	denied := observe(inc)
	denied.Runs = []RunObservation{{Roles: []RunRole{RoleLatestRun}, Ref: v1alpha1.RunReference{Name: "run-9", UID: "r-9"}}}
	denied.Errors = []ReadError{{Reason: ReadForbidden, Kind: "AssessmentRun", Name: "run-9", Verb: "get",
		Roles: []RunRole{RoleLatestRun}, Message: "RBAC: denied"}}
	sc["denied-run"] = denied
	sc["denied-list"] = &StatusObservation{View: StatusOverview, ReadAt: statusNow,
		Errors: []ReadError{{Reason: ReadForbidden, Kind: "ComplianceBinding", Verb: "list", Message: "RBAC: denied"}}}

	// Historical runs: latest run and basis run differ.
	hist := statusBinding("prod", "b-prod", &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-8", "r-8"),
		Current: currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 6, 6), v1alpha1.OutcomeCounts{Pass: 4, Fail: 2})})
	hist.Status.Assessment.Current.Basis.Run = ref("run-7", "r-7")
	hist.Status.Conditions = okConditions(3)
	r7 := compactRun("run-7", "r-7", evidenceOf("Complete", 6, 6), v1alpha1.OutcomeCounts{Pass: 4, Fail: 2}, "Assessment")
	r8 := compactRun("run-8", "r-8", evidenceOf("Incomplete", 6, 3), v1alpha1.OutcomeCounts{Pass: 3}, "Assessment")
	r8.Status.Phase = v1alpha1.RunFailed
	h := observe(hist, r8, r7)
	h.Runs[0].Roles, h.Runs[1].Roles = []RunRole{RoleLatestRun}, []RunRole{RoleCurrentBasis}
	sc["historical-runs"] = h
	sc["run-view"] = &StatusObservation{View: StatusRun, Name: "run-8", ReadAt: statusNow,
		Runs: []RunObservation{{Ref: v1alpha1.RunReference{Name: "run-8"}, Run: r8}}}
	return sc
}

func TestStatusCompactGolden(t *testing.T) {
	dir := filepath.Join("testdata", "status")
	update := os.Getenv("KONSTAPEL_UPDATE_GOLDEN") != ""
	if update {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, o := range compactScenarios() {
		t.Run(name, func(t *testing.T) {
			rep := buildStatusReport(o)
			var compact, verbose, js bytes.Buffer
			for w, f := range map[*bytes.Buffer]func() error{
				&compact: func() error { return writeStatusText(&compact, rep, false) },
				&verbose: func() error { return writeStatusText(&verbose, rep, true) },
				&js:      func() error { return writeStatusJSON(&js, rep) },
			} {
				_ = w
				if err := f(); err != nil {
					t.Fatal(err)
				}
			}
			for ext, got := range map[string]string{".txt": compact.String(), ".verbose.txt": verbose.String(), ".json": js.String()} {
				path := filepath.Join(dir, name+ext)
				if update {
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if want, err := os.ReadFile(path); err != nil || string(want) != got {
					t.Errorf("%s differs (err %v). Got:\n%s", path, err, got)
				}
			}
			// Non-TTY: the text has no escape code and no non-ASCII byte. It
			// is the same text on a terminal, so no TTY detection exists.
			for _, s := range []string{compact.String(), verbose.String()} {
				for _, r := range s {
					if r == 0x1b || r > 0x7e || (r < 0x20 && r != '\n') {
						t.Fatalf("control or non-ASCII character %q in:\n%s", r, s)
					}
				}
			}
			if strings.Contains(compact.String(), "Query: complete") || strings.Contains(compact.String(), "not a compliance verdict") ||
				strings.Contains(compact.String(), "Read at:") {
				t.Errorf("compact text has a footer, a disclaimer or the read time:\n%s", compact.String())
			}
			for _, l := range strings.Split(compact.String(), "\n") {
				if l != strings.TrimRight(l, " ") {
					t.Errorf("trailing space: %q", l)
				}
			}
		})
	}
}

// TestStatusCompactContent states the facts that the compact text must keep.
func TestStatusCompactContent(t *testing.T) {
	sc := compactScenarios()
	compact := func(name string) string {
		var b bytes.Buffer
		if err := writeStatusText(&b, buildStatusReport(sc[name]), false); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for name, want := range map[string][]string{
		"incomplete-3899": {"Incomplete, 0 of 3899 attributable (missing 1023, rejected 2876)", "Outcomes:  unavailable",
			"INCOMPLETE, NOT A CLEAN ASSESSMENT", "RUN", "Incomplete, 0 of 3899 attributable (missing 1001, rejected 2842, unresolved 56)", "export is Diagnostic"},
		"basis-states": {"Basis Expired", "Basis Changed", "WARNING: a recorded expiry", "NoAssessment", "none recorded"},
		"stale-generations": {"STALE status: observed generation 2, current generation 3",
			"EngineReady: False, PolicyNotReady (1 policy is not ready) [STALE: observed generation 2, current generation 3]"},
		"denied-run":  {"Error: Forbidden: get AssessmentRun run-9", "Query: INCOMPLETE. 1 required reads failed"},
		"denied-list": {"Error: Forbidden: list ComplianceBinding", "Query: INCOMPLETE. 1 required reads failed"},
	} {
		got := compact(name)
		for _, s := range want {
			if !strings.Contains(got, s) {
				t.Errorf("%s lacks %q:\n%s", name, s, got)
			}
		}
	}
	// The reason of the limitation shows once, and a table has no zero for an unavailable count.
	if got := compact("incomplete-3899"); strings.Count(got, "the provider reported no attributable evidence") != 1 || strings.Contains(got, "pass 0") {
		t.Errorf("repeated limitation or zero outcomes:\n%s", got)
	}
	if got := compact("incomplete-3899-overview"); strings.Contains(got, "pass 0") || !strings.Contains(got, "unavailable") {
		t.Errorf("overview:\n%s", got)
	}
	// A name is never cut.
	long := strings.Repeat("n", 120)
	b := statusBinding(long, "b-long", nil)
	if got := compact2(t, &StatusObservation{View: StatusOverview, ReadAt: statusNow, Bindings: []v1alpha1.ComplianceBinding{*b}}); !strings.Contains(got, long) {
		t.Errorf("name is cut:\n%s", got)
	}
}

func compact2(t *testing.T, o *StatusObservation) string {
	t.Helper()
	var b bytes.Buffer
	if err := writeStatusText(&b, buildStatusReport(o), false); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestStatusVerboseKeepsJSONAndExit: --verbose changes the text only. The JSON
// bytes and the exit status are the same with and without the flag, and the
// verbose text has the identities, times and full diagnostics.
func TestStatusVerboseKeepsJSONAndExit(t *testing.T) {
	for name, o := range compactScenarios() {
		t.Run(name, func(t *testing.T) {
			var j1, j2, e1, e2, t1, t2 bytes.Buffer
			c1 := report(Env{Stdout: &j1, Stderr: &e1}, o, "json", false)
			c2 := report(Env{Stdout: &j2, Stderr: &e2}, o, "json", true)
			if c1 != c2 || j1.String() != j2.String() || e1.String() != e2.String() {
				t.Errorf("--verbose changed the JSON run: exit %d/%d", c1, c2)
			}
			want := 0
			if !o.Complete() {
				want = 1
			}
			if c1 != want {
				t.Errorf("JSON exit %d, want %d", c1, want)
			}
			e1.Reset()
			e2.Reset()
			c3 := report(Env{Stdout: &t1, Stderr: &e1}, o, "text", false)
			c4 := report(Env{Stdout: &t2, Stderr: &e2}, o, "text", true)
			if c3 != want || c4 != want || e1.String() != e2.String() {
				t.Errorf("text exit %d/%d, want %d", c3, c4, want)
			}
			if !strings.Contains(t2.String(), "Read at: 2026-12-18T10:00:00Z") {
				t.Errorf("verbose text has no read time:\n%s", t2.String())
			}
		})
	}
}
