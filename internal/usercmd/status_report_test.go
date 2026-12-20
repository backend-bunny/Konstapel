package usercmd

// add-kubectl-plugin 2.2: the text and JSON status reports. The rules of
// status_report.go are tested on injected observations. The overview and the
// detail examples of docs/integration/assessment-workflows.md are golden
// files in docs/examples/status.

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

func mt(d time.Duration) metav1.Time { return metav1.NewTime(statusNow.Add(d)) }
func mtp(d time.Duration) *metav1.Time {
	t := mt(d)
	return &t
}

func evidenceOf(completeness string, expected, attributable int32) v1alpha1.EvidenceSummary {
	return v1alpha1.EvidenceSummary{Completeness: v1alpha1.EvidenceCompleteness(completeness), Expected: expected, Attributable: attributable,
		Missing: expected - attributable}
}

// currentOf is a current view with a basis of the given state on run-1.
func currentOf(state v1alpha1.CurrentBasisState, ev v1alpha1.EvidenceSummary, out v1alpha1.OutcomeCounts) *v1alpha1.CurrentEvidence {
	c := &v1alpha1.CurrentEvidence{Evidence: ev, Outcomes: out, EvaluatedAt: mt(-time.Minute)}
	if state != "" {
		c.Basis = &v1alpha1.CurrentBasis{Source: v1alpha1.CurrentBasisLastAssessment, State: state, Run: ref("run-1", "r-1")}
		if state == v1alpha1.BasisNoAssessment {
			c.Basis.Run = nil
		}
	}
	return c
}

func observe(b *v1alpha1.ComplianceBinding, runs ...*v1alpha1.AssessmentRun) *StatusObservation {
	o := &StatusObservation{View: StatusBinding, ReadAt: statusNow}
	if b != nil {
		o.Name = b.Name
		o.Bindings = []v1alpha1.ComplianceBinding{*b}
	}
	for _, r := range runs {
		o.Runs = append(o.Runs, RunObservation{Roles: []RunRole{RoleLatestRun}, Ref: v1alpha1.RunReference{Name: r.Name, UID: string(r.UID)}, Run: r})
	}
	return o
}

func renderText(t *testing.T, o *StatusObservation) string {
	t.Helper()
	var out bytes.Buffer
	if err := writeStatusText(&out, buildStatusReport(o), true); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func renderCompact(t *testing.T, o *StatusObservation) string {
	t.Helper()
	var out bytes.Buffer
	if err := writeStatusText(&out, buildStatusReport(o), false); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func renderJSON(t *testing.T, o *StatusObservation) (string, map[string]any) {
	t.Helper()
	var out bytes.Buffer
	if err := writeStatusJSON(&out, buildStatusReport(o)); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	return out.String(), m
}

func bindingWith(cur *v1alpha1.CurrentEvidence, conds ...metav1.Condition) *v1alpha1.ComplianceBinding {
	b := statusBinding("prod", "b-prod", &v1alpha1.BindingAssessmentStatus{Current: cur, LatestRun: ref("run-1", "r-1")})
	b.Status.Conditions = conds
	return b
}

// TestStatusReportCurrentEvidence: the current view is the controller's view.
// Unavailable counts are never zeroes, and no text states a compliance verdict.
func TestStatusReportCurrentEvidence(t *testing.T) {
	good := evidenceOf("Complete", 4, 4)
	counts := v1alpha1.OutcomeCounts{Pass: 2, Fail: 2}
	for _, tc := range []struct {
		name    string
		cur     *v1alpha1.CurrentEvidence
		want    []string
		absent  []string
		jsonOut string // availability of outcomes
	}{
		{name: "no current evidence recorded", cur: nil,
			want:    []string{"UNAVAILABLE: the binding status records no current evidence"},
			absent:  []string{"Outcomes: pass", "Evidence: Complete"},
			jsonOut: "unavailable"},
		{name: "usable and complete shows the failing checks", cur: currentOf(v1alpha1.BasisUsable, good, counts),
			want:    []string{"Basis: Usable (source LastAssessment, run run-1)", "Evidence: Complete. Expected 4, attributable 4", "Outcomes: pass 2, fail 2,"},
			absent:  []string{"NOT A CLEAN", "UNAVAILABLE", "WARNING"},
			jsonOut: "available"},
		{name: "usable without attributable evidence", cur: currentOf(v1alpha1.BasisUsable, evidenceOf("Incomplete", 4, 0), v1alpha1.OutcomeCounts{}),
			want:    []string{"Evidence: Incomplete. Expected 4, attributable 0", "Outcomes: UNAVAILABLE (no attributable evidence", "INCOMPLETE, NOT A CLEAN ASSESSMENT"},
			absent:  []string{"Outcomes: pass"},
			jsonOut: "unavailable"},
		{name: "usable with no targets", cur: currentOf(v1alpha1.BasisUsable, evidenceOf("NoTargets", 0, 0), v1alpha1.OutcomeCounts{}),
			want:    []string{"INCOMPLETE, NOT A CLEAN ASSESSMENT"},
			absent:  []string{"Outcomes: pass"},
			jsonOut: "unavailable"},
		{name: "usable and incomplete keeps the attributable outcomes", cur: currentOf(v1alpha1.BasisUsable, evidenceOf("Incomplete", 4, 3), counts),
			want:    []string{"Evidence state: incomplete. The outcomes cover the attributable evidence only.", "Outcomes: pass 2"},
			absent:  []string{"NOT A CLEAN"},
			jsonOut: "available"},
		{name: "continuous observation without basis", cur: currentOf("", good, counts),
			want: []string{"Basis: none recorded (continuous observation)", "Outcomes: pass 2"}, jsonOut: "available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := observe(bindingWith(tc.cur))
			text := renderText(t, o)
			for _, s := range tc.want {
				if !strings.Contains(text, s) {
					t.Errorf("text lacks %q:\n%s", s, text)
				}
			}
			for _, s := range tc.absent {
				if strings.Contains(text, s) {
					t.Errorf("text has %q:\n%s", s, text)
				}
			}
			_, m := renderJSON(t, o)
			out := m["bindings"].([]any)[0].(map[string]any)["current"].(map[string]any)["outcomes"].(map[string]any)
			if out["availability"] != tc.jsonOut {
				t.Errorf("outcomes %v, want availability %s", out, tc.jsonOut)
			}
			if tc.jsonOut == "unavailable" && out["counts"] != nil {
				t.Errorf("unavailable outcomes carry counts: %v", out)
			}
		})
	}
}

// TestStatusReportBasisStates: every basis that is not Usable shows the
// counts as unavailable, never as zero, and keeps the recorded reason and the
// observation gap.
func TestStatusReportBasisStates(t *testing.T) {
	for _, state := range []v1alpha1.CurrentBasisState{v1alpha1.BasisExpired, v1alpha1.BasisChanged, v1alpha1.BasisUnusable,
		v1alpha1.BasisUnknown, v1alpha1.BasisNoAssessment} {
		t.Run(string(state), func(t *testing.T) {
			// The zero values below are not known zeroes.
			cur := currentOf(state, v1alpha1.EvidenceSummary{Completeness: "Complete"}, v1alpha1.OutcomeCounts{})
			cur.Basis.Reason = "recorded reason"
			if state == v1alpha1.BasisUnknown {
				cur.Basis.ContinuityLost = &v1alpha1.ContinuityGap{Since: mt(-3 * time.Hour)}
			}
			o := observe(bindingWith(cur))
			text := renderText(t, o)
			for _, s := range []string{"Basis: " + string(state), ": recorded reason", "Evidence: UNAVAILABLE (the current basis is " + string(state),
				"Outcomes: UNAVAILABLE (the current basis is " + string(state), "the counts are not known and are not zero"} {
				if !strings.Contains(text, s) {
					t.Errorf("text lacks %q:\n%s", s, text)
				}
			}
			if strings.Contains(text, "Outcomes: pass") || strings.Contains(text, "Expected 0") || strings.Contains(text, "Complete.") {
				t.Errorf("text shows counts of an unavailable basis:\n%s", text)
			}
			if state == v1alpha1.BasisUnknown && !strings.Contains(text, "Observation gap: the controller could not observe the inputs since 2026-12-18T07:00:00Z (not restored)") {
				t.Errorf("no gap:\n%s", text)
			}
			js, m := renderJSON(t, o)
			cur2 := m["bindings"].([]any)[0].(map[string]any)["current"].(map[string]any)
			for _, k := range []string{"evidence", "outcomes"} {
				blk := cur2[k].(map[string]any)
				if blk["availability"] != "unavailable" || blk["counts"] != nil {
					t.Errorf("%s: %v\n%s", k, blk, js)
				}
			}
		})
	}
}

// TestStatusReportElapsedExpiry: a recorded expiry before the read time is a
// separate warning for a Usable basis. It does not change the recorded state
// and it is not shown for a state that already is not usable.
func TestStatusReportElapsedExpiry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		state  v1alpha1.CurrentBasisState
		expiry time.Duration
		warn   bool
	}{
		{"usable and expired a minute ago", v1alpha1.BasisUsable, -time.Minute, true},
		{"usable and still valid", v1alpha1.BasisUsable, time.Hour, false},
		{"continuous observation and expired", "", -time.Hour, true},
		{"expired state, expiry in the past", v1alpha1.BasisExpired, -time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur := currentOf(tc.state, evidenceOf("Complete", 4, 4), v1alpha1.OutcomeCounts{Pass: 4})
			cur.NextExpiry = mtp(tc.expiry)
			o := observe(bindingWith(cur))
			text := renderText(t, o)
			if got := strings.Contains(text, "WARNING: a recorded expiry is before the read time"); got != tc.warn {
				t.Errorf("warning %v, want %v:\n%s", got, tc.warn, text)
			}
			if !strings.Contains(text, "Next expiry (recorded): "+statusNow.Add(tc.expiry).Format(time.RFC3339)) {
				t.Errorf("recorded expiry is not shown:\n%s", text)
			}
			if tc.state == v1alpha1.BasisUsable && !strings.Contains(text, "Basis: Usable") {
				t.Errorf("the recorded state is not kept:\n%s", text)
			}
			_, m := renderJSON(t, o)
			c := m["bindings"].([]any)[0].(map[string]any)["current"].(map[string]any)
			if c["expiryElapsed"] != tc.warn || c["nextExpiry"] == "" {
				t.Errorf("json expiryElapsed %v nextExpiry %v", c["expiryElapsed"], c["nextExpiry"])
			}
		})
	}
	// The basis expiry elapses too.
	cur := currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 1, 1), v1alpha1.OutcomeCounts{Pass: 1})
	cur.Basis.EarliestExpiry = mtp(-time.Second)
	if text := renderText(t, observe(bindingWith(cur))); !strings.Contains(text, "WARNING: a recorded expiry") {
		t.Errorf("no warning for the basis expiry:\n%s", text)
	}
}

// TestStatusReportStaleGenerations: conditions of an older observed
// generation are stale. Resolved and EngineReady stay apart from evidence.
func TestStatusReportStaleGenerations(t *testing.T) {
	b := bindingWith(currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 1, 1), v1alpha1.OutcomeCounts{Fail: 1}),
		metav1.Condition{Type: "Resolved", Status: "True", Reason: "Resolved", ObservedGeneration: 3},
		metav1.Condition{Type: "EngineReady", Status: "True", Reason: "Ready", ObservedGeneration: 2},
		metav1.Condition{Type: "ProviderReady", Status: "False", Reason: "Down", Message: "no provider", ObservedGeneration: 3})
	b.Status.ObservedGeneration = 2
	o := observe(b)
	text := renderText(t, o)
	for _, s := range []string{
		"STALE status: observed generation 2, current generation 3",
		"Resolved: True, Resolved\n",
		"EngineReady: True, Ready [STALE: observed generation 2, current generation 3]",
		"ProviderReady: False, Down (no provider)\n",
		"Outcomes: pass 0, fail 1,", // the failing check is shown; EngineReady does not hide it
	} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}
	if strings.Index(text, "Resolved:") > strings.Index(text, "EngineReady:") || strings.Index(text, "EngineReady:") > strings.Index(text, "ProviderReady:") {
		t.Errorf("condition order:\n%s", text)
	}
	_, m := renderJSON(t, o)
	bj := m["bindings"].([]any)[0].(map[string]any)
	if bj["statusStale"] != true {
		t.Errorf("statusStale %v", bj["statusStale"])
	}
	stale := map[string]bool{}
	for _, c := range bj["conditions"].([]any) {
		stale[c.(map[string]any)["type"].(string)] = c.(map[string]any)["stale"].(bool)
	}
	if stale["Resolved"] || !stale["EngineReady"] || stale["ProviderReady"] {
		t.Errorf("stale %v", stale)
	}
	// A binding without the conditions says so, not "ready".
	text = renderText(t, observe(bindingWith(nil)))
	if !strings.Contains(text, "Resolved: not recorded") || !strings.Contains(text, "EngineReady: not recorded") {
		t.Errorf("missing conditions:\n%s", text)
	}
}

// TestStatusReportRunStates: a run is historical. Its scan, publication and
// evidence states are independent, and a pending run has no binding UID.
func TestStatusReportRunStates(t *testing.T) {
	run := statusRun("run-1", "r-1", "prod", "b-prod")
	run.Generation = 2
	run.Spec.Trigger = &v1alpha1.RunTrigger{Type: v1alpha1.TriggerManual}
	run.Status.Scope = &v1alpha1.FrozenScope{NamespaceCount: 3, Revision: "rev-7"}
	run.Status.Window = &v1alpha1.CaptureWindow{Started: mt(-2 * time.Hour), Closed: mtp(-time.Hour)}
	run.Status.Summary = &v1alpha1.AssessmentSummary{Evidence: evidenceOf("Incomplete", 5, 3), Outcomes: v1alpha1.OutcomeCounts{Pass: 2, Fail: 1},
		Export: "Assessment", OldestEvaluation: mtp(-90 * time.Minute)}
	run.Status.Conditions = []metav1.Condition{{Type: "Published", Status: "True", Reason: "Committed", ObservedGeneration: 1}}
	run.Status.Scan = &v1alpha1.RunScanStatus{Authorization: v1alpha1.RunScanAuthorized, State: v1alpha1.RunScanFailed, Trigger: v1alpha1.TriggerManual,
		BindingGeneration: 3, Checks: []string{"a", "b"},
		Cancellation: &v1alpha1.ScanCancellation{State: v1alpha1.ScanCancelConfirmed, Cause: "Deadline"}}
	run.Status.Publication = &v1alpha1.PublicationStatus{Phase: "Committed", Availability: "Available", Cleanup: v1alpha1.PublicationCleanup{State: "NotDue"},
		PublishedAt: mtp(-30 * time.Minute), ExpiresAt: mtp(24 * time.Hour),
		Destination: &v1alpha1.PublicationDestination{ID: "central", Endpoint: "https://s3.internal", Bucket: "evidence",
			CredentialRef: &v1alpha1.SecretReference{Name: "s3-credential-secret-name"}}}
	o := observe(nil, run)
	o.View, o.Name = StatusRun, "run-1"
	text := renderText(t, o)
	for _, s := range []string{
		"AssessmentRun run-1 (uid r-1, latestRun)",
		"Historical record (this run at its own time, not the current evidence):",
		"Binding: prod (uid b-prod)",
		"Scope: Binding, trigger Manual",
		"Frozen scope: 3 namespaces, revision rev-7",
		"Evidence: Incomplete. Expected 5, attributable 3",
		"Evidence state: incomplete.",
		"Outcomes: pass 2, fail 1,",
		"Scan: authorization Authorized, state Failed, trigger Manual, binding generation 3, 2 checks, cancellation Confirmed (Deadline)",
		"Publication: phase Committed, availability Available, cleanup NotDue, destination central, published",
		"Publication is the storage state of the package. It does not show complete evidence.",
		"Published: True, Committed [STALE: observed generation 1, current generation 2]",
		"This view does not show whether a run is the current basis",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}
	js, _ := renderJSON(t, o)
	for _, out := range []string{text, js} {
		for _, secret := range []string{"s3-credential-secret-name", "credentialRef", "s3.internal"} {
			if strings.Contains(out, secret) {
				t.Errorf("the report shows %q:\n%s", secret, out)
			}
		}
	}

	// Scan, publication and evidence are independent: a publication that
	// succeeded beside a lost scan does not complete the evidence.
	if !strings.Contains(js, `"noAttributableEvidence": false`) || !strings.Contains(js, `"incomplete": true`) || !strings.Contains(js, `"phase": "Committed"`) ||
		!strings.Contains(js, `"state": "Failed"`) {
		t.Errorf("json:\n%s", js)
	}

	// A pending run has no binding, summary, scan or publication.
	pending := statusRun("run-2", "r-2", "prod", "")
	pending.Status.Phase = v1alpha1.RunPending
	o = observe(nil, pending)
	o.View = StatusRun
	text = renderText(t, o)
	for _, s := range []string{"Binding: prod (binding UID not recorded)", "Phase: Pending", "Evidence: UNAVAILABLE (the run records no summary)",
		"Outcomes: UNAVAILABLE", "Scan: not recorded", "Publication: not recorded"} {
		if !strings.Contains(text, s) {
			t.Errorf("pending run lacks %q:\n%s", s, text)
		}
	}
	if strings.Contains(text, "Outcomes: pass") {
		t.Errorf("a pending run shows outcome zeroes:\n%s", text)
	}
	_, m := renderJSON(t, o)
	rj := m["runs"].([]any)[0].(map[string]any)["run"].(map[string]any)
	if b := rj["binding"].(map[string]any); b["uidRecorded"] != false || b["uid"] != nil {
		t.Errorf("binding %v", b)
	}
	if v, ok := rj["scan"]; !ok || v != nil {
		t.Errorf("scan %v, want an explicit null", v)
	}

	// A diagnostic export keeps its evidence counts and has no outcomes.
	diag := statusRun("run-3", "r-3", "prod", "b-prod")
	diag.Status.Summary = &v1alpha1.AssessmentSummary{Evidence: evidenceOf("Incomplete", 2, 1), Export: "Diagnostic"}
	o = observe(nil, diag)
	o.View = StatusRun
	if text = renderText(t, o); !strings.Contains(text, "Outcomes: UNAVAILABLE (the export is Diagnostic, not an assessment)") || !strings.Contains(text, "Export: Diagnostic") {
		t.Errorf("diagnostic export:\n%s", text)
	}
}

// TestStatusReportErrors: an unresolved reference is not shown as a run, and
// the incomplete query has its own line. Neither says compliant.
func TestStatusReportErrors(t *testing.T) {
	o := observe(bindingWith(currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 1, 1), v1alpha1.OutcomeCounts{Pass: 1})))
	o.Runs = []RunObservation{{Roles: []RunRole{RoleLatestRun, RoleCurrentBasis}, Ref: v1alpha1.RunReference{Name: "run-1", UID: "r-1"}}}
	o.Errors = []ReadError{{Reason: ReadReplaced, Kind: "AssessmentRun", Name: "run-1", Verb: "get", Roles: []RunRole{RoleLatestRun, RoleCurrentBasis}, Message: "replaced"}}
	text := renderText(t, o)
	for _, s := range []string{"AssessmentRun run-1 (latestRun, currentBasis): not shown, see the error below",
		"Error: Replaced: get AssessmentRun run-1 (latestRun, currentBasis): replaced",
		"Query: INCOMPLETE. 1 required reads failed or were not verified. This is not a compliance verdict."} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}
	_, m := renderJSON(t, o)
	if m["complete"] != false {
		t.Errorf("complete %v", m["complete"])
	}
	e := m["errors"].([]any)[0].(map[string]any)
	if e["reason"] != "Replaced" || e["kind"] != "AssessmentRun" || e["name"] != "run-1" || e["verb"] != "get" {
		t.Errorf("error %v", e)
	}
	r := m["runs"].([]any)[0].(map[string]any)
	if r["resolved"] != false || r["run"] != nil {
		t.Errorf("run %v", r)
	}
	for _, word := range []string{"compliant", "Compliant", "PASSED", "FAILED"} {
		if strings.Contains(text, word) {
			t.Errorf("the report states a verdict %q:\n%s", word, text)
		}
	}
}

// TestStatusReportJSONContract: the field names and the version are stable,
// every list is an array, and identical observations give identical bytes.
func TestStatusReportJSONContract(t *testing.T) {
	o := &StatusObservation{View: StatusOverview, ReadAt: statusNow}
	js, m := renderJSON(t, o)
	if m["kind"] != "KonstapelStatusReport" || m["schemaVersion"] != float64(1) || m["view"] != "overview" || m["readAt"] != "2026-12-18T10:00:00Z" || m["complete"] != true {
		t.Errorf("header %v", m)
	}
	for _, k := range []string{"bindings", "runs", "errors"} {
		if a, ok := m[k].([]any); !ok || len(a) != 0 {
			t.Errorf("%s = %v, want an empty array", k, m[k])
		}
	}
	if !strings.HasSuffix(js, "}\n") {
		t.Errorf("JSON is not followed by a newline: %q", js[len(js)-3:])
	}
	b := bindingWith(currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 1, 1), v1alpha1.OutcomeCounts{Pass: 1}))
	o1, o2 := observe(b), observe(b)
	a1, _ := renderJSON(t, o1)
	a2, _ := renderJSON(t, o2)
	if a1 != a2 {
		t.Error("identical observations give different JSON")
	}
	for _, k := range []string{`"limitations": []`, `"conditions": []`, `"expiryElapsed": false`, `"statusStale": false`, `"latestRun"`} {
		if !strings.Contains(a1, k) {
			t.Errorf("JSON lacks %s:\n%s", k, a1)
		}
	}
}

// TestStatusFormatAndExit: --format selects the report, exit 0 means that
// the query completed (also with failing evidence) and exit 1 means an
// incomplete query, a bad format or an output failure. JSON on stdout holds
// no log line.
func TestStatusFormatAndExit(t *testing.T) {
	failing := bindingWith(currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 3, 3), v1alpha1.OutcomeCounts{Fail: 3}))
	run := statusRun("run-1", "r-1", "prod", "b-prod")
	f := newFakeAPI(t, failing, run)
	exec := func(format string, w *bytes.Buffer, args ...string) (int, string) {
		var errOut bytes.Buffer
		s := &statusCmd{requestTimeout: time.Second, format: format, now: func() time.Time { return statusNow },
			newReader: func() (client.Reader, error) { return f.c, nil }}
		view, target, err := statusQuery(args)
		if err != nil {
			t.Fatal(err)
		}
		return s.run(context.Background(), Env{Stdout: w, Stderr: &errOut, Now: s.now}, view, target), errOut.String()
	}

	var out bytes.Buffer
	code, errOut := exec("json", &out, "binding", "prod")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	var rep StatusReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || !rep.Complete || rep.Bindings[0].Current.Outcomes.Counts.Fail != 3 {
		t.Errorf("failing evidence, complete query: %v %+v", err, rep)
	}
	out.Reset()
	if code, _ = exec("text", &out, "binding", "prod"); code != 0 || !strings.Contains(out.String(), "Outcomes:  pass 0, fail 3") {
		t.Errorf("text exit %d:\n%s", code, out.String())
	}

	// A denied run is an incomplete query: exit 1, valid JSON, no log line.
	f.fail["get AssessmentRun run-1"] = forbidden("AssessmentRun", "run-1")
	out.Reset()
	code, errOut = exec("json", &out, "binding", "prod")
	if code != 1 || !strings.Contains(errOut, "status is incomplete") {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
	rep = StatusReport{}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Complete || len(rep.Errors) != 1 || rep.Errors[0].Reason != "Forbidden" || len(rep.Bindings) != 1 {
		t.Errorf("partial JSON: %v %+v\n%s", err, rep, out.String())
	}
	delete(f.fail, "get AssessmentRun run-1")

	// An output failure exits 1 in both formats.
	for _, format := range []string{"text", "json"} {
		var errOut bytes.Buffer
		s := &statusCmd{requestTimeout: time.Second, format: format, newReader: func() (client.Reader, error) { return f.c, nil }}
		if code := s.run(context.Background(), Env{Stdout: failWriter{}, Stderr: &errOut}, StatusOverview, ""); code != 1 || !strings.Contains(errOut.String(), "broken pipe") {
			t.Errorf("%s: exit %d stderr %q", format, code, errOut.String())
		}
	}

	// The format is checked before any read.
	var o, e bytes.Buffer
	if code := Status(context.Background(), Env{Stdout: &o, Stderr: &e}, []string{"--format", "yaml"}); code != 1 || o.Len() != 0 || !strings.Contains(e.String(), `--format must be text or json, not "yaml"`) {
		t.Errorf("exit %d stdout %q stderr %q", code, o.String(), e.String())
	}
}

// TestStatusExamples: the overview and detail examples of the documentation
// are the output of the command. KONSTAPEL_UPDATE_GOLDEN=1 rewrites them.
func TestStatusExamples(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "examples", "status")
	prod := statusBinding("prod", "b-prod", &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-7", "r-7"),
		Current: currentOf(v1alpha1.BasisUsable, evidenceOf("Complete", 6, 6), v1alpha1.OutcomeCounts{Pass: 4, Fail: 2})})
	prod.Status.Assessment.Current.Basis.Run = ref("run-7", "r-7")
	prod.Status.Assessment.Current.NextExpiry = mtp(90 * time.Minute)
	prod.Status.Assessment.Current.OldestEvaluation = mtp(-30 * time.Minute)
	prod.Status.Conditions = []metav1.Condition{{Type: "Resolved", Status: "True", Reason: "Resolved", ObservedGeneration: 3},
		{Type: "EngineReady", Status: "True", Reason: "AllReady", ObservedGeneration: 3}}
	staging := statusBinding("staging", "b-staging", &v1alpha1.BindingAssessmentStatus{LatestRun: ref("run-5", "r-5"),
		Current: currentOf(v1alpha1.BasisExpired, v1alpha1.EvidenceSummary{}, v1alpha1.OutcomeCounts{})})
	staging.Status.Assessment.Current.Basis.Run = ref("run-5", "r-5")
	staging.Status.Assessment.Current.Basis.Reason = "the evidence is older than maxEvidenceAge"
	staging.Status.Conditions = []metav1.Condition{{Type: "Resolved", Status: "True", Reason: "Resolved", ObservedGeneration: 3},
		{Type: "EngineReady", Status: "False", Reason: "PolicyNotReady", Message: "1 policy is not ready", ObservedGeneration: 2}}
	dev := statusBinding("dev", "b-dev", nil)

	run := statusRun("run-7", "r-7", "prod", "b-prod")
	run.UID = types.UID("r-7")
	run.Spec.Trigger = &v1alpha1.RunTrigger{Type: v1alpha1.TriggerScheduled}
	run.Status.Scope = &v1alpha1.FrozenScope{NamespaceCount: 4, Revision: "rev-12"}
	run.Status.Window = &v1alpha1.CaptureWindow{Started: mt(-3 * time.Hour), Closed: mtp(-2 * time.Hour)}
	run.Status.Summary = &v1alpha1.AssessmentSummary{Evidence: evidenceOf("Complete", 6, 6), Outcomes: v1alpha1.OutcomeCounts{Pass: 4, Fail: 2},
		Export: "Assessment", OldestEvaluation: mtp(-150 * time.Minute)}
	run.Status.Scan = &v1alpha1.RunScanStatus{Authorization: v1alpha1.RunScanNotAuthorized, Reason: v1alpha1.ScanNotAuthorizedDisabled,
		BindingGeneration: 3, Trigger: v1alpha1.TriggerScheduled}
	run.Status.Publication = &v1alpha1.PublicationStatus{Phase: "Committed", Availability: "Available", Cleanup: v1alpha1.PublicationCleanup{State: "NotDue"},
		PublishedAt: mtp(-2 * time.Hour), ExpiresAt: mtp(2000 * time.Hour), Destination: &v1alpha1.PublicationDestination{ID: "central"}}

	overview := &StatusObservation{View: StatusOverview, ReadAt: statusNow, Bindings: []v1alpha1.ComplianceBinding{*dev, *prod, *staging}}
	detail := observe(prod, run)
	detail.Runs[0].Roles = []RunRole{RoleLatestRun, RoleCurrentBasis}
	runView := &StatusObservation{View: StatusRun, Name: "run-7", ReadAt: statusNow, Runs: []RunObservation{{Ref: v1alpha1.RunReference{Name: "run-7"}, Run: run}}}
	type example struct {
		o       *StatusObservation
		verbose bool
	}
	for file, ex := range map[string]example{"overview.txt": {overview, false}, "binding.txt": {detail, false}, "run.txt": {runView, false},
		"binding-verbose.txt": {detail, true}} {
		got := renderCompact(t, ex.o)
		if ex.verbose {
			got = renderText(t, ex.o)
		}
		path := filepath.Join(dir, file)
		if os.Getenv("KONSTAPEL_UPDATE_GOLDEN") != "" {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil || string(want) != got {
			t.Errorf("%s differs (err %v). Got:\n%s", file, err, got)
		}
	}
	js, _ := renderJSON(t, detail)
	path := filepath.Join(dir, "binding.json")
	if os.Getenv("KONSTAPEL_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, []byte(js), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(path); err != nil || string(want) != js {
		t.Errorf("binding.json differs (err %v). Got:\n%s", err, js)
	}
	// The documentation shows the files and no other text as output.
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "integration", "assessment-workflows.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"overview.txt", "binding.txt", "run.txt", "binding-verbose.txt"} {
		want, _ := os.ReadFile(filepath.Join(dir, file))
		if !strings.Contains(string(doc), string(want)) {
			t.Errorf("assessment-workflows.md does not show the example %s", file)
		}
	}
	// The live examples: TestLiveStatusCLI (internal/controller, acceptance
	// group assessments) compares them with the output on a cluster.
	for _, file := range []string{"overview.txt", "binding.txt", "run.txt", "binding-partial.txt"} {
		want, err := os.ReadFile(filepath.Join(dir, "live", file))
		if err != nil || !strings.Contains(string(doc), "```text\n"+string(want)+"```\n") {
			t.Errorf("assessment-workflows.md does not show the live example %s (err %v)", file, err)
		}
	}
}
