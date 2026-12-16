package trivy_test

// Tasks 4.1 and 4.2: the pure evaluator trivy.Evaluate, the in-tree
// reporting evaluator of the shared seam (design Decision 4 and its
// aggregation rules, owner decision A of 2026-12-15). Only usable
// (provably fresh) evidence decides an outcome. Payload version 1 proves
// no evaluation time (design open point O1), so under the current
// contract exposure never fails and never passes, and coverage is never
// attributable: observe pins that for every evaluation through
// trivy.Evaluate. The cases of a usable failure are synthetic: they
// supply a proven evaluation time through the test-only
// trivy.EvaluateWithProvenEvaluationTimes (observeProven) and are not
// evidence that real Trivy assessments are ready.

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// The reports of vulnerabilityReport were processed at 10:00; evalAt is
// within the default 2h maxEvidenceAge of that, staleAt is not.
var (
	evalAt  = time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	staleAt = time.Date(2026, 12, 14, 12, 0, 1, 0, time.UTC)
)

// onOS declares the operating system on every Pod spec and template of
// the listed objects, so the frozen platform is resolved (task 3.1).
func onOS(os string) func(collector.ListedObject) {
	return func(l collector.ListedObject) {
		spec := assessment.Map(l.Object["spec"])
		if t := assessment.Map(assessment.At(l.Object, "spec", "jobTemplate", "spec", "template", "spec")); t != nil {
			spec = t
		} else if t := assessment.Map(assessment.At(l.Object, "spec", "template", "spec")); t != nil {
			spec = t
		}
		spec["os"] = assessment.Object{"name": os}
	}
}

// withEphemeral adds an ephemeral debug container to every Pod.
func withEphemeral(l collector.ListedObject) {
	if l.Resource == "/v1/pods" {
		spec := assessment.Map(l.Object["spec"])
		spec["ephemeralContainers"] = []any{assessment.Object{"name": "debug", "image": "busybox:1"}}
	}
}

// freezeWith freezes the phases' inventory after changing the listed
// objects.
func freezeWith(t *testing.T, change []func(collector.ListedObject), ps ...phase) collector.ContainerInventory {
	t.Helper()
	var workloads, host []collector.ListedObject
	for _, p := range ps {
		w, h := hostListing(p)
		workloads, host = append(workloads, w...), append(host, h...)
	}
	for _, l := range append(slices.Clone(workloads), host...) {
		for _, c := range change {
			c(l)
		}
	}
	inv, err := collector.FreezeContainers(workloads, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// summarized gives a report the summary its findings have, as the
// operator writes it.
func summarized(r object) object {
	counts := map[string]int{}
	for _, f := range r["report"].(object)["vulnerabilities"].([]any) {
		counts[f.(object)["severity"].(string)]++
	}
	r["report"].(object)["summary"] = object{"criticalCount": counts["CRITICAL"], "highCount": counts["HIGH"], "mediumCount": counts["MEDIUM"],
		"lowCount": counts["LOW"], "unknownCount": counts["UNKNOWN"], "noneCount": 0}
	return r
}

// report is a well-formed report of container in namespace ns.
func report(ns, name, container, digest string, fs ...vuln) object {
	return summarized(vulnerabilityReport(ns, name, container, digest, fs...))
}

// payloadOf collects lists for the inventory and returns the payload a
// capture would retain.
func payloadOf(t *testing.T, inv collector.ContainerInventory, scope provider.Scope, lists map[string][]object, errs map[string]error) json.RawMessage {
	t.Helper()
	c, _, err := trivy.Collect(context.Background(), collectionOf(t, inv, scope), stubSources{lists: lists, errs: errs})
	if err != nil {
		t.Fatal(err)
	}
	return encode(t, c)
}

// closedAt is in as a run over the same collection that closes at at
// would freeze it: its evaluation time and the payload's reference time
// (owner decision O3) are both at.
func closedAt(t *testing.T, in provider.ReportingInput, at time.Time) provider.ReportingInput {
	t.Helper()
	in.At, in.Payload = at, mustAssessedAt(t, in.Payload, at)
	return in
}

func mustAssessedAt(t *testing.T, payload json.RawMessage, at time.Time) json.RawMessage {
	t.Helper()
	b, err := trivy.WithAssessedAt(payload, at)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// inputOf is the frozen evaluation input of a run over inv that expects
// the coverage check and the exposure check (with parameters exposure)
// for every workload.
func inputOf(t *testing.T, inv collector.ContainerInventory, payload json.RawMessage, at time.Time, exposure string) provider.ReportingInput {
	t.Helper()
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	// The run that closes at at freezes it as the payload's reference
	// time (owner decision O3).
	payload, err = trivy.WithAssessedAt(payload, at)
	if err != nil {
		t.Fatal(err)
	}
	in := provider.ReportingInput{PayloadVersion: trivy.CaptureVersion, EvaluatorVersion: trivy.EvaluatorVersion, Payload: payload, At: at,
		Containers: raw, MaxEvidenceAge: 2 * time.Hour,
		Checks: []provider.ReportingCheck{
			{Name: "coverage", Kind: trivy.CoverageKind, CheckRevision: "r1"},
			{Name: "exposure", Kind: trivy.ExposureKind, CheckRevision: "r2"},
		}}
	if exposure != "" {
		in.Checks[1].Parameters = json.RawMessage(`{"minimumSeverity":"` + exposure + `"}`)
	}
	for _, s := range collectionOf(t, inv, provider.Scope{}).Subjects {
		s.Checks = []string{"coverage", "exposure"}
		in.Subjects = append(in.Subjects, s)
	}
	return in
}

// observe evaluates in with trivy.Evaluate and returns its observations
// by subject UID and check, requiring exactly one per expectation and
// nothing that the shared seam would refuse (external.AssessInTree).
// Payload version 1 evidence is never usable (owner decision A, design
// open point O1): no observation fails or passes.
func observe(t *testing.T, in provider.ReportingInput) map[string]provider.ReportingObservation {
	t.Helper()
	out := observeWith(t, in, nil)
	for k, o := range out {
		if o.Outcome != "" || o.State == string(collector.Attributable) || o.Evaluated != nil {
			t.Errorf("%s: payload version 1 evidence decided an outcome: %+v", k, o)
		}
	}
	return out
}

// provenAtProcessing is a synthetic proof that each report's evaluation
// time is its processing time. No producer contract proves it (design
// open point O1); it stands for a future contract that proves an
// evaluation time.
func provenAtProcessing(r trivy.Report) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339, r.Provenance.ProcessedAt)
	return at, err == nil
}

// provenBefore is a synthetic proof that each report's evaluation time is
// d before its processing time.
func provenBefore(d time.Duration) func(trivy.Report) (time.Time, bool) {
	return func(r trivy.Report) (time.Time, bool) {
		at, ok := provenAtProcessing(r)
		return at.Add(-d), ok
	}
}

// observeProven is observe with the synthetic proof provenAtProcessing,
// through the test-only trivy.EvaluateWithProvenEvaluationTimes.
func observeProven(t *testing.T, in provider.ReportingInput) map[string]provider.ReportingObservation {
	t.Helper()
	return observeWith(t, in, provenAtProcessing)
}

func observeWith(t *testing.T, in provider.ReportingInput, proof func(trivy.Report) (time.Time, bool)) map[string]provider.ReportingObservation {
	t.Helper()
	ev, err := trivy.Evaluate(in)
	if proof != nil {
		ev, err = trivy.EvaluateWithProvenEvaluationTimes(in, proof)
	}
	if err != nil {
		t.Fatal(err)
	}
	inv := external.Inventory{}
	n := 0
	for _, s := range in.Subjects {
		inv.Subjects = append(inv.Subjects, external.Subject{UID: s.UID, NamespaceUID: s.NamespaceUID, Resource: s.Resource, Name: s.Name, Checks: s.Checks})
		n += len(s.Checks)
	}
	if _, err := external.AssessInTree(inv, in.At, ev); err != nil {
		t.Fatalf("the shared seam refuses the evaluation: %v", err)
	}
	out := map[string]provider.ReportingObservation{}
	for _, o := range ev.Observations {
		out[o.Subject+"/"+o.Check] = o
		if o.Outcome == "pass" {
			t.Errorf("%s/%s passed: %+v", o.Subject, o.Check, o)
		}
	}
	if len(out) != n || ev.StaleScopes != 0 {
		t.Fatalf("%d observations for %d expectations (stale scopes %d)", len(out), n, ev.StaleScopes)
	}
	return out
}

func reasonsOf(o provider.ReportingObservation) string { return strings.Join(o.Reasons, "\n") }

// reasonLine is the reason that names the container, or "".
func reasonLine(o provider.ReportingObservation, container string) string {
	for _, r := range o.Reasons {
		if strings.Contains(r, " container "+container+" of ") {
			return r
		}
	}
	return ""
}

// shop is the shop phase with resolved Linux platforms and its frozen
// inventory.
func shop(t *testing.T) (phase, collector.ContainerInventory) {
	t.Helper()
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	return p, freezeWith(t, []func(collector.ListedObject){onOS("linux")}, p)
}

func evalShop(t *testing.T, at time.Time, exposure string, rs ...object) map[string]provider.ReportingObservation {
	t.Helper()
	return observe(t, shopInput(t, at, exposure, rs...))
}

// evalShopProven is evalShop with the synthetic proof provenAtProcessing.
func evalShopProven(t *testing.T, at time.Time, exposure string, rs ...object) map[string]provider.ReportingObservation {
	t.Helper()
	return observeProven(t, shopInput(t, at, exposure, rs...))
}

func shopInput(t *testing.T, at time.Time, exposure string, rs ...object) provider.ReportingInput {
	t.Helper()
	p, inv := shop(t)
	return inputOf(t, inv, payloadOf(t, inv, scopeOf(p), map[string][]object{"shop": rs}, nil), at, exposure)
}

var (
	high     = vuln{"CVE-1", "openssl", "HIGH", ""}
	critical = vuln{"CVE-2", "zlib", "CRITICAL", ""}
	medium   = vuln{"CVE-3", "musl", "MEDIUM", "1.2.5"}
	low      = vuln{"CVE-4", "busybox", "LOW", "1.36.2"}
	unknown  = vuln{"CVE-5", "curl", "UNKNOWN", ""}
)

// Both workload associations of the Pod (the Deployment and the Pod)
// share its uses and get the same observations.
func sameForEveryAssociation(t *testing.T, got map[string]provider.ReportingObservation) {
	t.Helper()
	for _, c := range []string{"coverage", "exposure"} {
		d, p := got["shop-deploy/"+c], got["shop-pod/"+c]
		d.Subject, p.Subject = "", ""
		if !reflect.DeepEqual(d, p) {
			t.Errorf("%s: the Deployment's %+v differs from the Pod's %+v", c, d, p)
		}
	}
}

// ---- Outcomes ----

// Every container has attributable evidence and nothing at or above the
// threshold: exposure is still not a pass. The scan provenance is not
// recorded (ScannerConfigurationUnknown), and freshness needs operator
// settings no report records (OperatorConfigurationUnknown), so both
// checks are unresolved and name every container. A proven evaluation
// time does not change that: it is not scan provenance.
func TestEvaluateCleanEvidenceNeverPasses(t *testing.T) {
	rs := []object{report("shop", "replicaset-web-1-app", "app", digestApp, low), report("shop", "replicaset-web-1-init", "init", digestInit)}
	got := evalShop(t, evalAt, "", rs...)
	sameForEveryAssociation(t, got)
	exp, cov := got["shop-pod/exposure"], got["shop-pod/coverage"]
	if exp.State != string(collector.Unresolved) || exp.Outcome != "" || exp.Evaluated != nil {
		t.Errorf("exposure %+v, want unresolved", exp)
	}
	for _, c := range []string{"app", "init"} {
		if l := reasonLine(exp, c); !strings.Contains(l, "(Correlated)") || !strings.Contains(l, trivy.ReasonScannerConfigurationUnknown) ||
			!strings.Contains(l, trivy.ReasonOperatorConfigurationUnknown) || strings.Contains(l, "fails") || strings.Contains(l, "reported") {
			t.Errorf("exposure reason for %s: %q", c, l)
		}
		// Coverage never reads filtering: its reasons are attribution and
		// freshness only.
		if l := reasonLine(cov, c); !strings.Contains(l, trivy.ReasonOperatorConfigurationUnknown) || strings.Contains(l, trivy.ReasonScannerConfigurationUnknown) {
			t.Errorf("coverage reason for %s: %q", c, l)
		}
	}
	if cov.State != string(collector.Unresolved) || cov.Outcome != "" {
		t.Errorf("coverage %+v, want unresolved", cov)
	}
	got = evalShopProven(t, evalAt, "", rs...)
	if o := got["shop-pod/coverage"]; o.State != string(collector.Unresolved) || o.Outcome != "" || o.Reasons[0] != trivy.ReasonScanProvenanceUnavailable {
		t.Errorf("proven coverage %+v", o)
	}
	if o := got["shop-pod/exposure"]; o.State != string(collector.Unresolved) || o.Outcome != "" || !strings.Contains(reasonLine(o, "app"), trivy.ReasonScannerConfigurationUnknown) {
		t.Errorf("proven exposure %+v", o)
	}
}

// One container fails in usable evidence (synthetic proven time):
// exposure fails for the workload and names that container, evaluated at
// the proven evaluation time; the clean container stays named with its
// limitation, and the unverified filtering provenance is stated on the
// failing one too. The same reports under payload version 1 are not
// usable: the finding is kept in the reasons beside its blocking reason,
// and nothing fails.
func TestEvaluateOneContainerFails(t *testing.T) {
	rs := []object{report("shop", "replicaset-web-1-app", "app", digestApp, high, low), report("shop", "replicaset-web-1-init", "init", digestInit)}
	in := shopInput(t, evalAt, "", rs...)
	proven := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	got := observeWith(t, in, provenBefore(30*time.Minute))
	sameForEveryAssociation(t, got)
	exp := got["shop-pod/exposure"]
	if exp.State != string(collector.Attributable) || exp.Outcome != "fail" || exp.Evaluated == nil || !exp.Evaluated.Equal(proven) {
		t.Fatalf("exposure %+v, want a failure evaluated at the proven evaluation time", exp)
	}
	if l := reasonLine(exp, "app"); !strings.Contains(l, "fails: 1 findings at or above High (CVE-1)") || !strings.Contains(l, trivy.ReasonScannerConfigurationUnknown) {
		t.Errorf("failing reason %q", l)
	}
	if l := reasonLine(exp, "init"); strings.Contains(l, "fails") || !strings.Contains(l, trivy.ReasonScannerConfigurationUnknown) {
		t.Errorf("clean container's reason %q", l)
	}
	if got["shop-pod/coverage"].State != string(collector.Unresolved) {
		t.Errorf("coverage %+v", got["shop-pod/coverage"])
	}
	v1 := observe(t, in)["shop-pod/exposure"]
	if l := reasonLine(v1, "app"); v1.State != string(collector.Unresolved) ||
		!strings.Contains(l, "reported; freshness unverified: 1 findings at or above High (CVE-1): "+trivy.ReasonOperatorConfigurationUnknown) || strings.Contains(l, trivy.StaleFindingLabel) {
		t.Errorf("payload version 1: %+v", v1)
	}
}

// A usable failure and a missing container: exposure fails rather than
// becoming unknown, and names the missing container; coverage is
// incomplete (Missing) and names it too. Incompleteness never hides a
// failure that usable evidence establishes.
func TestEvaluateFailurePlusMissing(t *testing.T) {
	got := evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, critical))
	exp, cov := got["shop-pod/exposure"], got["shop-pod/coverage"]
	if exp.State != string(collector.Attributable) || exp.Outcome != "fail" || !strings.Contains(reasonLine(exp, "app"), "fails: 1 findings at or above High (CVE-2)") {
		t.Errorf("exposure %+v", exp)
	}
	for _, o := range []provider.ReportingObservation{exp, cov} {
		if l := reasonLine(o, "init"); !strings.Contains(l, "(Missing): "+trivy.ReasonReportMissing) {
			t.Errorf("missing init container not named: %q", l)
		}
	}
	if cov.State != string(collector.Missing) || cov.Outcome != "" || strings.Contains(reasonLine(cov, "app"), ": ") {
		t.Errorf("coverage %+v, want incomplete with only the missing container lacking", cov)
	}
	// Under payload version 1 the same failure is not usable: nothing
	// fails, and the finding stays named.
	v1 := evalShop(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, critical))["shop-pod/exposure"]
	if !strings.Contains(reasonLine(v1, "app"), "reported; freshness unverified: 1 findings at or above High (CVE-2)") {
		t.Errorf("payload version 1: %+v", v1)
	}
}

// Only missing evidence: both checks are Missing and name each container.
func TestEvaluateMissingOnly(t *testing.T) {
	got := evalShop(t, evalAt, "")
	for _, c := range []string{"coverage", "exposure"} {
		o := got["shop-pod/"+c]
		if o.State != string(collector.Missing) || o.Outcome != "" || len(o.Reasons) != 2 {
			t.Errorf("%s: %+v", c, o)
		}
		for _, name := range []string{"app", "init"} {
			if !strings.Contains(reasonLine(o, name), trivy.ReasonReportMissing) {
				t.Errorf("%s: %s not named: %v", c, name, o.Reasons)
			}
		}
	}
}

// Owner decision A: a usable failure becomes stale as the evaluation time
// passes maxEvidenceAge. Both checks are then Rejected, exposure is not a
// failure and has no evaluation time, and the finding stays in the
// reasons labelled "previously reported; current evidence stale". The
// capture keeps the finding, its attribution and its original
// timestamps: evaluation never changes or refreshes them. A proven
// evaluation time older than the processing time makes the evidence
// stale even when the processing time is not.
func TestEvaluateFreshFailureBecomesStale(t *testing.T) {
	rs := []object{report("shop", "replicaset-web-1-app", "app", digestApp, high), report("shop", "replicaset-web-1-init", "init", digestInit)}
	in := shopInput(t, evalAt, "", rs...)
	payload := slices.Clone(in.Payload)
	if o := observeProven(t, in)["shop-pod/exposure"]; o.Outcome != "fail" {
		t.Fatalf("fresh: %+v", o)
	}
	for name, c := range map[string]struct {
		at    time.Time
		proof func(trivy.Report) (time.Time, bool)
	}{
		"processing time older than the age": {staleAt, provenAtProcessing},
		"exactly the age is not stale":       {evalAt.Add(time.Hour), provenAtProcessing},
		"proven time older than the age":     {evalAt.Add(31 * time.Minute), provenBefore(30 * time.Minute)},
		"payload version 1 at a stale time":  {staleAt, nil},
	} {
		t.Run(name, func(t *testing.T) {
			later := closedAt(t, in, c.at)
			got := observeWith(t, later, c.proof)
			exp, cov := got["shop-pod/exposure"], got["shop-pod/coverage"]
			if name == "exactly the age is not stale" {
				if exp.Outcome != "fail" {
					t.Errorf("exposure %+v, want a failure at exactly maxEvidenceAge", exp)
				}
				return
			}
			if exp.State != string(collector.Rejected) || exp.Outcome != "" || exp.Evaluated != nil {
				t.Errorf("exposure %+v, want Rejected as stale", exp)
			}
			if l := reasonLine(exp, "app"); !strings.Contains(l, "(Correlated): "+trivy.StaleFindingLabel+": 1 findings at or above High (CVE-1): ") ||
				!strings.Contains(l, trivy.ReasonOlderThanMaxEvidenceAge) || strings.Contains(l, "fails") {
				t.Errorf("stale finding not kept and labelled: %q", l)
			}
			if cov.State != string(collector.Rejected) || !strings.Contains(reasonLine(cov, "app"), trivy.ReasonOlderThanMaxEvidenceAge) ||
				strings.Contains(reasonsOf(cov), "CVE-1") {
				t.Errorf("coverage %+v, want Rejected as stale", cov)
			}
		})
	}
	// The capture is unchanged: the finding, its attribution and the
	// original processing time stay as collected.
	if !slices.Equal(in.Payload, payload) {
		t.Fatal("evaluation changed the payload")
	}
	p, err := trivy.DecodePayload(trivy.CaptureVersion, in.Payload)
	if err != nil {
		t.Fatal(err)
	}
	kept := false
	for _, r := range p.Reports {
		if r.Name == "replicaset-web-1-app" {
			kept = len(r.Findings) == 1 && r.Findings[0].VulnerabilityID == "CVE-1" && r.Provenance.ProcessedAt == "2026-12-14T10:00:00Z"
		}
	}
	for _, u := range p.Uses {
		if u.Container.Name == "app" && (u.Status != trivy.Correlated || len(u.Reports) != 1) {
			kept = false
		}
	}
	if !kept {
		t.Errorf("the capture does not keep the stale finding with its attribution and timestamp: %+v", p.Reports)
	}
}

// Stale evidence: stale clean evidence is Rejected for both checks, a
// stale violation is Rejected too and never fails (owner decision A,
// reversing owner choice 18), and a report for an old digest or an old
// workload UID never fills the gap and never fails.
func TestEvaluateStaleOrReplacedImageEvidence(t *testing.T) {
	for name, proof := range map[string]func(trivy.Report) (time.Time, bool){"payload version 1": nil, "proven": provenAtProcessing} {
		t.Run("stale violation, "+name, func(t *testing.T) {
			in := shopInput(t, staleAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, high), report("shop", "replicaset-web-1-init", "init", digestInit))
			got := observeWith(t, in, proof)
			if o := got["shop-pod/exposure"]; o.State != string(collector.Rejected) || o.Outcome != "" ||
				!strings.Contains(reasonLine(o, "app"), trivy.StaleFindingLabel+": 1 findings at or above High (CVE-1)") {
				t.Errorf("exposure %+v", o)
			}
			if o := got["shop-pod/coverage"]; o.State != string(collector.Rejected) || !strings.Contains(reasonsOf(o), trivy.ReasonOlderThanMaxEvidenceAge) ||
				strings.Contains(reasonsOf(o), trivy.ReasonOperatorConfigurationUnknown) {
				t.Errorf("coverage %+v, want rejected as stale", o)
			}
		})
		t.Run("stale clean, "+name, func(t *testing.T) {
			in := shopInput(t, staleAt, "", report("shop", "replicaset-web-1-app", "app", digestApp), report("shop", "replicaset-web-1-init", "init", digestInit))
			got := observeWith(t, in, proof)
			for _, c := range []string{"coverage", "exposure"} {
				if o := got["shop-pod/"+c]; o.State != string(collector.Rejected) || o.Outcome != "" || strings.Contains(reasonsOf(o), trivy.StaleFindingLabel) {
					t.Errorf("%s: %+v", c, o)
				}
			}
		})
	}
	t.Run("old digest", func(t *testing.T) {
		got := evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestOld, critical), report("shop", "replicaset-web-1-init", "init", digestInit))
		o := got["shop-pod/exposure"]
		if o.Outcome == "fail" || o.State != string(collector.Unresolved) || !strings.Contains(reasonLine(o, "app"), "(Rejected): "+trivy.ReasonReportDigestMismatch) {
			t.Errorf("exposure %+v: an old image's finding decided it", o)
		}
	})
	t.Run("old workload UID", func(t *testing.T) {
		old := report("shop", "replicaset-web-1-app", "app", digestApp, critical)
		old["metadata"].(object)["ownerReferences"].([]any)[0].(object)["uid"] = "shop-rs-old"
		got := evalShopProven(t, evalAt, "", old)
		o := got["shop-pod/exposure"]
		if o.Outcome == "fail" || o.State != string(collector.Rejected) || !strings.Contains(reasonLine(o, "app"), "(Rejected): "+trivy.ReasonOwnerUIDMismatch) {
			t.Errorf("exposure %+v: an old workload's finding decided it", o)
		}
	})
}

// Regular and init containers are each in the denominator: an init
// container's usable finding fails the workload, and a report counts only
// for its own container.
func TestEvaluateRegularAndInitContainers(t *testing.T) {
	got := evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp), report("shop", "replicaset-web-1-init", "init", digestInit, high))
	o := got["shop-pod/exposure"]
	if o.Outcome != "fail" || !strings.Contains(reasonLine(o, "init"), "fails") || strings.Contains(reasonLine(o, "app"), "fails") {
		t.Errorf("init failure: %+v", o)
	}
	if !strings.HasPrefix(reasonLine(o, "init"), "init container init of Pod shop/web-1-x") || !strings.HasPrefix(reasonLine(o, "app"), "regular container app of Pod shop/web-1-x") {
		t.Errorf("container labels: %v", o.Reasons)
	}
	// The regular container's report never stands in for the init
	// container's.
	got = evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp))
	if l := reasonLine(got["shop-pod/coverage"], "init"); !strings.Contains(l, "(Missing)") {
		t.Errorf("init container without a report: %q", l)
	}
}

// Reports for different containers are never pooled: a report for a
// container that is not in the inventory names no use and decides
// nothing, and two containers' clean reports never make a pass.
func TestEvaluateNeverPoolsContainers(t *testing.T) {
	got := evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-sidecar", "sidecar", digestApp, critical),
		report("shop", "replicaset-web-1-app", "app", digestApp))
	o := got["shop-pod/exposure"]
	if o.Outcome == "fail" || strings.Contains(reasonsOf(o), "sidecar") || !strings.Contains(reasonLine(o, "init"), "(Missing)") {
		t.Errorf("exposure %+v", o)
	}
	// The init container's report is not evidence for the app container,
	// even with the same digest.
	got = evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-init", "app", digestInit, critical))
	if o := got["shop-pod/exposure"]; o.Outcome == "fail" {
		t.Errorf("a report of another digest failed the app container: %+v", o)
	}
}

// Conflicting duplicate reports for one container: exposure fails if
// either holds a disallowed finding in usable evidence, in any order, and
// is otherwise unresolved; the passing report is never chosen. When only
// a stale competing report fails, nothing fails: its finding stays
// labelled as stale. Identical duplicates count once.
func TestEvaluateCompetingReports(t *testing.T) {
	clean := report("shop", "replicaset-web-1-app-a", "app", digestApp)
	vulnerable := report("shop", "replicaset-web-1-app-b", "app", digestApp, high)
	later := report("shop", "replicaset-web-1-app-c", "app", digestApp)
	later["report"].(object)["updateTimestamp"] = "2026-12-14T10:30:00Z"
	staleVulnerable := report("shop", "replicaset-web-1-app-d", "app", digestApp, high)
	staleVulnerable["report"].(object)["updateTimestamp"] = "2026-12-14T08:59:59Z"
	init := report("shop", "replicaset-web-1-init", "init", digestInit)
	for name, c := range map[string]struct {
		rs    []object
		fail  bool
		state collector.ObservationState
	}{
		"clean and vulnerable":       {[]object{clean, vulnerable, init}, true, collector.Attributable},
		"vulnerable and clean":       {[]object{vulnerable, init, clean}, true, collector.Attributable},
		"two clean, differing":       {[]object{later, clean, init}, false, collector.Unresolved},
		"two clean, differing rev":   {[]object{init, clean, later}, false, collector.Unresolved},
		"only a stale one fails":     {[]object{clean, staleVulnerable, init}, false, collector.Unresolved},
		"only a stale one fails rev": {[]object{init, staleVulnerable, clean}, false, collector.Unresolved},
	} {
		t.Run(name, func(t *testing.T) {
			got := evalShopProven(t, evalAt, "", c.rs...)
			o := got["shop-pod/exposure"]
			if (o.Outcome == "fail") != c.fail || o.State != string(c.state) {
				t.Errorf("exposure %+v", o)
			}
			l := reasonLine(o, "app")
			if !strings.Contains(l, "(Competing)") || !strings.Contains(l, trivy.ReasonCompetingReports) {
				t.Errorf("competing container reason %q", l)
			}
			if strings.HasPrefix(name, "only a stale") && (!strings.Contains(l, trivy.StaleFindingLabel+": 1 findings at or above High (CVE-1)") ||
				!strings.Contains(l, trivy.ReasonOlderThanMaxEvidenceAge) || strings.Contains(l, "fails")) {
				t.Errorf("stale competing finding: %q", l)
			}
			if cov := got["shop-pod/coverage"]; cov.State != string(collector.Unresolved) || !strings.Contains(reasonLine(cov, "app"), trivy.ReasonCompetingReports) {
				t.Errorf("coverage %+v", cov)
			}
		})
	}
	// Order never matters: every permutation gives the same answer.
	var want []provider.ReportingObservation
	rs := []object{clean, vulnerable, later, init}
	for _, perm := range permutations(len(rs)) {
		var listed []object
		for _, i := range perm {
			listed = append(listed, rs[i])
		}
		p, inv := shop(t)
		ev, err := trivy.EvaluateWithProvenEvaluationTimes(inputOf(t, inv, payloadOf(t, inv, scopeOf(p), map[string][]object{"shop": listed}, nil), evalAt, ""), provenAtProcessing)
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = ev.Observations
		} else if !reflect.DeepEqual(ev.Observations, want) {
			t.Fatalf("order %v changes the evaluation", perm)
		}
	}
	// Identical duplicates are one piece of evidence.
	copyOf := report("shop", "replicaset-web-1-app-copy", "app", digestApp, high)
	got := evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, high), copyOf, init)
	if o := got["shop-pod/exposure"]; o.Outcome != "fail" || !strings.Contains(reasonLine(o, "app"), "(Correlated): fails: 1 findings") {
		t.Errorf("identical duplicates: %+v", o)
	}
}

// The threshold comes from the frozen parameters (default High); unfixed
// findings participate; findings of unknown severity are never ranked
// and keep exposure unresolved at every threshold.
func TestEvaluateThresholds(t *testing.T) {
	findings := []vuln{medium, low}
	for threshold, fail := range map[string]bool{"": false, "Critical": false, "High": false, "Medium": true, "Low": true} {
		got := evalShopProven(t, evalAt, threshold, report("shop", "replicaset-web-1-app", "app", digestApp, findings...), report("shop", "replicaset-web-1-init", "init", digestInit))
		if o := got["shop-pod/exposure"]; (o.Outcome == "fail") != fail {
			t.Errorf("threshold %q: %+v", threshold, o)
		}
	}
	got := evalShopProven(t, evalAt, "Critical", report("shop", "replicaset-web-1-app", "app", digestApp, high, critical))
	if l := reasonLine(got["shop-pod/exposure"], "app"); !strings.Contains(l, "1 findings at or above Critical (CVE-2)") {
		t.Errorf("Critical threshold: %q", l)
	}
	// A Critical finding without a fix fails the default threshold.
	got = evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, critical))
	if o := got["shop-pod/exposure"]; o.Outcome != "fail" {
		t.Errorf("unfixed Critical finding: %+v", o)
	}
	for _, threshold := range []string{"Low", "Critical"} {
		got := evalShopProven(t, evalAt, threshold, report("shop", "replicaset-web-1-app", "app", digestApp, unknown), report("shop", "replicaset-web-1-init", "init", digestInit))
		if o := got["shop-pod/exposure"]; o.Outcome == "fail" || o.State != string(collector.Unresolved) || !strings.Contains(reasonLine(o, "app"), trivy.ReasonUnknownSeverity) {
			t.Errorf("unknown severity at %s: %+v", threshold, o)
		}
	}
	// A failing reason names at most five findings and counts the rest.
	var many []vuln
	for i := range 7 {
		many = append(many, vuln{"CVE-10" + strconv.Itoa(i), "pkg", "HIGH", ""})
	}
	got = evalShopProven(t, evalAt, "", report("shop", "replicaset-web-1-app", "app", digestApp, many...))
	if l := reasonLine(got["shop-pod/exposure"], "app"); !strings.Contains(l, "7 findings at or above High (CVE-100, CVE-101, CVE-102, CVE-103, CVE-104 and 2 more)") {
		t.Errorf("bounded finding list: %q", l)
	}
}

// Hidden findings: a usable report whose summary counts a High finding
// that it does not list cannot fail on it and never proves clean
// exposure (FindingsTruncated).
func TestEvaluateHiddenFindings(t *testing.T) {
	hidden := report("shop", "replicaset-web-1-app", "app", digestApp, low)
	hidden["report"].(object)["summary"].(object)["highCount"] = 1
	got := evalShopProven(t, evalAt, "", hidden, report("shop", "replicaset-web-1-init", "init", digestInit))
	if o := got["shop-pod/exposure"]; o.Outcome == "fail" || o.State != string(collector.Unresolved) || !strings.Contains(reasonLine(o, "app"), trivy.ReasonFindingsTruncated) {
		t.Errorf("hidden finding: %+v", o)
	}
}

// Each attribution status maps to an outcome: a Correlated or Unresolved
// use's own usable reports can fail exposure; Rejected, Missing and
// Unresolved uses otherwise leave both checks incomplete, unresolved
// first, then rejected, then missing. Under payload version 1 the same
// inputs fail nothing.
func TestEvaluateAttributionStatuses(t *testing.T) {
	inv, c, _ := mixedCollection(t, mixedReports())
	in := inputOf(t, inv, encode(t, c), evalAt, "")
	got := observeProven(t, in)
	v1 := observe(t, in)
	for ns, want := range map[string]struct {
		exposure, coverage collector.ObservationState
		fail               bool
	}{
		"shop":  {collector.Attributable, collector.Unresolved, true},
		"cart":  {collector.Rejected, collector.Rejected, false},
		"edge":  {collector.Unresolved, collector.Unresolved, false},
		"noisy": {collector.Unresolved, collector.Unresolved, false},
		"gone":  {collector.Unresolved, collector.Unresolved, false},
	} {
		exp, cov := got[ns+"-pod/exposure"], got[ns+"-pod/coverage"]
		if exp.State != string(want.exposure) || (exp.Outcome == "fail") != want.fail || cov.State != string(want.coverage) {
			t.Errorf("%s: exposure %+v coverage %+v", ns, exp, cov)
		}
		if want.fail && v1[ns+"-pod/exposure"].State != string(collector.Unresolved) {
			t.Errorf("%s: payload version 1 exposure %+v", ns, v1[ns+"-pod/exposure"])
		}
		// The inventory froze no platform (no Node, none declared): an
		// unresolved platform is stated and never passing evidence.
		if !strings.Contains(reasonsOf(cov), string(collector.ReasonPlatformUnknown)) {
			t.Errorf("%s: platform limitation not stated: %v", ns, cov.Reasons)
		}
	}
	if l := reasonLine(got["cart-pod/exposure"], "app"); !strings.Contains(l, "(Rejected): ") || !strings.Contains(l, trivy.ReasonReportDigestMismatch) || strings.Contains(l, "fails") {
		t.Errorf("rejected report decided: %q", l)
	}
	if l := reasonLine(got["gone-pod/exposure"], "app"); !strings.Contains(l, "(Unresolved): ") || !strings.Contains(l, trivy.ReasonSourceUnavailable) {
		t.Errorf("unavailable source: %q", l)
	}
	// An Unresolved use (an unidentified report in its namespace) still
	// fails on its own correlated usable report's finding.
	p := shopPhase("noisy", "registry.example/init@"+digestInit)
	unidentified := report("noisy", "replicaset-web-1-other", "app", digestApp)
	delete(unidentified["metadata"].(object), "uid")
	inv = freezeWith(t, []func(collector.ListedObject){onOS("linux")}, p)
	got = observeProven(t, inputOf(t, inv, payloadOf(t, inv, scopeOf(p), map[string][]object{"noisy": {report("noisy", "replicaset-web-1-app", "app", digestApp, high), unidentified}}, nil), evalAt, ""))
	if o := got["noisy-pod/exposure"]; o.Outcome != "fail" || !strings.Contains(reasonLine(o, "app"), "(Unresolved): fails") {
		t.Errorf("unresolved use with a correlated finding: %+v", o)
	}
}

// Freshness follows the task 1.3 rule from the frozen inputs, as owner
// decision A applies it. A future, missing or invalid processing time is
// unknown, never fresh, whatever a proof says; a body the operator did
// not write is never usable (owner choice 15 reversed), so its failing
// finding is not a failure; a proven evaluation time after the
// processing time is invalid, and no proof leaves the report unproven. In
// each case the finding stays named beside its blocking reason.
func TestEvaluateFreshnessReasons(t *testing.T) {
	failing := func(change func(object)) object {
		r := report("shop", "replicaset-web-1-app", "app", digestApp, high)
		change(r)
		return r
	}
	for name, c := range map[string]struct {
		r      object
		proof  func(trivy.Report) (time.Time, bool)
		reason string
	}{
		"future": {failing(func(r object) { r["report"].(object)["updateTimestamp"] = "2026-12-14T12:00:00Z" }), provenAtProcessing, trivy.ReasonEvaluationTimeInFuture},
		"missing": {failing(func(r object) { delete(r["report"].(object), "updateTimestamp") }), func(trivy.Report) (time.Time, bool) { return evalAt.Add(-time.Minute), true },
			trivy.ReasonEvaluationTimeMissing},
		"invalid": {failing(func(r object) { r["report"].(object)["updateTimestamp"] = "yesterday" }), func(trivy.Report) (time.Time, bool) { return evalAt.Add(-time.Minute), true },
			trivy.ReasonEvaluationTimeInvalid},
		"foreign writer": {failing(func(r object) {
			r["metadata"].(object)["managedFields"].([]any)[0].(object)["manager"] = "kubectl-create"
		}), provenAtProcessing, trivy.ReasonForeignReportWriter},
		"proven after processing": {failing(func(object) {}), provenBefore(-time.Minute), trivy.ReasonEvaluationTimeInvalid},
		"proven in the future": {failing(func(r object) { r["report"].(object)["updateTimestamp"] = "2026-12-14T10:59:00Z" }),
			func(trivy.Report) (time.Time, bool) { return evalAt.Add(time.Minute), true }, trivy.ReasonEvaluationTimeInvalid},
		"no proof": {failing(func(object) {}), func(trivy.Report) (time.Time, bool) { return time.Time{}, false }, trivy.ReasonOperatorConfigurationUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			got := observeWith(t, shopInput(t, evalAt, "", c.r, report("shop", "replicaset-web-1-init", "init", digestInit)), c.proof)
			cov, exp := got["shop-pod/coverage"], got["shop-pod/exposure"]
			if cov.State != string(collector.Unresolved) || !strings.Contains(reasonLine(cov, "app"), c.reason) {
				t.Errorf("coverage %+v", cov)
			}
			if l := reasonLine(exp, "app"); exp.Outcome != "" || exp.State != string(collector.Unresolved) ||
				!strings.Contains(l, "reported; freshness unverified: 1 findings at or above High (CVE-1): ") || !strings.Contains(l, c.reason) {
				t.Errorf("exposure %+v", exp)
			}
		})
	}
}

// Windows and unsupported uses are outside the denominator and stay
// visible as scope limitations; a workload with no included use is
// unresolved and never decided by a report.
func TestEvaluateWindowsAndUnsupportedExclusions(t *testing.T) {
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	inv := freezeWith(t, []func(collector.ListedObject){onOS("windows")}, p)
	got := observe(t, inputOf(t, inv, payloadOf(t, inv, scopeOf(p), map[string][]object{"shop": {report("shop", "replicaset-web-1-app", "app", digestApp, critical)}}, nil), evalAt, ""))
	for _, c := range []string{"coverage", "exposure"} {
		o := got["shop-pod/"+c]
		if o.State != string(collector.Unresolved) || o.Outcome != "" || o.Reasons[0] != trivy.ReasonNoIncludedContainerUse ||
			!strings.Contains(reasonLine(o, "app"), "(Excluded): "+string(collector.ReasonWindows)) {
			t.Errorf("windows %s: %+v", c, o)
		}
	}
	inv = freezeWith(t, []func(collector.ListedObject){onOS("linux"), withEphemeral}, p)
	got = observeProven(t, inputOf(t, inv, payloadOf(t, inv, scopeOf(p), map[string][]object{"shop": {report("shop", "replicaset-web-1-app", "app", digestApp, high),
		report("shop", "replicaset-web-1-debug", "debug", digestApp, critical)}}, nil), evalAt, ""))
	o := got["shop-pod/exposure"]
	if o.Outcome != "fail" || !strings.Contains(reasonLine(o, "debug"), "(Unsupported): ") || !strings.Contains(reasonLine(o, "debug"), string(collector.ReasonUnsupportedContainerKind)) ||
		strings.Contains(reasonLine(o, "debug"), "fails") || strings.Contains(reasonsOf(o), "CVE-2") {
		t.Errorf("ephemeral container: %+v", o)
	}
}

// ---- Determinism, purity and the seam ----

// The evaluation is a function of the frozen inputs: the same input gives
// the same bytes, the payload read back from its capture envelope gives
// the same answer, and the evaluation time is the only time it uses.
func TestEvaluateIsDeterministicAndReplayCompatible(t *testing.T) {
	inv, c, _ := mixedCollection(t, mixedReports())
	in := inputOf(t, inv, encode(t, c), evalAt, "Medium")
	first, err := trivy.Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	again, err := trivy.Evaluate(in)
	if err != nil || !reflect.DeepEqual(first, again) {
		t.Fatalf("evaluation is not repeatable: %v", err)
	}
	_, p, err := trivy.ReadCapture(envelope(t, trivyHeader(), in.Payload), trivyRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	replayed := in
	replayed.Payload = mustAssessedAt(t, encode(t, p.Collection), in.At)
	if got, err := trivy.Evaluate(replayed); err != nil || !reflect.DeepEqual(got, first) {
		t.Fatalf("the payload read back evaluates differently: %v", err)
	}
	// Reversed listing order of every namespace gives the same answer.
	lists := mixedReports()
	for ns := range lists {
		slices.Reverse(lists[ns])
	}
	inv, c, _ = mixedCollection(t, lists)
	if got, err := trivy.Evaluate(inputOf(t, inv, encode(t, c), evalAt, "Medium")); err != nil || !reflect.DeepEqual(got, first) {
		t.Fatalf("listing order changes the evaluation: %v", err)
	}
}

// evalReporting is a test-only in-tree implementation that evaluates with
// trivy.Evaluate, so the evaluator is exercised through the shared seam
// lookup without installing anything in production.
type evalReporting struct{}

func (evalReporting) Collect(context.Context, provider.ReportingCollection, provider.Sources) (json.RawMessage, []string, error) {
	return nil, nil, errors.New("not used")
}

func (evalReporting) Evaluate(in provider.ReportingInput) (provider.ReportingEvaluation, error) {
	return trivy.Evaluate(in)
}

func (evalReporting) Extractor(int) projection.Extractor { return nil }

// Through the shared seam (Registry.Reporting, then the host's
// AssessInTree) the evaluation is accepted as is.
func TestEvaluateServesTheSharedSeam(t *testing.T) {
	r, err := trivyRegistry(t).WithReporting(map[string]provider.Reporting{trivy.Contract: evalReporting{}})
	if err != nil {
		t.Fatal(err)
	}
	impl, err := r.Reporting(trivy.Contract)
	if err != nil {
		t.Fatal(err)
	}
	inv, c, _ := mixedCollection(t, mixedReports())
	in := inputOf(t, inv, encode(t, c), evalAt, "")
	ev, err := impl.Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	direct, _ := trivy.Evaluate(in)
	if !reflect.DeepEqual(ev, direct) {
		t.Fatal("the seam's evaluation differs from trivy.Evaluate")
	}
	observe(t, in)
}

// The evaluator fails, never guesses, for what it does not implement or
// what does not belong to the frozen inputs.
func TestEvaluateRefusesWhatItCannotEvaluate(t *testing.T) {
	p, inv := shop(t)
	good := inputOf(t, inv, payloadOf(t, inv, scopeOf(p), map[string][]object{"shop": {report("shop", "replicaset-web-1-app", "app", digestApp)}}, nil), evalAt, "")
	otherInv := freezeWith(t, nil, shopPhase("cart", "registry.example/init@"+digestInit))
	decoded, err := trivy.DecodePayload(trivy.CaptureVersion, good.Payload)
	if err != nil {
		t.Fatal(err)
	}
	// Valid on its own, but not the correlation rule's attribution of the
	// frozen inventory (Payload.CheckInventory).
	notTheInventorys := encode(t, changeStatus(decoded).Collection)
	for name, change := range map[string]func(*provider.ReportingInput){
		"no time":                         func(in *provider.ReportingInput) { in.At = time.Time{} },
		"evaluator version 2":             func(in *provider.ReportingInput) { in.EvaluatorVersion = 2 },
		"payload version 2":               func(in *provider.ReportingInput) { in.PayloadVersion = 2 },
		"no maxEvidenceAge":               func(in *provider.ReportingInput) { in.MaxEvidenceAge = 0 },
		"no container list":               func(in *provider.ReportingInput) { in.Containers = nil },
		"another inventory":               func(in *provider.ReportingInput) { in.Containers, _ = json.Marshal(otherInv) },
		"attribution not the inventory's": func(in *provider.ReportingInput) { in.Payload = notTheInventorys },
		"garbage payload":                 func(in *provider.ReportingInput) { in.Payload = json.RawMessage(`{}`) },
		"unknown kind":                    func(in *provider.ReportingInput) { in.Checks[0].Kind = "trivy.konstapel.io/v1/Other" },
		"coverage threshold": func(in *provider.ReportingInput) {
			in.Checks[0].Parameters = json.RawMessage(`{"minimumSeverity":"High"}`)
		},
		"bad threshold": func(in *provider.ReportingInput) {
			in.Checks[1].Parameters = json.RawMessage(`{"minimumSeverity":"high"}`)
		},
		"empty parameters": func(in *provider.ReportingInput) { in.Checks[1].Parameters = json.RawMessage(`{}`) },
		"other parameter": func(in *provider.ReportingInput) {
			in.Checks[1].Parameters = json.RawMessage(`{"minimumSeverity":"High","x":1}`)
		},
		"duplicate check":   func(in *provider.ReportingInput) { in.Checks[1].Name = "coverage" },
		"unfrozen check":    func(in *provider.ReportingInput) { in.Subjects[0].Checks = []string{"other"} },
		"use of no subject": func(in *provider.ReportingInput) { in.Subjects = in.Subjects[:1] },
		"duplicate subject": func(in *provider.ReportingInput) { in.Subjects = append(in.Subjects, in.Subjects[0]) },
		"data after parameter": func(in *provider.ReportingInput) {
			in.Checks[1].Parameters = json.RawMessage(`{"minimumSeverity":"High"} 1`)
		},
		// Owner decision C (task 3.13): the record's and the payload's
		// frozen maxEvidenceAge must agree.
		"only the record's maxEvidenceAge changed":  func(in *provider.ReportingInput) { in.MaxEvidenceAge = time.Hour },
		"only the payload's maxEvidenceAge changed": func(in *provider.ReportingInput) { in.Payload = withAge(t, in.Payload, time.Hour) },
	} {
		in := good
		in.Checks = slices.Clone(good.Checks)
		in.Subjects = slices.Clone(good.Subjects)
		in.Subjects[0].Checks = slices.Clone(good.Subjects[0].Checks)
		change(&in)
		if _, err := trivy.Evaluate(in); err == nil {
			t.Errorf("%s: evaluated", name)
		}
	}
	if _, err := trivy.Evaluate(good); err != nil {
		t.Fatalf("the unchanged input: %v", err)
	}
}

// ---- The blocked criterion: no exposure pass, and no failure (O1) ----

// Under the current contract (payload version 1 records no scan
// provenance, design seam row 13) no input yields a passing result. And
// payload version 1 proves no evaluation time, so under owner decision A
// no input yields a failure either (design open point O1). Every
// retained real report (tasks 1.1, 1.2 and 1.4), as the running image's
// only report beside a clean one, at every threshold and at a fresh, a
// stale and a future evaluation time, leaves exposure incomplete with no
// outcome and every oracle reason stated. A disallowed finding (the
// scanner_rules_test oracle) is never erased: it is named, labelled
// StaleFindingLabel at the stale time, and beside its blocking reason
// otherwise. With the synthetic proof, the same reports at the fresh time
// fail exactly when they hold a disallowed finding. Coverage is never
// attributable.
func TestNoExposurePassUnderTheCurrentContract(t *testing.T) {
	reports := allRetainedReports(t)
	if len(reports) < 20 {
		t.Fatalf("only %d retained reports", len(reports))
	}
	disallowedSeen, cleanSeen := 0, 0
	for name, real := range reports {
		body := deepCopy(t, real)["report"].(object)
		body["artifact"].(object)["digest"] = digestApp
		body["updateTimestamp"] = "2026-12-14T10:00:00Z"
		r := report("shop", "replicaset-web-1-app", "app", digestApp)
		r["report"] = body
		for _, at := range []time.Time{evalAt, staleAt, evalAt.Add(-2 * time.Hour)} {
			for _, threshold := range []string{"Low", "Medium", "High", "Critical"} {
				in := shopInput(t, at, threshold, r, report("shop", "replicaset-web-1-init", "init", digestInit))
				got := observe(t, in)
				exp := got["shop-pod/exposure"]
				oracle := evaluateExposure(scanEvidence{report: real}, strings.ToUpper(threshold))
				disallowed := disallowedFindings(real, strings.ToUpper(threshold)) > 0
				line := reasonLine(exp, "app")
				label := trivy.UnverifiedFindingLabel + ": "
				if at == staleAt {
					label = trivy.StaleFindingLabel + ": "
				}
				switch {
				case exp.State == string(collector.Attributable) || exp.Outcome != "":
					t.Errorf("%s at %s, %s: payload version 1 decided %+v", name, threshold, at, exp)
				case disallowed && !strings.Contains(line, label):
					t.Errorf("%s at %s, %s: the disallowed finding is not kept as %q: %q", name, threshold, at, label, line)
				case !disallowed && (strings.Contains(line, "reported") || strings.Contains(line, "fails")):
					t.Errorf("%s at %s, %s: a finding below the threshold is named: %q", name, threshold, at, line)
				case at == staleAt && exp.State != string(collector.Rejected):
					t.Errorf("%s at %s: stale evidence is not Rejected: %+v", name, threshold, exp)
				case disallowed:
					disallowedSeen++
				default:
					cleanSeen++
				}
				for _, reason := range oracle.reasons {
					if !strings.Contains(line, reason) {
						t.Errorf("%s at %s: the oracle's reason %s is not stated: %q", name, threshold, reason, line)
					}
				}
				if cov := got["shop-pod/coverage"]; cov.State == string(collector.Attributable) {
					t.Errorf("%s at %s: coverage attributable: %+v", name, at, cov)
				}
				if at != evalAt {
					continue
				}
				// Synthetic: the oracle's violations fail once the
				// evidence is usable.
				if proven := observeProven(t, in)["shop-pod/exposure"]; (proven.Outcome == "fail") != disallowed {
					t.Errorf("%s at %s, proven: disallowed %t but %+v", name, threshold, disallowed, proven)
				}
			}
		}
	}
	if disallowedSeen == 0 || cleanSeen == 0 {
		t.Fatalf("fixtures no longer exercise both sides: %d with disallowed findings, %d without", disallowedSeen, cleanSeen)
	}
}

// The evaluator's source holds no passing outcome: a pass needs a new
// payload version that records scan provenance and a new evaluator
// version, never an edit of this one.
func TestEvaluatorHasNoPassingOutcome(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("evaluate.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			v, _ := strconv.Unquote(lit.Value)
			switch v {
			case "pass", "skip", "unknown", "error":
				t.Errorf("evaluate.go states the outcome %q", v)
			case "fail":
				outcomes++
			}
		}
		return true
	})
	if outcomes != 1 {
		t.Errorf("evaluate.go states the failing outcome %d times, want once", outcomes)
	}
}

// Payload version 1 proves no evaluation time (design open point O1):
// every production call of the freshness decision's entry point passes no
// proof. Only export_test.go supplies one, for synthetic tests. No
// production declaration other than evaluate.go's type, evaluate's
// parameter and the evaluation's field names the proof type, no exported
// production function or method takes or returns a proof, and the
// test-only entry point is declared in a _test.go file only, so no
// production decoding, evaluation or replay path can reach a proof. Trivy's
// conformance declaration for payload version 1 (no attributable outcome,
// owner decision O4) rests on this.
func TestProductionPassesNoEvaluationTimeProof(t *testing.T) {
	t.Run("proof type", productionNamesNoProof)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "evaluate" {
				calls++
				if arg, ok := call.Args[1].(*ast.Ident); !ok || arg.Name != "nil" {
					t.Errorf("%s: a production call of evaluate passes a proof of evaluation times", name)
				}
			}
			return true
		})
	}
	if calls != 1 {
		t.Errorf("%d production calls of evaluate, want 1 (Evaluate)", calls)
	}
}

func productionNamesNoProof(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	const proofType, testOnly = "evaluationTimeProof", "EvaluateWithProvenEvaluationTimes"
	uses, declaredInTests := 0, false
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		test := strings.HasSuffix(name, "_test.go")
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Name.Name == testOnly {
				declaredInTests = test
				if !test {
					t.Errorf("%s declares the test-only %s", name, testOnly)
				}
			}
			if test || !fn.Name.IsExported() {
				continue
			}
			// An exported production function or method that takes or
			// returns a function of a report, or the proof type, could
			// carry a proof past Evaluate.
			ast.Inspect(fn.Type, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					if x.Name == proofType {
						t.Errorf("%s: exported %s names %s", name, fn.Name.Name, proofType)
					}
				case *ast.FuncType:
					if x != fn.Type {
						t.Errorf("%s: exported %s takes or returns a function", name, fn.Name.Name)
					}
				}
				return true
			})
		}
		if test {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == proofType {
				uses++
				if name != "evaluate.go" {
					t.Errorf("%s names %s", name, proofType)
				}
			}
			return true
		})
	}
	// The type, evaluate's parameter and the evaluation's field.
	if uses != 3 || !declaredInTests {
		t.Errorf("%s named %d times in production (want 3); %s declared in a test file: %t", proofType, uses, testOnly, declaredInTests)
	}
}

// The real 1.1 rollout: the Deployment's Pod has Critical findings in its
// app and init-os images. Under payload version 1 they are not usable, so
// exposure does not fail and names both findings beside their blocking
// reason. With the synthetic proof, exposure fails and names both. The
// no-OS init-wait image stays named as not detected; coverage is never
// attributable.
func TestEvaluateRetainedRollout(t *testing.T) {
	p := rolloutPhase(t)
	inv := freeze(t, p)
	payload := payloadOf(t, inv, scopeOf(p), map[string][]object{"fixtures": operatorWritten(t, rawReports(t, "vulnerabilityreports.json"))}, nil)
	var processed time.Time
	for _, r := range rawReports(t, "vulnerabilityreports.json") {
		if ts, _ := time.Parse(time.RFC3339, str(t, r, "report", "updateTimestamp")); ts.After(processed) {
			processed = ts
		}
	}
	in := inputOf(t, inv, payload, processed.Add(time.Minute), "Critical")
	v1 := observe(t, in)
	got := observeProven(t, in)
	found := 0
	for key, o := range got {
		if !strings.HasSuffix(key, "/exposure") {
			if o.State == string(collector.Attributable) {
				t.Errorf("%s: %+v", key, o)
			}
			continue
		}
		found++
		if o.Outcome != "fail" || !strings.Contains(reasonLine(o, "app"), "fails") || !strings.Contains(reasonLine(o, "init-os"), "fails") ||
			!strings.Contains(reasonLine(o, "init-wait"), trivy.ReasonOSNotDetected) {
			t.Errorf("%s: %+v", key, o)
		}
		o = v1[key]
		if o.Outcome != "" || !strings.Contains(reasonLine(o, "app"), trivy.UnverifiedFindingLabel) || !strings.Contains(reasonLine(o, "init-os"), trivy.UnverifiedFindingLabel) {
			t.Errorf("%s under payload version 1: %+v", key, o)
		}
	}
	if found == 0 {
		t.Fatal("no exposure observation")
	}
}

// withAge is payload with its frozen maxEvidenceAge replaced by age,
// re-encoded through the writer, so the result is a valid payload that
// only states another bound.
func withAge(t *testing.T, payload json.RawMessage, age time.Duration) json.RawMessage {
	t.Helper()
	p, err := trivy.DecodePayload(trivy.CaptureVersion, payload)
	if err != nil {
		t.Fatal(err)
	}
	at, err := p.AssessedAt()
	if err != nil {
		t.Fatal(err)
	}
	b, err := trivy.EncodePayload(p.Collection, age, at)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The payload freezes the run's effective maxEvidenceAge (owner decision
// C, task 3.13). Evaluate applies that frozen value at the explicit
// evaluation time it is given, the record's evaluatedAt: the same inputs
// give the same answer at any later wall-clock time, and the bound
// decides staleness only through the frozen value. A value that only the
// record or only the payload states is refused by package consistency
// validation (CheckPackageConsistency) and by Evaluate, which calls it.
// Agreement is consistency, not authenticity: a consistent change of both
// values is evaluated with the changed value, and only a signature or a
// receipt can detect it (the controller tests of the signed package).
func TestEvaluateUsesTheFrozenMaxEvidenceAge(t *testing.T) {
	p, inv := shop(t)
	lists := map[string][]object{"shop": {report("shop", "replicaset-web-1-app", "app", digestApp), report("shop", "replicaset-web-1-init", "init", digestInit)}}
	frozen := inputOf(t, inv, payloadOf(t, inv, scopeOf(p), lists, nil), evalAt, "")
	// The reports are 1h old at evalAt: within the frozen 2h, so not
	// stale (and not fresh under payload version 1).
	got := observe(t, frozen)
	if o := got["shop-pod/coverage"]; o.State != string(collector.Unresolved) || !strings.Contains(reasonLine(o, "app"), trivy.ReasonOperatorConfigurationUnknown) {
		t.Fatalf("frozen 2h: %+v", o)
	}
	if again := observe(t, frozen); !reflect.DeepEqual(again, got) {
		t.Fatal("the same frozen inputs give another answer")
	}
	// The evaluation time is the input's, never the clock: only a later
	// explicit time makes the same reports stale.
	later := closedAt(t, frozen, evalAt.Add(2*time.Hour))
	if o := observe(t, later)["shop-pod/coverage"]; o.State != string(collector.Rejected) || !strings.Contains(reasonLine(o, "app"), trivy.ReasonOlderThanMaxEvidenceAge) {
		t.Fatalf("a later explicit time: %+v", o)
	}
	// A consistent bound of 30m in both copies is applied.
	short := frozen
	short.MaxEvidenceAge, short.Payload = 30*time.Minute, withAge(t, frozen.Payload, 30*time.Minute)
	if err := (trivy.Reporting{}).CheckPackageConsistency(short); err != nil {
		t.Fatal(err)
	}
	if o := observe(t, short)["shop-pod/coverage"]; o.State != string(collector.Rejected) || !strings.Contains(reasonLine(o, "app"), trivy.ReasonOlderThanMaxEvidenceAge) {
		t.Fatalf("frozen 30m: %+v", o)
	}
	// Synthetic usable failure (task 4.2): the frozen 2h keeps it a
	// failure at evalAt; a consistent frozen 30m makes it stale, Rejected
	// and labelled, never failing. The bound is the package's, never a
	// binding's current one: Evaluate has no other input for it.
	vulnerable := map[string][]object{"shop": {report("shop", "replicaset-web-1-app", "app", digestApp, high), report("shop", "replicaset-web-1-init", "init", digestInit)}}
	failing := inputOf(t, inv, payloadOf(t, inv, scopeOf(p), vulnerable, nil), evalAt, "")
	if o := observeProven(t, failing)["shop-pod/exposure"]; o.Outcome != "fail" {
		t.Fatalf("frozen 2h, proven: %+v", o)
	}
	failing.MaxEvidenceAge, failing.Payload = 30*time.Minute, withAge(t, failing.Payload, 30*time.Minute)
	if o := observeProven(t, failing)["shop-pod/exposure"]; o.State != string(collector.Rejected) || !strings.Contains(reasonLine(o, "app"), trivy.StaleFindingLabel) {
		t.Fatalf("frozen 30m, proven: %+v", o)
	}
	// Only one copy changed: refused, whichever it is.
	for name, in := range map[string]provider.ReportingInput{
		"only the record": func() provider.ReportingInput { in := frozen; in.MaxEvidenceAge = 30 * time.Minute; return in }(),
		"only the payload": func() provider.ReportingInput {
			in := frozen
			in.Payload = withAge(t, frozen.Payload, 30*time.Minute)
			return in
		}(),
	} {
		err := (trivy.Reporting{}).CheckPackageConsistency(in)
		if err == nil || !strings.Contains(err.Error(), "is not the provider record's") {
			t.Errorf("%s: consistency %v", name, err)
		}
		if _, eerr := trivy.Evaluate(in); eerr == nil || eerr.Error() != err.Error() {
			t.Errorf("%s: Evaluate %v, want the consistency refusal", name, eerr)
		}
	}
	// Unsupported versions stay refused before any value is compared.
	for name, change := range map[string]func(*provider.ReportingInput){
		"payload version 2":   func(in *provider.ReportingInput) { in.PayloadVersion = 2 },
		"evaluator version 2": func(in *provider.ReportingInput) { in.EvaluatorVersion = 2 },
	} {
		in := frozen
		change(&in)
		if _, err := trivy.Evaluate(in); err == nil {
			t.Errorf("%s: evaluated", name)
		}
	}
	if err := (trivy.Reporting{}).CheckPackageConsistency(provider.ReportingInput{PayloadVersion: 2, Payload: frozen.Payload, MaxEvidenceAge: frozenAge}); err == nil {
		t.Error("payload version 2: consistent")
	}
}
