package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// extStager is a registered provider's Collector and Results: every
// Collect stages the document doc builds from the request.
type extStager struct {
	mu       sync.Mutex
	doc      func(*providerv1.CollectRequest) string
	staged   string
	requests []*providerv1.CollectRequest
	collect  func(context.Context) error
	result   func(context.Context) error
	releases int
	// evaluate is the evaluator; nil refuses to evaluate.
	evaluate func(*providerv1.EvaluateStart, []byte) (*providerkit.Evaluation, error)
	starts   []*providerv1.EvaluateStart
	// scanResult and scanRelease serve the results of scan operations
	// (IDs with the "scan-result-" prefix), when set.
	scanResult  func(id string) (*providerv1.ResultReference, []byte, error)
	scanRelease func(id string)
}

func (s *extStager) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.ResultReference, error) {
	s.mu.Lock()
	s.requests = append(s.requests, proto.CloneOf(req))
	s.staged = s.doc(req)
	s.mu.Unlock()
	if s.collect != nil {
		if err := s.collect(ctx); err != nil {
			return nil, err
		}
	}
	return s.ref(), nil
}

func (s *extStager) ref() *providerv1.ResultReference {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &providerv1.ResultReference{ResultId: "result-1", Provider: &providerv1.ProviderContract{Name: externaltest.Provider, Version: 1},
		PayloadVersion: 1, SizeBytes: uint64(len(s.staged)), Sha256: providerkit.Digest([]byte(s.staged)), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}
}

func (s *extStager) Result(ctx context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	if s.scanResult != nil && strings.HasPrefix(id, "scan-result-") {
		return s.scanResult(id)
	}
	if s.result != nil {
		if err := s.result(ctx); err != nil {
			return nil, nil, err
		}
	}
	ref := s.ref()
	s.mu.Lock()
	defer s.mu.Unlock()
	return ref, []byte(s.staged), nil
}

func (s *extStager) Release(_ context.Context, id string) error {
	if s.scanRelease != nil && strings.HasPrefix(id, "scan-result-") {
		s.scanRelease(id)
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releases++
	return nil
}

func (s *extStager) released() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releases
}

func (s *extStager) Evaluate(_ context.Context, start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
	s.mu.Lock()
	s.starts = append(s.starts, proto.CloneOf(start))
	f := s.evaluate
	s.mu.Unlock()
	if f == nil {
		return nil, errors.New("this provider does not evaluate")
	}
	return f(start, payload)
}

func (s *extStager) sent() []*providerv1.CollectRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// extEnv is a run environment whose binding names the registered example
// reporting contract, served over mutual TLS by srv.
type extEnv struct {
	*runEnv
	st  *extStager
	srv *externaltest.Server
	ap  *v1alpha1.AssessmentProvider
	// afterStart runs between the run's start and its collection.
	afterStart func()
}

const (
	extDepA, extDepB = "uid-dep-a", "uid-dep-b"
	extOutside       = "uid-sibling-workload"
	extSecret        = "sibling-team-secret-name"
)

func extDeployment(ns, name, uid string, labels map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid), Labels: labels},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}}}}}
}

func newExtEnv(t *testing.T, doc func(*providerv1.CollectRequest) string, mutate ...func(*externaltest.ServerOptions)) *extEnv {
	t.Helper()
	src := newFrozenReporting(t)
	ref := src.ref
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "posture"}}}}
	b := bindingObj("rep", "rep", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"team": "yes"})
	b.Spec.EnforcementEpoch = 1
	b.Spec.Assessment = &v1alpha1.BindingAssessment{CollectionTimeout: "5m"}
	e := &extEnv{runEnv: newRunEnv(t, b), st: &extStager{doc: doc, evaluate: attest}, ap: readyRegistration()}
	for _, o := range []client.Object{nsObj("team-a", "team", "yes"), nsObj("team-b", "team", "yes"), nsObj("other", "team", "no"), p, e.ap,
		extDeployment("team-a", "web", extDepA, map[string]string{"owner": "alice"}), extDeployment("team-b", "web", extDepB, nil),
		extDeployment("other", "web", "uid-dep-other", nil)} {
		if err := e.c.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	// Collection deadlines are real time.
	e.now = time.Now().UTC().Truncate(time.Second)
	e.ar.Content = src
	ca := externaltest.NewCA(t)
	o := externaltest.ServerOptions{CA: ca, Handlers: &providerkit.Handlers{Collector: e.st, Results: e.st, Evaluator: e.st}}
	for _, m := range mutate {
		m(&o)
	}
	e.srv = externaltest.Serve(t, o)
	e.ar.External = &ExternalCollection{
		Catalog: &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true, Now: func() time.Time { return providersNow }},
		Dialer: &external.Dialer{Credentials: external.CredentialsDir(externaltest.ClientDir(t, ca)),
			Trust:   func(context.Context, string, string) ([]byte, error) { return ca.PEM, nil },
			Address: func(external.Endpoint) string { return e.srv.Addr }},
	}
	return e
}

// started plans the binding and starts its first run.
func (e *extEnv) started() string {
	e.t.Helper()
	e.assess("rep")
	s := e.schedule("rep")
	if s.ActiveRun == nil {
		e.t.Fatalf("no run admitted: %+v", s)
	}
	e.step(s.ActiveRun.Name)
	return s.ActiveRun.Name
}

func (e *extEnv) staged(name string) externalPlan {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.rr.staging(e.run(name)), externalStaged))
	if err != nil {
		e.t.Fatal("inventory not staged:", err)
	}
	var p externalPlan
	if err := json.Unmarshal(data, &p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func extDoc(t *testing.T, doc map[string]any) string {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func extEvidence(id string, at ...[2]string) map[string]any {
	var as []map[string]string
	for _, a := range at {
		as = append(as, map[string]string{"subject": a[0], "check": a[1]})
	}
	return map[string]any{"id": id, "attributions": as, "observed": "2026-11-29T10:00:00Z", "details": map[string]any{"note": extSecret}}
}

func workloadState(t *testing.T, d *appsv1.Deployment) string {
	t.Helper()
	o, err := runtime.DefaultUnstructuredConverter.ToUnstructured(d)
	if err != nil {
		t.Fatal(err)
	}
	return collector.WorkloadState(o)
}

// A run of a registered reporting-only contract freezes the registration
// and an inventory derived from targeting, the listed workloads and the
// check definition's resources before dispatch, collects once, and closes
// with the attributed capture: mixed-scope and unexpected items are
// diagnostics, an unattributed expectation is missing. The evaluated
// package retains the host's projection of the result, so the result is
// not acknowledged (3.3).
func TestExternalRunCollectsAgainstTheFrozenInventory(t *testing.T) {
	var doc string
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	doc = extDoc(t, map[string]any{
		"evidence": []any{
			extEvidence("e-a", [2]string{extDepA, "posture"}),
			extEvidence("e-mixed", [2]string{extDepB, "posture"}, [2]string{extOutside, "posture"}),
			extEvidence("e-check", [2]string{extDepB, "other-check"}),
		},
		"limitations": []any{map[string]string{"subject": extDepB, "message": "the registry is unreachable"}},
	})
	name := e.started()
	r := e.run(name)
	if r.Status.Phase != v1alpha1.RunCollecting || r.Status.Scope == nil || r.Status.Scope.NamespaceCount != 2 || len(e.st.sent()) != 0 {
		t.Fatalf("start: %+v, %d collections dispatched", r.Status, len(e.st.sent()))
	}
	if _, err := os.Stat(filepath.Join(e.rr.staging(r), "capture.json")); !os.IsNotExist(err) {
		t.Fatal("a registered run staged a built-in capture")
	}

	// The frozen inventory: identities, revisions and expected checks only.
	p := e.staged(name)
	da := &appsv1.Deployment{}
	_ = e.c.Get(context.Background(), client.ObjectKey{Namespace: "team-a", Name: "web"}, da)
	db := &appsv1.Deployment{}
	_ = e.c.Get(context.Background(), client.ObjectKey{Namespace: "team-b", Name: "web"}, db)
	want := external.Inventory{
		Scope: p.Inventory.Scope,
		Subjects: []external.Subject{
			{UID: extDepA, NamespaceUID: "uid-team-a", Resource: "apps/v1/deployments", Name: "web", Revision: workloadState(t, da), Checks: []string{"posture"}},
			{UID: extDepB, NamespaceUID: "uid-team-b", Resource: "apps/v1/deployments", Name: "web", Revision: workloadState(t, db), Checks: []string{"posture"}},
		},
		CheckKinds: []string{externaltest.CheckKindName},
	}
	if got, _ := json.Marshal(p.Inventory); string(got) != string(must(json.Marshal(want))) {
		t.Fatalf("inventory\n got %s\nwant %s", got, must(json.Marshal(want)))
	}
	if ns := p.Inventory.Scope.Namespaces; len(ns) != 2 || ns[0].Name != "team-a" || ns[1].UID != "uid-team-b" || p.Inventory.Scope.Cluster != "kube-system:test" {
		t.Fatalf("scope %+v", p.Inventory.Scope)
	}
	if p.Frozen.UID != "uid-reporting" || p.Frozen.Revision != 1 || p.Frozen.ReleaseDigest != externaltest.Release || p.Contract != externaltest.Provider+"/v1" {
		t.Fatalf("frozen %+v", p.Frozen)
	}

	e.step(name)
	sent := e.st.sent()
	if len(sent) != 1 || len(sent[0].GetInventory().GetSubjects()) != 2 || len(sent[0].GetScope().GetNamespaces()) != 2 {
		t.Fatalf("collect requests %v", sent)
	}
	if strings.Contains(sent[0].String(), "alice") || strings.Contains(sent[0].String(), "owner") {
		t.Fatalf("labels crossed the boundary: %v", sent[0])
	}
	r = e.run(name)
	pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
	s := r.Status.Summary
	switch {
	case r.Status.Phase != v1alpha1.RunCompleted || pub == nil || pub.Reason != "Committed" || !strings.Contains(pub.Message, "not acknowledged"):
		t.Fatalf("closure %s %+v", r.Status.Phase, pub)
	case s == nil || s.Evidence.Expected != 2 || s.Evidence.Attributable != 1 || s.Evidence.Missing != 1 ||
		s.Evidence.Completeness != "Incomplete" || s.Export != "Assessment" || s.Outcomes.Pass != 1:
		t.Fatalf("summary %+v", s)
	case ev == nil || ev.Status != metav1.ConditionFalse || !strings.Contains(ev.Message, "OutOfScope evidence[1]") ||
		!strings.Contains(ev.Message, "UnexpectedCheck evidence[2]") || strings.Contains(ev.Message, extSecret) || strings.Contains(ev.Message, extOutside):
		t.Fatalf("EvidenceComplete %+v", ev)
	case r.Status.Window == nil || r.Status.Window.Closed == nil || e.pub.Commits() != 1:
		t.Fatalf("window %+v, %d commits", r.Status.Window, e.pub.Commits())
	}
	// The capture is the staged document under the frozen registration.
	reg := p.Frozen.CaptureRegistration()
	capture, err := collector.EncodeEnvelope(collector.CaptureHeader{Version: collector.CaptureEnvelopeVersion, Provider: p.Contract, PayloadVersion: 1,
		EvaluatorVersion: 1, Registration: &reg}, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(capture)
	if !strings.Contains(ev.Message, "capture sha256:"+hex.EncodeToString(sum[:])) {
		t.Fatalf("capture digest not recorded: %s", ev.Message)
	}
	// The slot is released.
	e.assess("rep")
	if s := e.schedule("rep"); s.ActiveRun != nil {
		t.Fatal("the closed run kept the binding's slot")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// Complete evidence for every frozen expectation is Complete; a subject
// without evidence is missing with the provider's limitation.
func TestExternalRunCompletenessAndMissingSubjects(t *testing.T) {
	for name, tc := range map[string]struct {
		evidence     []any
		complete     bool
		missing      int32
		limitationOK bool
	}{
		"every subject":     {evidence: []any{extEvidence("a", [2]string{extDepA, "posture"}), extEvidence("b", [2]string{extDepB, "posture"})}, complete: true},
		"a missing subject": {evidence: []any{extEvidence("a", [2]string{extDepA, "posture"})}, missing: 1},
		"no evidence":       {evidence: []any{}, missing: 2},
	} {
		t.Run(name, func(t *testing.T) {
			doc := extDoc(t, map[string]any{"evidence": tc.evidence})
			e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
			run := e.started()
			e.step(run)
			r := e.run(run)
			ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
			if (ev.Status == metav1.ConditionTrue) != tc.complete || r.Status.Summary.Evidence.Missing != tc.missing || r.Status.Summary.Evidence.Attributable != 2-tc.missing {
				t.Fatalf("%+v %+v", r.Status.Summary.Evidence, ev)
			}
		})
	}
}

// Malformed results, the deadline and a provider that goes away while
// collecting close the run explicitly incomplete: no evidence, every
// expectation missing, one bounded limitation. Without a capture there is
// nothing to evaluate, so the run follows the built-in incomplete/
// diagnostic package contract (owner decision 2026-12-03): a Diagnostic
// package (CollectionIncomplete) that records the missing capture is
// published, the assessment stays Incomplete, the evaluator is never
// called and nothing is acknowledged.
func TestExternalRunFailuresAreIncomplete(t *testing.T) {
	good := `{"evidence":[{"id":"a","attributions":[{"subject":"` + extDepA + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"}]}`
	for name, tc := range map[string]struct {
		doc    string
		setup  func(*extEnv)
		reason external.StopReason
	}{
		"malformed result": {doc: `{"reports":[]}`, reason: external.StopMalformed},
		"duplicate items": {doc: `{"evidence":[{"id":"a","attributions":[{"subject":"` + extDepA + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"},` +
			`{"id":"a","attributions":[{"subject":"` + extDepB + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"}]}`, reason: external.StopMalformed},
		"deadline closure": {doc: good, reason: external.StopDeadline, setup: func(e *extEnv) {
			e.ar.CollectionLimits.Timeout = 500 * time.Millisecond
			e.st.collect = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		}},
		"provider gone mid-collect": {doc: good, reason: external.StopUnavailable, setup: func(e *extEnv) {
			started := make(chan struct{})
			e.st.result = func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() }
			go func() { <-started; e.srv.Stop() }()
		}},
		"registration removed before dispatch": {doc: good, reason: external.StopRegistration, setup: func(e *extEnv) {
			e.st.collect = func(context.Context) error { return errors.New("dispatched for a removed registration") }
			e.afterStart = func() {
				if err := e.c.Delete(context.Background(), &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: e.ap.Name}}); err != nil {
					t.Fatal(err)
				}
			}
		}},
		"check kind not described": {doc: good, reason: external.StopIncompatible, setup: func(e *extEnv) {}},
	} {
		t.Run(name, func(t *testing.T) {
			var mutate []func(*externaltest.ServerOptions)
			if name == "check kind not described" {
				mutate = append(mutate, func(o *externaltest.ServerOptions) {
					o.Description = externaltest.Description()
					o.Description.Checks = []*providerv1.CheckKind{{Kind: "reporting.example.test/v1/Other"}}
				})
			}
			e := newExtEnv(t, func(*providerv1.CollectRequest) string { return tc.doc }, mutate...)
			if tc.setup != nil {
				tc.setup(e)
			}
			run := e.started()
			if e.afterStart != nil {
				e.afterStart()
			}
			start := time.Now()
			r, dir := e.published(run)
			if time.Since(start) > 20*time.Second {
				t.Fatal("collection was not bounded")
			}
			ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
			pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
			s := r.Status.Summary
			switch {
			case r.Status.Phase != v1alpha1.RunCompleted || dir == "" || pub == nil || pub.Status != metav1.ConditionTrue:
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			case s == nil || s.Evidence.Attributable != 0 || s.Evidence.Missing != 2 || s.Evidence.Completeness != "Incomplete" || s.Export != "Diagnostic" ||
				s.Outcomes.Pass != 0 || s.Outcomes.Fail != 0:
				t.Fatalf("summary %+v", s)
			case ev == nil || ev.Status != metav1.ConditionFalse || !strings.Contains(ev.Message, "incomplete ("+string(tc.reason)+")") ||
				!strings.Contains(ev.Message, "evidence is not used") || !strings.Contains(ev.Message, "no capture, so nothing was evaluated (CollectionIncomplete)") ||
				strings.Contains(ev.Message, "capture sha256"):
				t.Fatalf("EvidenceComplete %+v", ev)
			case len(e.st.starts) != 0 || e.st.released() != 0:
				t.Fatalf("%d evaluations, %d acknowledgements without a capture", len(e.st.starts), e.st.released())
			}
			d, err := publication.LoadDescriptor(dir)
			if err != nil {
				t.Fatal(err)
			}
			if d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != ReasonCollectionIncomplete ||
				!strings.Contains(d.Diagnostic.Message, "closed without a capture ("+string(tc.reason)+")") || !strings.Contains(d.Diagnostic.Message, "limitation:") {
				t.Fatalf("package %s %+v", d.PackageKind, d.Diagnostic)
			}
			if _, err := os.Stat(filepath.Join(dir, collector.CaptureFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a package without a capture retains %s: %v", collector.CaptureFile, err)
			}
			var rec external.Record
			readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
			if rec.Uncaptured == nil || rec.Uncaptured.Reason != string(tc.reason) || len(rec.Evaluation.Observations) != 0 || rec.ResultSHA256 != "" || len(rec.Limitations) == 0 {
				t.Fatalf("record %+v", rec)
			}
			rp, err := c2p.ReplayPackage(dir)
			if err != nil || rp.Status != c2p.Unavailable || rp.Recomputed != nil || rp.Stored.Evidence.Completeness != publication.Incomplete {
				t.Fatalf("replay %+v: %v", rp, err)
			}
		})
	}
}

// A run whose inventory has no subjects has nothing to collect and no
// capture. It mirrors a built-in run without targets exactly: an
// Assessment package whose evidence is NoTargets (EvidenceComplete=False,
// reason NoTargets), no diagnostic, never a pass; the provider is not
// asked to collect or evaluate, and nothing is acknowledged.
func TestExternalRunWithoutSubjectsIsNoTargets(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"evidence":[]}` })
	collected := 0
	e.st.collect = func(context.Context) error { collected++; return errors.New("an empty scope was dispatched") }
	for _, ns := range []string{"team-a", "team-b"} {
		if err := e.c.Delete(context.Background(), &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web"}}); err != nil {
			t.Fatal(err)
		}
	}
	r, dir := e.published(e.started())
	ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
	s := r.Status.Summary
	switch {
	case r.Status.Phase != v1alpha1.RunCompleted || dir == "":
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	case s.Export != "Assessment" || s.Evidence != (v1alpha1.EvidenceSummary{Completeness: "NoTargets"}) || s.Outcomes != (v1alpha1.OutcomeCounts{}):
		t.Fatalf("summary %+v", s)
	case ev == nil || ev.Status != metav1.ConditionFalse || ev.Reason != "NoTargets" || ev.Message != "0 of 0 expected observations attributable; 0 stale scopes":
		t.Fatalf("EvidenceComplete %+v", ev)
	case collected != 0 || len(e.st.starts) != 0 || e.st.released() != 0:
		t.Fatalf("%d collections, %d evaluations, %d acknowledgements for an empty scope", collected, len(e.st.starts), e.st.released())
	}
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.PackageKind != publication.KindAssessment || d.Diagnostic != nil || d.Evidence.Completeness != publication.NoTargets {
		t.Fatalf("package %s %+v %+v", d.PackageKind, d.Diagnostic, d.Evidence)
	}
	if _, err := os.Stat(filepath.Join(dir, collector.CaptureFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an empty scope's package retains %s: %v", collector.CaptureFile, err)
	}
	var rec external.Record
	readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
	if rec.Uncaptured == nil || rec.Uncaptured.Reason != external.ReasonNoSubjects || len(rec.Inventory.Subjects) != 0 {
		t.Fatalf("record %+v", rec)
	}
	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Status != c2p.Unavailable || rp.Recomputed != nil || rp.Stored.Evidence.Completeness != publication.NoTargets {
		t.Fatalf("replay %+v: %v", rp, err)
	}
}

// A controller that restarts mid-transfer resumes the recorded result with
// its staging instead of collecting again. The result is acknowledged
// once, after the package that captures it is published (3.3).
func TestExternalRunResumesItsTransferAcrossRestart(t *testing.T) {
	good := `{"evidence":[{"id":"a","attributions":[{"subject":"` + extDepA + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"}]}`
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return good })
	run := e.started()
	ctx, cancel := context.WithCancel(context.Background())
	first := true
	e.st.result = func(pctx context.Context) error {
		if first {
			first = false
			cancel()
			<-pctx.Done()
			return pctx.Err()
		}
		return nil
	}
	if _, err := e.rr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: run}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("host context ended: %v", err)
	}
	dir := e.rr.staging(e.run(run))
	if _, err := os.Stat(filepath.Join(dir, externalTransfer, "result.json")); err != nil {
		t.Fatal("the result reference was not recorded:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, externalClosed)); !os.IsNotExist(err) {
		t.Fatal("an interrupted transfer closed the run")
	}

	e.step(run)
	r := e.run(run)
	pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	switch {
	case len(e.st.sent()) != 1:
		t.Fatalf("collected %d times across the restart", len(e.st.sent()))
	case r.Status.Phase != v1alpha1.RunCompleted || pub == nil || !strings.Contains(pub.Message, "the provider's result is acknowledged") ||
		strings.Contains(pub.Message, "result-1"):
		t.Fatalf("closure %s %+v", r.Status.Phase, pub)
	case r.Status.Summary == nil || r.Status.Summary.Evidence.Attributable != 1:
		t.Fatalf("summary %+v", r.Status.Summary)
	case e.st.released() != 1 || e.pub.Commits() != 1:
		t.Fatalf("acknowledged %d times after %d commits", e.st.released(), e.pub.Commits())
	}
}

// A successor without the run's staging (another Pod after a leader
// change) has no recorded plan or transfer: the run ends CaptureLost and
// the provider is not contacted again.
func TestExternalRunWithoutItsStagingIsCaptureLost(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{}` })
	run := e.started()
	if err := os.RemoveAll(e.rr.staging(e.run(run))); err != nil {
		t.Fatal(err)
	}
	calls := e.srv.Calls.Load()
	e.step(run)
	r := e.run(run)
	pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	if r.Status.Phase != v1alpha1.RunFailed || pub == nil || pub.Reason != v1alpha1.ReasonCaptureLost || e.srv.Calls.Load() != calls || len(e.st.sent()) != 0 {
		t.Fatalf("%s %+v, %d calls", r.Status.Phase, pub, e.srv.Calls.Load()-calls)
	}
}

// Without the extension enabled, a registered binding's run takes the
// built-in path and no provider is contacted; with it enabled, a built-in
// binding's run is unchanged.
func TestExternalCollectionIsOffByDefault(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{}` })
	e.ar.External = nil
	run := e.started()
	if _, err := os.Stat(filepath.Join(e.rr.staging(e.run(run)), externalStaged)); !os.IsNotExist(err) || e.srv.Calls.Load() != 0 {
		t.Fatalf("external collection ran while disabled (%d calls)", e.srv.Calls.Load())
	}

	// The staged capture and the closed run's summary are identical with
	// external collection enabled. (Package descriptors carry per-run
	// staging identities, so they are compared through their summaries.)
	builtIn := func(enabled bool) string {
		e := newRunEnv(t, shortTimeout(epochBinding("audit-prod", map[string]v1alpha1.LabelValue{"environment": "production"})))
		if enabled {
			e.ar.External = &ExternalCollection{Catalog: &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true}, Dialer: &external.Dialer{}}
		}
		e.deliver("audit-prod")
		e.assess("audit-prod")
		name := e.schedule("audit-prod").ActiveRun.Name
		e.step(name)
		capture, err := os.ReadFile(filepath.Join(e.rr.staging(e.run(name)), "capture.json"))
		if err != nil {
			t.Fatal(err)
		}
		e.report("prod", "pod-1", e.enginePolicy(), "fail", a0.Add(time.Minute))
		e.now = a0.Add(90 * time.Second)
		e.step(name)
		r := e.run(name)
		if r.Status.Phase != v1alpha1.RunCompleted {
			t.Fatalf("built-in run %+v", r.Status)
		}
		return string(capture) + string(must(json.Marshal(r.Status.Summary)))
	}
	if a, b := builtIn(false), builtIn(true); a != b {
		t.Fatalf("enabling external collection changed a built-in run:\n%s\n%s", a, b)
	}
}
