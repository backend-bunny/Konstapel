package controller

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Provider upgrade, disable/drain, uninstall and retained evaluator
// compatibility (add-external-assessment-providers 5.3, design section 6):
// work is frozen to one registration UID, configuration revision and
// release; a release upgrade is a separate registration; disabling blocks
// new starts and lets frozen work finish; a lost provider is explicitly
// incomplete evidence, never a pass; retained packages replay without the
// provider and recompute only through a compatible evaluator.

const (
	nextRegistration = "reporting-next"
	nextService      = "next-reporting"
	nextEvaluator    = "next-reporting-evaluator"
	nextServerName   = "next-reporting.providers.svc"
	nextEvalName     = "next-reporting-evaluator.providers.svc"
)

// lifecycleEnv is an extEnv with a second provider release, "next", served
// by its own process behind its own Services, as a second chart install
// of another image digest would be.
type lifecycleEnv struct {
	*extEnv
	ca   *externaltest.CA
	next *extStager
	nsrv *externaltest.Server
	// inPlace, when set, serves the old registration's Services: the old
	// chart upgraded in place to another image.
	inPlace *externaltest.Server
	// evaluatorGone, when set, leaves nothing listening at the old
	// registration's evaluator Service.
	evaluatorGone atomic.Bool
}

const lifecycleDoc = `{"evidence":[{"id":"a","attributions":[{"subject":"` + extDepA + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"},` +
	`{"id":"b","attributions":[{"subject":"` + extDepB + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"}]}`

func newLifecycleEnv(t *testing.T) *lifecycleEnv {
	t.Helper()
	var ca *externaltest.CA
	e := &lifecycleEnv{extEnv: newExtEnv(t, func(*providerv1.CollectRequest) string { return lifecycleDoc },
		func(o *externaltest.ServerOptions) { ca = o.CA })}
	e.ca = ca
	e.next = &extStager{doc: func(*providerv1.CollectRequest) string { return lifecycleDoc }, evaluate: attest}
	desc := externaltest.Description()
	desc.Implementation = externaltest.OtherRelease
	e.nsrv = externaltest.Serve(t, externaltest.ServerOptions{CA: ca, Description: desc, ServerNames: []string{nextServerName, nextEvalName},
		Handlers: &providerkit.Handlers{Collector: e.next, Results: e.next, Evaluator: e.next}})
	e.ar.External.Dialer.Address = func(ep external.Endpoint) string {
		switch {
		case strings.HasPrefix(ep.Service, "next-"):
			return e.nsrv.Addr
		case ep.Service == externaltest.EvaluatorServiceName && e.evaluatorGone.Load():
			return externaltest.Closed(t)
		case e.inPlace != nil:
			return e.inPlace.Addr
		}
		return e.srv.Addr
	}
	return e
}

// register creates the next release's registration, probed Ready for its
// revision.
func (e *lifecycleEnv) register(requests v1alpha1.ProviderNewRequests) *v1alpha1.AssessmentProvider {
	e.t.Helper()
	ap := externaltest.Registration(nextRegistration, func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Provider.ReleaseDigest = externaltest.OtherRelease
		ap.Spec.Endpoint.Service.Name, ap.Spec.Endpoint.ServerName = nextService, nextServerName
		ap.Spec.EvaluatorEndpoint.Service.Name, ap.Spec.EvaluatorEndpoint.ServerName = nextEvaluator, nextEvalName
		ap.Spec.NewRequests = requests
	})
	ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: providersNow.Add(-time.Minute)}, nil)
	if err := e.c.Create(context.Background(), ap); err != nil {
		e.t.Fatal(err)
	}
	return ap
}

// setRequests changes a registration's newRequests: a new revision, probed
// again.
func (e *lifecycleEnv) setRequests(name string, requests v1alpha1.ProviderNewRequests) {
	e.t.Helper()
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), clientKey(name), ap); err != nil {
		e.t.Fatal(err)
	}
	ap.Spec.NewRequests = requests
	ap.Generation++
	ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: providersNow.Add(-time.Minute)}, nil)
	// The fake client keeps a registration's status on Update.
	if err := e.c.Update(context.Background(), ap); err != nil {
		e.t.Fatal(err)
	}
}

// nextRun admits the binding's next scheduled run, an interval later, and
// starts it.
func (e *lifecycleEnv) nextRun() string {
	e.t.Helper()
	e.now = e.now.Add(25 * time.Hour)
	e.assess("rep")
	s := e.schedule("rep")
	if s.ActiveRun == nil {
		e.t.Fatalf("no run admitted: %+v", s)
	}
	e.step(s.ActiveRun.Name)
	return s.ActiveRun.Name
}

// record reads a published registered package's provider record.
func lifecycleRecord(t *testing.T, dir string) external.Record {
	t.Helper()
	var rec external.Record
	readJSON(t, dir+"/"+collector.RegisteredRecordFile, &rec)
	return rec
}

// wantEvaluated checks a run completed with an Assessment package whose
// capture and record name registration name/uid at release, both
// expectations passing.
func wantEvaluated(t *testing.T, step string, r *v1alpha1.AssessmentRun, dir, name, release string, revision int64) external.Record {
	t.Helper()
	if r.Status.Phase != v1alpha1.RunCompleted || dir == "" || r.Status.Summary.Export != "Assessment" || r.Status.Summary.Outcomes.Pass != 2 {
		t.Fatalf("%s: %s %+v %+v", step, r.Status.Phase, r.Status.Summary, r.Status.Conditions)
	}
	rec := lifecycleRecord(t, dir)
	g := rec.Registration
	if g.Registration != name || g.UID != "uid-"+name || g.ReleaseDigest != release || g.Revision != revision {
		t.Fatalf("%s: package frozen to %+v, want %s (uid-%s) revision %d at %s", step, g, name, name, revision, release)
	}
	if rec.Evaluation.Implementation != release {
		t.Fatalf("%s: evaluated by %s, not the frozen release %s", step, rec.Evaluation.Implementation, release)
	}
	return rec
}

// The documented upgrade recipe: the new release is a separate
// registration created Disabled, probed Available and Compatible, then the
// old one is disabled and the new one enabled. A run in flight across the
// flip keeps its frozen registration, revision and release: it collects,
// evaluates and acknowledges at the old release only. The next run is
// frozen to the new registration and never reaches the old release.
func TestExternalUpgradeThroughANewRegistration(t *testing.T) {
	e := newLifecycleEnv(t)
	e.register(v1alpha1.ProviderNewRequestsDisabled)
	a := e.started()
	if p := e.staged(a); p.Frozen.Registration != e.ap.Name || p.Frozen.ReleaseDigest != externaltest.Release || p.Frozen.Revision != 1 {
		t.Fatalf("run A frozen to %+v", p.Frozen)
	}
	// The flip, with run A in flight.
	e.setRequests(e.ap.Name, v1alpha1.ProviderNewRequestsDisabled)
	e.setRequests(nextRegistration, v1alpha1.ProviderNewRequestsEnabled)

	r, dir := e.published(a)
	wantEvaluated(t, "in-flight run", r, dir, e.ap.Name, externaltest.Release, 1)
	switch {
	case len(e.st.sent()) != 1 || len(e.st.starts) != 1 || e.st.released() != 1:
		t.Fatalf("old release: %d collections, %d evaluations, %d acknowledgements", len(e.st.sent()), len(e.st.starts), e.st.released())
	case e.nsrv.Calls.Load() != 0:
		t.Fatalf("the in-flight run reached the new release (%d calls)", e.nsrv.Calls.Load())
	}

	calls := e.srv.Calls.Load()
	b := e.nextRun()
	if p := e.staged(b); p.Frozen.Registration != nextRegistration || p.Frozen.UID != "uid-"+nextRegistration || p.Frozen.ReleaseDigest != externaltest.OtherRelease ||
		p.Frozen.Endpoint.Service != nextService || p.Frozen.EvaluatorEndpoint.Service != nextEvaluator {
		t.Fatalf("run B frozen to %+v", p.Frozen)
	}
	r, dir = e.published(b)
	wantEvaluated(t, "new run", r, dir, nextRegistration, externaltest.OtherRelease, 2)
	switch {
	case len(e.next.sent()) != 1 || len(e.next.starts) != 1 || e.next.released() != 1:
		t.Fatalf("new release: %d collections, %d evaluations, %d acknowledgements", len(e.next.sent()), len(e.next.starts), e.next.released())
	case e.srv.Calls.Load() != calls:
		t.Fatalf("the new run reached the old release (%d calls)", e.srv.Calls.Load()-calls)
	}
	// The old release's retained package still replays, recomputed by the
	// new release's evaluator (same contract and evaluator version).
	_, oldDir := e.published(a)
	rp := &external.Replayer{Dialer: e.ar.External.Dialer, Frozen: external.Expected(e.registration(nextRegistration)), Timeout: 10 * time.Second}
	got, err := c2p.ReplayRegistered(context.Background(), oldDir, rp)
	if err != nil || got.Status != c2p.Recomputed || !collector.SameEvaluation(*got.Recomputed, got.Stored) {
		t.Fatalf("replay of the old release's package by the new evaluator %+v: %v", got, err)
	}
}

func (e *lifecycleEnv) registration(name string) *v1alpha1.AssessmentProvider {
	e.t.Helper()
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), clientKey(name), ap); err != nil {
		e.t.Fatal(err)
	}
	return ap
}

// Skipping the recipe leaves two enabled registrations of the contract: new
// runs are refused AmbiguousProvider and neither release is contacted; no
// registration is picked by order, age or health. Disabling either one
// resolves it.
func TestExternalAmbiguousRegistrationsRefuseNewRuns(t *testing.T) {
	e := newLifecycleEnv(t)
	e.register(v1alpha1.ProviderNewRequestsEnabled)
	a := e.started()
	r := e.run(a)
	sc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionScoped)
	switch {
	case r.Status.Phase != v1alpha1.RunFailed || sc == nil || sc.Reason != ReasonProviderUnavailable || !strings.Contains(sc.Message, string(provider.ReasonAmbiguousProvider)):
		t.Fatalf("%s %+v", r.Status.Phase, sc)
	case e.srv.Calls.Load() != 0 || e.nsrv.Calls.Load() != 0 || e.pub.Commits() != 0:
		t.Fatalf("an ambiguous selection reached a provider (%d, %d calls) or published", e.srv.Calls.Load(), e.nsrv.Calls.Load())
	}
	e.setRequests(e.ap.Name, v1alpha1.ProviderNewRequestsDisabled)
	r, dir := e.published(e.nextRun())
	wantEvaluated(t, "after disabling the old registration", r, dir, nextRegistration, externaltest.OtherRelease, 1)
}

// Disabling a registration blocks new starts (ProviderDisabled, nothing
// dispatched) and lets frozen work drain: a run whose result transfer was
// interrupted before the registration was disabled resumes the same
// result, is evaluated, published and acknowledged once.
func TestExternalDisableDrainsFrozenWork(t *testing.T) {
	e := newLifecycleEnv(t)
	a := e.started()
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
	if _, err := e.rr.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: a}}); err == nil {
		t.Fatal("the interrupted transfer closed the run")
	}
	e.setRequests(e.ap.Name, v1alpha1.ProviderNewRequestsDisabled)

	r, dir := e.published(a)
	wantEvaluated(t, "drained run", r, dir, e.ap.Name, externaltest.Release, 1)
	if len(e.st.sent()) != 1 || e.st.released() != 1 || e.pub.Commits() != 1 {
		t.Fatalf("drain: %d collections, %d acknowledgements, %d commits", len(e.st.sent()), e.st.released(), e.pub.Commits())
	}

	calls := e.srv.Calls.Load()
	b := e.run(e.nextRun())
	sc := meta.FindStatusCondition(b.Status.Conditions, v1alpha1.ConditionScoped)
	switch {
	case b.Status.Phase != v1alpha1.RunFailed || sc == nil || sc.Reason != ReasonProviderUnavailable || !strings.Contains(sc.Message, string(provider.ReasonProviderDisabled)):
		t.Fatalf("a new run on a disabled registration: %s %+v", b.Status.Phase, sc)
	case e.srv.Calls.Load() != calls || len(e.st.sent()) != 1:
		t.Fatal("a disabled registration received new work")
	}
}

// Uninstalling the provider (its chart removed) under frozen work: a run
// in flight never passes. Removed before collection, or upgraded in place
// to another image under the same Services, the run closes explicitly
// incomplete and publishes a Diagnostic; removed after capture, its
// evaluator is gone and the run fails EvaluationUnavailable with nothing
// published or acknowledged. Konstapel never recreates the service.
func TestExternalUninstallLeavesExplicitIncompleteEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		lose   func(*lifecycleEnv)
		reason external.StopReason
	}{
		"chart removed":          {lose: func(e *lifecycleEnv) { e.srv.Stop() }, reason: external.StopUnavailable},
		"chart and registration": {lose: func(e *lifecycleEnv) { e.srv.Stop(); _ = e.c.Delete(context.Background(), e.registration(e.ap.Name)) }, reason: external.StopRegistration},
		"in-place image upgrade": {lose: func(e *lifecycleEnv) { e.inPlace = e.inPlaceRelease() }, reason: external.StopIncompatible},
		"registration recreated": {lose: func(e *lifecycleEnv) { e.recreate() }, reason: external.StopRegistration},
	} {
		t.Run(name, func(t *testing.T) {
			e := newLifecycleEnv(t)
			run := e.started()
			tc.lose(e)
			r, dir := e.published(run)
			ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
			s := r.Status.Summary
			switch {
			case r.Status.Phase != v1alpha1.RunCompleted || dir == "" || s.Export != "Diagnostic" || s.Evidence.Completeness != "Incomplete" ||
				s.Evidence.Attributable != 0 || s.Outcomes.Pass != 0:
				t.Fatalf("%s %+v %+v", r.Status.Phase, s, r.Status.Conditions)
			case !strings.Contains(ev.Message, "incomplete ("+string(tc.reason)+")"):
				t.Fatalf("EvidenceComplete %+v", ev)
			case len(e.st.starts) != 0 || e.st.released() != 0 || e.nsrv.Calls.Load() != 0:
				t.Fatalf("%d evaluations, %d acknowledgements, %d calls to another release", len(e.st.starts), e.st.released(), e.nsrv.Calls.Load())
			}
			d, err := publication.LoadDescriptor(dir)
			if err != nil || d.PackageKind != publication.KindDiagnostic || d.Diagnostic.Reason != ReasonCollectionIncomplete {
				t.Fatalf("package %+v: %v", d, err)
			}
			rp, err := c2p.ReplayPackage(dir)
			if err != nil || rp.Status != c2p.Unavailable || rp.Stored.Outcomes.Pass != 0 {
				t.Fatalf("replay %+v: %v", rp, err)
			}
		})
	}

	t.Run("evaluator removed after capture", func(t *testing.T) {
		e := newLifecycleEnv(t)
		run := e.started()
		// The evaluator is gone once the result is captured.
		e.st.collect = func(context.Context) error { e.evaluatorGone.Store(true); return nil }
		r, dir := e.published(run)
		pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
		switch {
		case dir != "" || r.Status.Phase != v1alpha1.RunFailed || pub.Reason != ReasonEvaluationUnavailable ||
			!strings.Contains(pub.Message, "nothing is published or acknowledged"):
			t.Fatalf("%s %+v", r.Status.Phase, pub)
		case r.Status.Summary != nil && r.Status.Summary.Outcomes.Pass != 0:
			t.Fatalf("summary %+v", r.Status.Summary)
		case e.pub.Commits() != 0 || e.st.released() != 0:
			t.Fatalf("%d commits, %d acknowledgements", e.pub.Commits(), e.st.released())
		}
	})
}

// inPlaceRelease serves the old registration's Services and server names
// with another implementation: `helm upgrade` of the old chart to another
// image digest.
func (e *lifecycleEnv) inPlaceRelease() *externaltest.Server {
	desc := externaltest.Description()
	desc.Implementation = externaltest.OtherRelease
	st := &extStager{doc: func(*providerv1.CollectRequest) string { return lifecycleDoc }, evaluate: attest}
	e.srv.Stop()
	return externaltest.Serve(e.t, externaltest.ServerOptions{CA: e.ca, Description: desc, Handlers: &providerkit.Handlers{Collector: st, Results: st, Evaluator: st}})
}

// recreate deletes the registration and creates it again under the same
// name: another UID, never adopted by frozen work.
func (e *lifecycleEnv) recreate() {
	e.t.Helper()
	if err := e.c.Delete(context.Background(), e.registration(e.ap.Name)); err != nil {
		e.t.Fatal(err)
	}
	ap := readyRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.UID = "uid-reporting-recreated" })
	if err := e.c.Create(context.Background(), ap); err != nil {
		e.t.Fatal(err)
	}
}

// Retained packages survive the provider's uninstall: they still validate
// and replay their stored evaluation (Unavailable) without any provider.
// Recomputation needs an operator-installed evaluator of the same contract
// and evaluator version that reads the capture's payload version; an
// evaluator that is gone, does not evaluate, is of another evaluator
// version, or dropped the capture's payload version fails explicitly, and
// an incompatible one is refused before anything is sent.
func TestExternalRetainedPackagesAfterUninstall(t *testing.T) {
	e := newLifecycleEnv(t)
	_, dir := e.published(e.started())
	if dir == "" {
		t.Fatal("not published")
	}
	e.srv.Stop()
	e.nsrv.Stop()

	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Status != c2p.Unavailable || rp.Recomputed != nil || rp.Stored.Outcomes.Pass != 2 {
		t.Fatalf("stored replay after uninstall %+v: %v", rp, err)
	}
	got, err := c2p.ReplayRegistered(context.Background(), dir, nil)
	if err != nil || got.Status != c2p.Unavailable || !strings.Contains(got.Reason.Error(), "compatible evaluator") {
		t.Fatalf("replay without an evaluator %+v: %v", got, err)
	}

	// replayer is an Evaluate-only registration of release OtherRelease (an
	// upgraded release), served by a new evaluator process described by desc.
	replayer := func(t *testing.T, mutate func(*v1alpha1.AssessmentProvider), desc *providerv1.DescribeResponse) (*external.Replayer, *externaltest.Server, *extStager) {
		st := &extStager{evaluate: attest}
		srv := externaltest.Serve(t, externaltest.ServerOptions{CA: e.ca, Description: desc, ServerNames: []string{externaltest.EvaluatorServerName},
			Handlers: &providerkit.Handlers{Evaluator: st}})
		ap := externaltest.Registration("replay", func(ap *v1alpha1.AssessmentProvider) {
			ap.Spec.Provider.ReleaseDigest = externaltest.OtherRelease
			ap.Spec.Endpoint = nil
			ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityEvaluate}
		})
		if mutate != nil {
			mutate(ap)
		}
		d := *e.ar.External.Dialer
		d.Address = func(external.Endpoint) string { return srv.Addr }
		return &external.Replayer{Dialer: &d, Frozen: external.Expected(ap), Timeout: 5 * time.Second}, srv, st
	}
	evaluatorDesc := func(mutate func(*providerv1.DescribeResponse)) *providerv1.DescribeResponse {
		d := externaltest.Description()
		d.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_EVALUATE}
		d.Implementation = externaltest.OtherRelease
		if mutate != nil {
			mutate(d)
		}
		return d
	}

	t.Run("compatible evaluator recomputes", func(t *testing.T) {
		rp, _, _ := replayer(t, nil, evaluatorDesc(nil))
		got, err := c2p.ReplayRegistered(context.Background(), dir, rp)
		if err != nil || got.Status != c2p.Recomputed || !collector.SameEvaluation(*got.Recomputed, got.Stored) {
			t.Fatalf("%+v: %v", got, err)
		}
	})
	for name, tc := range map[string]struct {
		mutate func(*v1alpha1.AssessmentProvider)
		desc   func(*providerv1.DescribeResponse)
		gone   bool
		want   string
	}{
		"evaluator gone": {gone: true, want: "replay unavailable: evaluation unavailable"},
		"evaluator version removed": {mutate: func(ap *v1alpha1.AssessmentProvider) { ap.Spec.Compatibility.EvaluatorVersion = 2 },
			desc: func(d *providerv1.DescribeResponse) { d.EvaluatorVersion = 2 }, want: "the capture needs example-reporting/v1 evaluator 1"},
		"payload version removed": {mutate: func(ap *v1alpha1.AssessmentProvider) { ap.Spec.Compatibility.PayloadVersion = 2 },
			desc: func(d *providerv1.DescribeResponse) {
				d.Payload = &providerv1.PayloadCompatibility{Write: 2, Read: []uint32{2}}
			},
			want: "UNSUPPORTED_PAYLOAD_VERSION"},
		"evaluation not allowed": {mutate: func(ap *v1alpha1.AssessmentProvider) {
			ap.Spec.Capabilities, ap.Spec.EvaluatorEndpoint = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect}, nil
		}, want: "allows no evaluation"},
		"endpoint reports another release": {desc: func(d *providerv1.DescribeResponse) { d.Implementation = externaltest.Release }, want: "evaluation incompatible: ReleaseMismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			rp, srv, st := replayer(t, tc.mutate, evaluatorDesc(tc.desc))
			if tc.gone {
				srv.Stop()
			}
			got, err := c2p.ReplayRegistered(context.Background(), dir, rp)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("replay %+v: %v, want %q", got, err, tc.want)
			}
			if len(st.starts) != 0 {
				t.Fatalf("an incompatible evaluator was sent %d evaluations", len(st.starts))
			}
		})
	}
	// None of this changed the retained package.
	if again, err := c2p.ReplayPackage(dir); err != nil || !collector.SameEvaluation(again.Stored, rp.Stored) {
		t.Fatalf("the retained package changed: %v", err)
	}
}

// A captured result's evaluation and acknowledgement re-check the frozen
// registration (Frozen.Continue): removed or replaced after capture, no
// Evaluate is sent and the run fails EvaluationUnavailable (registration)
// with nothing published or acknowledged; removed after evaluation, the
// package is published but the result is not acknowledged and expires.
// Disabled after capture still hands off: evaluated, published and
// acknowledged.
func TestExternalRegistrationIsRecheckedAfterCapture(t *testing.T) {
	remove := func(e *lifecycleEnv) error {
		return e.c.Delete(context.Background(), &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: e.ap.Name}})
	}
	replace := func(e *lifecycleEnv) error {
		if err := remove(e); err != nil {
			return err
		}
		return e.c.Create(context.Background(), readyRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.UID = "uid-reporting-recreated" }))
	}
	for name, tc := range map[string]struct {
		afterCapture, afterEvaluation func(*lifecycleEnv) error
		want                          string
	}{
		"deleted after capture":  {afterCapture: remove, want: "RegistrationRemoved"},
		"replaced after capture": {afterCapture: replace, want: "RegistrationReplaced"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newLifecycleEnv(t)
			run := e.started()
			var herr error
			e.st.collect = func(context.Context) error { herr = tc.afterCapture(e); return nil }
			r, dir := e.published(run)
			if herr != nil {
				t.Fatal(herr)
			}
			pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
			switch {
			case dir != "" || r.Status.Phase != v1alpha1.RunFailed || pub == nil || pub.Reason != ReasonEvaluationUnavailable:
				t.Fatalf("%s %+v", r.Status.Phase, pub)
			case !strings.Contains(pub.Message, "(registration)") || !strings.Contains(pub.Message, tc.want) || !strings.Contains(pub.Message, "nothing is published or acknowledged"):
				t.Fatalf("message %q", pub.Message)
			case len(e.st.starts) != 0 || e.pub.Commits() != 0 || e.st.released() != 0:
				t.Fatalf("%d evaluations, %d commits, %d acknowledgements", len(e.st.starts), e.pub.Commits(), e.st.released())
			}
		})
	}

	t.Run("deleted after evaluation", func(t *testing.T) {
		e := newLifecycleEnv(t)
		run := e.started()
		var herr error
		e.st.evaluate = func(start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
			herr = remove(e)
			return attest(start, payload)
		}
		r, dir := e.published(run)
		if herr != nil {
			t.Fatal(herr)
		}
		wantEvaluated(t, "deleted after evaluation", r, dir, e.ap.Name, externaltest.Release, 1)
		pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
		if !strings.Contains(pub.Message, "the provider's result is not acknowledged: RegistrationRemoved") || strings.Contains(pub.Message, "result-1") || e.st.released() != 0 {
			t.Fatalf("%q, %d acknowledgements", pub.Message, e.st.released())
		}
	})

	t.Run("disabled after capture", func(t *testing.T) {
		e := newLifecycleEnv(t)
		run := e.started()
		var herr error
		e.st.collect = func(context.Context) error {
			ap := &v1alpha1.AssessmentProvider{}
			if herr = e.c.Get(context.Background(), clientKey(e.ap.Name), ap); herr == nil {
				ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled
				ap.Generation++
				herr = e.c.Update(context.Background(), ap)
			}
			return nil
		}
		r, dir := e.published(run)
		if herr != nil {
			t.Fatal(herr)
		}
		wantEvaluated(t, "disabled after capture", r, dir, e.ap.Name, externaltest.Release, 1)
		if pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished); !strings.Contains(pub.Message, "the provider's result is acknowledged") || e.st.released() != 1 {
			t.Fatalf("%q, %d acknowledgements", pub.Message, e.st.released())
		}
	})
}
