package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

var providersNow = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// reportingBaseline is the one named baseline of the reporting-only test
// content (format v2, the official candidate's NIST SP 800-53 Rev 5
// Moderate baseline). Content without named baselines no longer resolves
// (enable-independent-bundle-authoring 6.1), so every test profile of it
// selects this baseline.
const reportingBaseline = bundletest.OfficialBaseline

// withReportingBaseline gives in-memory content the one named baseline
// reportingBaseline, which maps every policy of the content.
func withReportingBaseline(c *targeting.Content) *targeting.Content {
	var names []string
	for _, p := range c.Bundle.Policies {
		names = append(names, p.Name)
	}
	c.Bundle.Baselines = []targeting.BundleBaseline{{Name: reportingBaseline, Policies: names}}
	return c
}

// reportingSource serves one verified reporting-only bundle of the
// registered example contract by reference, and the vendored content
// otherwise. It counts reads.
type reportingSource struct {
	ref   v1alpha1.BundleReference
	reads int
}

func (s *reportingSource) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	s.reads++
	if ref != s.ref {
		return content.Content(ctx, ref)
	}
	return withReportingBaseline(&targeting.Content{
		Bundle: targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: externaltest.Provider + "/v1",
			Policies: []targeting.BundlePolicy{{Name: "posture", Scope: targeting.ScopeNamespaced, Kind: externaltest.CheckKindName}}},
		Policies: map[string]targeting.PolicySource{"posture": {Manifest: map[string]any{"apiVersion": "reporting.example.io/v1", "kind": "Posture"},
			ParametersValidated: true, Resources: []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}}},
	}), nil
}

func readyRegistration(mutate ...func(*v1alpha1.AssessmentProvider)) *v1alpha1.AssessmentProvider {
	ap := externaltest.Registration("reporting", mutate...)
	ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: providersNow.Add(-time.Minute)}, nil)
	return ap
}

// A binding on a registered reporting-only contract (6.3, owner decision
// 2026-11-28 option a): it resolves from the registrations current at each
// reconcile, renders and delivers nothing, never claims engine readiness,
// is requeued within the maximum status age, and becomes unavailable when
// its registration is disabled or removed and recovers when it returns.
func TestRegisteredReportingBindingFollowsItsRegistration(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "posture"}}}}
	e := newEnv(t, nsObj("team", "t", "x"), p, bindingObj("rep", "rep", v1alpha1.ModeAudit, nil), readyRegistration())
	src := &reportingSource{ref: ref}
	e.r.Content = src
	e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true, Now: func() time.Time { return providersNow }}

	check := func(step string, resolved bool, reason string) {
		t.Helper()
		res := e.reconcile("rep")
		b := e.binding("rep")
		r := cond(b, v1alpha1.ConditionResolved)
		if (r.Status == metav1.ConditionTrue) != resolved || (!resolved && r.Reason != reason) {
			t.Fatalf("%s: Resolved %+v", step, r)
		}
		if eng := cond(b, v1alpha1.ConditionEngineReady); eng.Status == metav1.ConditionTrue || resolved && eng.Reason != ReasonReportingOnly {
			t.Fatalf("%s: EngineReady %+v", step, eng)
		}
		if len(e.policies()) != 0 {
			t.Fatalf("%s: engine policies %v", step, e.policies())
		}
		if res.RequeueAfter <= 0 || res.RequeueAfter > external.DefaultMaxStatusAge {
			t.Fatalf("%s: requeue %v", step, res.RequeueAfter)
		}
	}
	check("ready", true, "")

	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap); err != nil {
		t.Fatal(err)
	}
	ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled
	if err := e.c.Update(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	check("disabled", false, v1alpha1.ReasonContentUnavailable)

	if err := e.c.Delete(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	check("removed", false, v1alpha1.ReasonContentUnavailable)

	if err := e.c.Create(context.Background(), readyRegistration()); err != nil {
		t.Fatal(err)
	}
	check("ready again", true, "")

	// Without registered providers enabled, the contract is unknown.
	e.r.Providers.External = false
	check("extension disabled", false, v1alpha1.ReasonContentUnavailable)
}

// A registration change maps to exactly the bindings whose content names
// its provider; other bindings are not requeued.
func TestBindingsForProviderMapsOnlyItsContent(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	rep := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "posture"}}}}
	e := newEnv(t, rep, profileObj(t, "kyv", pol), bindingObj("r1", "rep", v1alpha1.ModeAudit, nil), bindingObj("r2", "rep", v1alpha1.ModeAudit, nil),
		bindingObj("k", "kyv", v1alpha1.ModeDeny, nil))
	src := &reportingSource{ref: ref}
	names := func(ap *v1alpha1.AssessmentProvider) []string {
		var out []string
		for _, r := range bindingsForProvider(e.c, src)(context.Background(), ap) {
			out = append(out, r.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(readyRegistration()); !slices.Equal(got, []string{"r1", "r2"}) {
		t.Fatalf("registration maps to %v", got)
	}
	other := readyRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.Spec.Provider.Name = "other-reporting" })
	if got := names(other); len(got) != 0 {
		t.Fatalf("another provider maps to %v", got)
	}
	if src.reads != 4 { // one read per distinct bundle per event
		t.Fatalf("%d content reads", src.reads)
	}
}

// Only changes selection depends on pass: a re-probe that refreshes the
// observation time alone does not requeue bindings.
func TestProviderSelectionChangedPredicate(t *testing.T) {
	old := readyRegistration()
	refreshed := old.DeepCopy()
	refreshed.Status.Identity.ObservedAt = metav1.NewTime(providersNow)
	pred := providerSelectionChanged()
	if pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: refreshed}) {
		t.Error("an observation refresh passes")
	}
	unready := old.DeepCopy()
	meta.SetStatusCondition(&unready.Status.Conditions, metav1.Condition{Type: v1alpha1.ProviderConditionReady, Status: metav1.ConditionFalse,
		Reason: "EndpointUnavailable", ObservedGeneration: old.Generation})
	disabled := old.DeepCopy()
	disabled.Generation++
	deleting := old.DeepCopy()
	deleting.DeletionTimestamp = &metav1.Time{Time: providersNow}
	for name, n := range map[string]*v1alpha1.AssessmentProvider{"unready": unready, "new generation": disabled, "deleting": deleting} {
		if !pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: n}) {
			t.Errorf("%s does not pass", name)
		}
	}
}
