package controller

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/capability"
	"github.com/backend-bunny/Konstapel/internal/observability"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Provider-neutral status, metric and watch plumbing for an in-tree
// reporting-only provider (add-trivy-vulnerability-assessment 2.3). Trivy is
// not registered in production, so these tests install its descriptor in a
// test registry and capability.Providers.

func vulnerabilityReportsAPI(verbs ...string) *metav1.APIResourceList {
	if len(verbs) == 0 {
		verbs = []string{"get", "list", "watch"}
	}
	return &metav1.APIResourceList{GroupVersion: "aquasecurity.github.io/v1alpha1", APIResources: []metav1.APIResource{
		{Name: "vulnerabilityreports", Kind: "VulnerabilityReport", Namespaced: true, Verbs: verbs}}}
}

// trivySource serves one Trivy coverage check bundle.
type trivySource struct{ ref v1alpha1.BundleReference }

func (s trivySource) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref != s.ref {
		return content.Content(ctx, ref)
	}
	return &targeting.Content{
		Bundle: targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: trivy.Contract,
			Policies: []targeting.BundlePolicy{{Name: "coverage", Scope: targeting.ScopeNamespaced, Kind: trivy.CoverageKind}}},
		Policies: map[string]targeting.PolicySource{"coverage": {Manifest: map[string]any{"apiVersion": trivy.CheckAPIVersion, "kind": "ImageScanCoverage"},
			ParametersValidated: true, Resources: []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}}},
	}, nil
}

func trivyRegistry(t *testing.T) *provider.Registry {
	t.Helper()
	r, err := provider.New(kyverno.Contract, kyverno.Descriptor(), trivy.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A Trivy Audit binding reports ProviderReady from the descriptor-derived
// capability and EngineReady NotApplicable, for every state of the
// scanner's API, and recovers without a restart. Kyverno delivery is never
// consulted.
func TestTrivyBindingReportsProviderReadinessSeparately(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "trivy-checks", Digest: "sha256:" + strings.Repeat("4", 64)}
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "scan", UID: "uid-scan", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Policies: []v1alpha1.ProfilePolicy{{Name: "coverage"}}}}
	e := newEnv(t, nsObj("team", "t", "x"), p, bindingObj("scan", "scan", v1alpha1.ModeAudit, nil))
	apis := newClusterAPIs(reportsAPI(), vulnerabilityReportsAPI())
	e.r.Content = trivySource{ref}
	e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: trivyRegistry(t)}
	e.r.Capabilities = providersOver(t, apis, kyverno.Descriptor(), trivy.Descriptor())
	// Kyverno delivery is absent: it must not matter to a reporting-only binding.
	e.engine = false

	for _, step := range []struct {
		name   string
		change func()
		want   string // ProviderReady reason
		ready  metav1.ConditionStatus
	}{
		{"ready", func() {}, ReasonProviderReady, metav1.ConditionTrue},
		{"API absent", func() { apis.remove("aquasecurity.github.io/v1alpha1") }, ReasonProviderAPINotServed, metav1.ConditionFalse},
		{"unsupported shape", func() { apis.serve(vulnerabilityReportsAPI("get")) }, ReasonProviderResourceUnsupported, metav1.ConditionFalse},
		{"forbidden", func() { apis.serve(vulnerabilityReportsAPI()); apis.deny("vulnerabilityreports/list", true) }, ReasonProviderAccessDenied, metav1.ConditionFalse},
		{"recovered", func() { apis.deny("vulnerabilityreports/list", false) }, ReasonProviderReady, metav1.ConditionTrue},
	} {
		step.change()
		res := e.reconcile("scan")
		b := e.binding("scan")
		requireObserved(t, b)
		if r := cond(b, v1alpha1.ConditionResolved); r.Status != metav1.ConditionTrue {
			t.Fatalf("%s: Resolved %+v", step.name, r)
		}
		pr := cond(b, v1alpha1.ConditionProviderReady)
		if pr.Status != step.ready || pr.Reason != step.want {
			t.Fatalf("%s: ProviderReady %+v, want %s/%s", step.name, pr, step.ready, step.want)
		}
		if step.ready == metav1.ConditionFalse && !strings.Contains(pr.Message, "Assessment(konstapel-trivy/v1)") {
			t.Fatalf("%s: diagnostic does not name the provider: %q", step.name, pr.Message)
		}
		if eng := cond(b, v1alpha1.ConditionEngineReady); eng.Status != metav1.ConditionFalse || eng.Reason != string(capability.NotApplicable) {
			t.Fatalf("%s: EngineReady %+v, want False/NotApplicable", step.name, eng)
		}
		if len(e.policies()) != 0 {
			t.Fatalf("%s: engine policies %v", step.name, e.policies())
		}
		// Only a provider that is not ready polls; recovery does not need it.
		if want := map[metav1.ConditionStatus]time.Duration{metav1.ConditionTrue: 0, metav1.ConditionFalse: TransitionRequeue}[step.ready]; res.RequeueAfter != want {
			t.Fatalf("%s: requeue %v, want %v", step.name, res.RequeueAfter, want)
		}
	}
	// A failing Trivy does not change a Kyverno binding in the same cluster.
	if got := e.r.Capabilities.Evidence(context.Background(), kyverno.Contract); !got.Available() {
		t.Fatalf("Kyverno evidence affected: %+v", got)
	}
}

// A Kyverno-only installation: Trivy absent from the cluster, and Trivy
// unregistered as production leaves it, give a Kyverno binding exactly the
// status it has without provider capabilities, and no ProviderReady.
func TestKyvernoOnlyBindingStatusIsUnchanged(t *testing.T) {
	run := func(caps func(*testing.T) *capability.Providers) *v1alpha1.ComplianceBinding {
		e := newEnv(t, nsObj("prod", "environment", "production"), profileObj(t, "baseline", pol),
			bindingObj("deny-prod", "baseline", v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{"environment": "production"}))
		e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry()}
		if caps != nil {
			e.r.Capabilities = caps(t)
		}
		e.reconcile("deny-prod")
		e.markAllReady()
		e.reconcile("deny-prod")
		b := e.binding("deny-prod")
		if c := cond(b, v1alpha1.ConditionEngineReady); c.Status != metav1.ConditionTrue || c.Reason != ReasonEngineReady {
			t.Fatalf("EngineReady %+v", c)
		}
		return b
	}
	without := run(nil)
	for name, caps := range map[string]func(*testing.T) *capability.Providers{
		"production providers": func(t *testing.T) *capability.Providers {
			return providersOver(t, newClusterAPIs(engineAPI(), reportsAPI()), installed.Registry().Descriptors()...)
		},
		"Trivy installed but its API absent": func(t *testing.T) *capability.Providers {
			return providersOver(t, newClusterAPIs(engineAPI(), reportsAPI()), kyverno.Descriptor(), trivy.Descriptor())
		},
	} {
		got := run(caps)
		if !reflect.DeepEqual(stableStatus(got.Status), stableStatus(without.Status)) {
			t.Errorf("%s: status %+v differs from %+v", name, got.Status, without.Status)
		}
		if cond(got, v1alpha1.ConditionProviderReady).Type != "" {
			t.Errorf("%s: a Kyverno binding reports ProviderReady", name)
		}
	}
}

// Trivy stays unregistered in production, so the production providers have
// no Trivy capability, label or watch.
func TestTrivyIsNotInProduction(t *testing.T) {
	apis := newClusterAPIs(engineAPI(), reportsAPI(), vulnerabilityReportsAPI())
	p := providersOver(t, apis, installed.Registry().Descriptors()...)
	if p.Name(trivy.Contract) != "" || slices.Contains(p.Contracts(), trivy.Contract) {
		t.Fatalf("production providers include Trivy: %v", p.Contracts())
	}
	for _, w := range providerWatches(installed.Registry().Descriptors(), func(string) EngineAvailable { return nil }) {
		if w.gvk.Kind == "VulnerabilityReport" {
			t.Fatalf("production watches include %+v", w)
		}
	}
}

// The VulnerabilityReport watch is the descriptor-derived providerWatches
// entry. It is gated on Trivy's own capability: it starts once Trivy's API
// is served and readable without a restart, never because Kyverno is
// available, and it does not hold back Kyverno's watch.
func TestTrivyWatchComesFromProviderWatches(t *testing.T) {
	descriptors := []provider.Descriptor{kyverno.Descriptor(), trivy.Descriptor()}
	ws := providerWatches(descriptors, func(string) EngineAvailable { return nil })
	want := schema.GroupVersionKind{Group: "aquasecurity.github.io", Version: "v1alpha1", Kind: "VulnerabilityReport"}
	if len(ws) != 2 || ws[0].name != "assessment-policy-reports" || ws[1].name != "assessment-konstapel-trivy-vulnerabilityreports" || ws[1].gvk != want {
		t.Fatalf("watches %+v", ws)
	}
	for name, tc := range map[string]struct {
		missing func(*clusterAPIs)
		restore func(*clusterAPIs)
	}{
		"API absent":      {func(a *clusterAPIs) { a.remove("aquasecurity.github.io/v1alpha1") }, func(a *clusterAPIs) { a.serve(vulnerabilityReportsAPI()) }},
		"watch forbidden": {func(a *clusterAPIs) { a.deny("vulnerabilityreports/watch", true) }, func(a *clusterAPIs) { a.deny("vulnerabilityreports/watch", false) }},
		"unsupported":     {func(a *clusterAPIs) { a.serve(vulnerabilityReportsAPI("get", "list")) }, func(a *clusterAPIs) { a.serve(vulnerabilityReportsAPI()) }},
	} {
		t.Run(name, func(t *testing.T) {
			apis := newClusterAPIs(engineAPI(), reportsAPI(), vulnerabilityReportsAPI())
			tc.missing(apis)
			p := providersOver(t, apis, descriptors...)
			var mu sync.Mutex
			registered := map[string]int{}
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()
			for _, w := range providerWatches(descriptors, func(c string) EngineAvailable { return p.EvidenceCheck(c) }) {
				dw := &deferredWatch{name: w.name, available: w.available, poll: 5 * time.Millisecond, register: func() error {
					mu.Lock()
					defer mu.Unlock()
					registered[w.name]++
					return nil
				}}
				wg.Add(1)
				go func() { defer wg.Done(); _ = dw.Start(ctx) }()
			}
			count := func(n string) int { mu.Lock(); defer mu.Unlock(); return registered[n] }
			waitFor := func(what string, ok func() bool) {
				t.Helper()
				for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("%s: registered %v", what, registered)
					}
				}
			}
			waitFor("Kyverno watch", func() bool { return count("assessment-policy-reports") == 1 })
			time.Sleep(50 * time.Millisecond)
			if n := count("assessment-konstapel-trivy-vulnerabilityreports"); n != 0 {
				t.Fatalf("Trivy watch registered %d times while unavailable", n)
			}
			tc.restore(apis)
			waitFor("Trivy watch after recovery", func() bool { return count("assessment-konstapel-trivy-vulnerabilityreports") == 1 })
			time.Sleep(50 * time.Millisecond)
			if count("assessment-konstapel-trivy-vulnerabilityreports") != 1 || count("assessment-policy-reports") != 1 {
				t.Fatalf("registered more than once: %v", registered)
			}
		})
	}
}

// The capability metric's Trivy label exists only while Trivy is installed,
// follows its evidence (a missing API or denied access is false, an
// unaskable dependency unknown) and is bounded: a provider without an entry
// in providerCapabilityLabels adds no series.
func TestTrivyCapabilityMetricIsBounded(t *testing.T) {
	publish := func(apis *clusterAPIs, descriptors ...provider.Descriptor) map[string]float64 {
		hub, term := leadingHub(t, func() time.Time { return a0 }, observability.DomainTargeting)
		c := &countingReader{Reader: fakeBindings(t)}
		caps := &countingChecker{results: map[capability.Name]capability.Result{
			capability.Delivery:   {Name: capability.Delivery, Reason: capability.Available},
			capability.Assessment: {Name: capability.Assessment, Reason: capability.Available}}}
		var evidence []providerEvidence
		if len(descriptors) > 0 {
			evidence = append(evidence, providersOver(t, apis, descriptors...))
		}
		if err := publishTargeting(c, hub, caps, evidence...)(context.Background(), term, a0); err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for k, v := range metricsOf(t, hub) {
			if strings.HasPrefix(k, "konstapel_capability_condition") {
				out[k] = v
			}
		}
		return out
	}
	key := func(c, s string) string {
		return `konstapel_capability_condition{capability="` + c + `",status="` + s + `"}`
	}
	apis := newClusterAPIs(engineAPI(), reportsAPI(), posturesAPI(), vulnerabilityReportsAPI())

	base := publish(apis)
	for _, name := range []string{"production providers", "Kyverno only"} {
		descs := installed.Registry().Descriptors()
		if name == "Kyverno only" {
			descs = []provider.Descriptor{kyverno.Descriptor()}
		}
		if got := publish(apis, descs...); !reflect.DeepEqual(got, base) {
			t.Errorf("%s: capability series %v differ from the unwired %v", name, got, base)
		}
	}
	for k := range base {
		if strings.Contains(k, "assessment_trivy") {
			t.Errorf("series %s without Trivy", k)
		}
	}

	// Another in-tree reporting provider has no label: no new series.
	if got := publish(apis, kyverno.Descriptor(), reporttest.Descriptor()); !reflect.DeepEqual(got, base) {
		t.Errorf("a provider without a label changed the series: %v", got)
	}

	for name, tc := range map[string]struct {
		prep   func()
		status string
	}{
		"available":       {func() {}, "true"},
		"API absent":      {func() { apis.remove("aquasecurity.github.io/v1alpha1") }, "false"},
		"forbidden":       {func() { apis.serve(vulnerabilityReportsAPI()); apis.deny("vulnerabilityreports/watch", true) }, "false"},
		"recovered":       {func() { apis.deny("vulnerabilityreports/watch", false) }, "true"},
		"unsupported":     {func() { apis.serve(vulnerabilityReportsAPI("get", "list")) }, "false"},
		"restored shapes": {func() { apis.serve(vulnerabilityReportsAPI()) }, "true"},
	} {
		tc.prep()
		got := publish(apis, kyverno.Descriptor(), trivy.Descriptor())
		for _, s := range []string{"true", "false", "unknown"} {
			want := 0.0
			if s == tc.status {
				want = 1
			}
			if got[key("assessment_trivy", s)] != want {
				t.Errorf("%s: %s = %v, want %v (%v)", name, s, got[key("assessment_trivy", s)], want, got)
			}
		}
		// Kyverno's own capabilities are untouched.
		for k, v := range base {
			if got[k] != v {
				t.Errorf("%s: %s = %v, want %v", name, k, got[k], v)
			}
		}
	}
}

func fakeBindings(t *testing.T) client.Reader {
	t.Helper()
	return newEnv(t).c
}

// NotApplicable replaces only the delivery states and "no policies": a
// conflict or a replacement still pending stays visible, and a binding that
// is not reporting-only, or whose provider is Kyverno, is never touched.
func TestProviderStatusKeepsRealEngineProblems(t *testing.T) {
	ctx := context.Background()
	p := providersOver(t, newClusterAPIs(engineAPI(), reportsAPI(), vulnerabilityReportsAPI()), kyverno.Descriptor(), trivy.Descriptor())
	r := &BindingReconciler{Capabilities: p}
	b := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Generation: 3}}
	bundleOf := func(c string) bindingInput {
		return bindingInput{content: &targeting.Content{Bundle: targeting.Bundle{Provider: c}}}
	}
	for _, tc := range []struct {
		name       string
		reason     string
		reporting  bool
		contract   string
		overridden bool
	}{
		{"no policies", ReasonReportingOnly, true, trivy.Contract, true},
		{"delivery API absent", ReasonEngineAPINotServed, true, trivy.Contract, true},
		{"ownership conflict", v1alpha1.ReasonOwnershipConflict, true, trivy.Contract, false},
		{"replacement pending", v1alpha1.ReasonReplacementPending, true, trivy.Contract, false},
		{"not reporting-only", ReasonEngineAPINotServed, false, trivy.Contract, false},
		{"Kyverno provider", ReasonEngineAPINotServed, true, kyverno.Contract, false},
	} {
		engine := metav1.Condition{Type: v1alpha1.ConditionEngineReady, Status: metav1.ConditionFalse, Reason: tc.reason}
		cond, overridden, _ := r.providerStatus(ctx, b, targeting.BindingResult{ReportingOnly: tc.reporting}, bundleOf(tc.contract), &engine)
		if overridden != tc.overridden || (cond != nil) != (tc.reporting && tc.contract == trivy.Contract) || (engine.Reason == string(capability.NotApplicable)) != tc.overridden {
			t.Errorf("%s: overridden %v, condition %v, EngineReady %+v", tc.name, overridden, cond, engine)
		}
	}
}

// stableStatus drops the transition times, which differ between runs.
func stableStatus(s v1alpha1.ComplianceBindingStatus) v1alpha1.ComplianceBindingStatus {
	s = *s.DeepCopy()
	for i := range s.Conditions {
		s.Conditions[i].LastTransitionTime = metav1.Time{}
	}
	return s
}
