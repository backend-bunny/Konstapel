package controller

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"
	"github.com/oscal-compass/oscal-sdk-go/extensions"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	bundlecontent "github.com/backend-bunny/Konstapel/internal/bundle/content"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// The package reader is installed separately from the runtime
// registration (add-trivy-vulnerability-assessment owner decision B, task
// 3.12). Production installs one reader capability, Trivy's (task 3.14,
// internal/provider/installed). A reader capability reads
// packages; only the runtime registration resolves bindings, makes content
// compatible, provides readiness and watches, reads the provider's
// sources and runs the writer.

// containerReader is the container-shaped test-only provider installed as
// a package reader only.
func containerReader(t *testing.T) *provider.Registry {
	t.Helper()
	return intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.Inventory = provider.InventoryContainers }, intreetest.Containers{})
}

// A reader-only installation plans no run, reads nothing of the provider
// and writes no capture or record for a binding whose content names the
// provider; with the runtime registration the same binding takes the
// in-tree path and its package is then validated, replayed and converted
// by the reader-only installation exactly as by the runtime registration.
func TestReaderOnlyInstallationNeverRuns(t *testing.T) {
	reader := containerReader(t)
	if got := reader.ReportingContracts(); len(got) != 0 {
		t.Fatalf("the reader-only registry writes %v", got)
	}
	e := newInTreeEnv(t, reader, inTreeOptions{})
	rec := recordCalls(e.assessEnv)
	b := e.binding()
	if p, _, serr, err := e.ar.planInTree(context.Background(), &b, ""); p != nil || serr != nil || err != nil {
		t.Fatalf("the reader capability planned %+v %v %v", p, serr, err)
	}
	e.assess("rep")
	if s := e.schedule("rep"); s.ActiveRun != nil {
		name := s.ActiveRun.Name
		for range 3 {
			e.step(name)
			if r := e.run(name); r.Status.Phase == v1alpha1.RunCollecting {
				e.now = e.now.Add(6 * time.Minute)
			}
		}
		r := e.run(name)
		staging := e.rr.staging(r)
		for _, f := range []string{inTreeStaged, inTreeClosed, inTreeCaptured} {
			if _, err := os.Stat(filepath.Join(staging, f)); !os.IsNotExist(err) {
				t.Errorf("the reader capability staged %s", f)
			}
		}
		if raw, err := os.ReadFile(filepath.Join(staging, collector.CaptureFile)); err == nil && strings.Contains(string(raw), reporttest.Contract) {
			t.Error("the reader capability wrote a capture of its provider")
		}
		if r.Status.Phase == v1alpha1.RunCompleted {
			rc, _, err := e.pub.Open(context.Background(), e.ref(r))
			if err != nil {
				t.Fatal(err)
			}
			archive, _ := io.ReadAll(rc)
			rc.Close()
			if _, err := os.Stat(filepath.Join(unpackFake(t, archive), collector.RegisteredRecordFile)); !os.IsNotExist(err) {
				t.Fatal("a reader-only installation published a provider record")
			}
		}
	}
	if slices.ContainsFunc(rec.lists, func(l string) bool { return strings.HasPrefix(l, postureGVK.Kind) }) {
		t.Fatalf("the reader capability read its provider's source: %v", rec.lists)
	}

	// The runtime registration takes the in-tree path and writes the
	// package; the reader-only installation reads it.
	runtime := intreetest.ContainerRegistry(t)
	w := newInTreeEnv(t, runtime, inTreeOptions{})
	r, dir := w.published(w.started())
	if dir == "" {
		t.Fatalf("the runtime registration did not publish: %s %+v", r.Status.Phase, r.Status.Conditions)
	}
	want, err := s3store.ValidatePackageWith(dir, runtime)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s3store.ValidatePackageWith(dir, reader)
	if err != nil {
		t.Fatalf("the reader capability does not validate the run's package: %v", err)
	}
	if got.Evidence != want.Evidence || got.Outcomes != want.Outcomes {
		t.Fatalf("validated %+v %+v, runtime %+v %+v", got.Evidence, got.Outcomes, want.Evidence, want.Outcomes)
	}
	replayed(t, dir, reader)
	ctx := context.Background()
	pl := policy.Policy{{Rule: extensions.Rule{ID: "posture-rule"}, Checks: []extensions.Check{{ID: "posture"}}}}
	results := map[string]policy.PVPResult{}
	for via, readers := range map[string]*provider.Registry{"runtime": runtime, "reader": reader} {
		d := &c2p.Provider{Readers: readers}
		if err := d.Configure(ctx, map[string]string{"capture": filepath.Join(dir, collector.CaptureFile)}); err != nil {
			t.Fatalf("%s conversion: %v", via, err)
		}
		if results[via], err = d.GetResults(ctx, pl); err != nil {
			t.Fatalf("%s conversion: %v", via, err)
		}
	}
	if a, b := mustMarshal(t, results["reader"]), mustMarshal(t, results["runtime"]); a != b {
		t.Fatalf("conversion differs: %+v, runtime %+v", results["reader"], results["runtime"])
	}
	// The run reads its own capture back with the runtime registration
	// only: the reader capability does not stand in for it.
	if err := (external.InTreeRecord{Provider: inTreeRecordOf(t, dir).Provider, Checks: inTreeRecordOf(t, dir).Checks}).CheckInstalled(reader); err == nil {
		t.Fatal("the in-tree run accepts a reader-only provider as installed")
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// trivyReaderRegistry is the production registry, the installation of
// release R (owner decision B, task 3.14): Trivy as a package reader only,
// beside the runtime-registered Kyverno provider.
func trivyReaderRegistry(t *testing.T) *provider.Registry {
	t.Helper()
	r := installed.Registry()
	if _, serr := r.Readers().Lookup(trivy.Contract); serr != nil {
		t.Fatalf("the production registry does not install the Trivy reader: %v", serr)
	}
	return r
}

// Spec scenario "Only the Trivy package reader is installed", with the
// production registry (task 3.14): a binding that selects Trivy content does not resolve, the
// provider is unknown, and no readiness, watch, bundle compatibility or
// run exists for it. With the runtime registration the same binding
// resolves (TestTrivyBindingReportsProviderReadinessSeparately).
func TestOnlyTheTrivyReaderIsInstalled(t *testing.T) {
	reg := trivyReaderRegistry(t)
	ref := v1alpha1.BundleReference{Name: "trivy-checks", Digest: "sha256:" + strings.Repeat("4", 64)}
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "scan", UID: "uid-scan", Generation: 1},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: "coverage"}}}}
	resolved := func(reg *provider.Registry) (metav1.Condition, metav1.Condition) {
		e := newEnv(t, nsObj("team", "t", "x"), p.DeepCopy(), bindingObj("scan", "scan", v1alpha1.ModeAudit, nil))
		e.r.Content = trivySource{ref}
		e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: reg}
		e.r.Capabilities = providersOver(t, newClusterAPIs(reportsAPI(), vulnerabilityReportsAPI()), reg.Descriptors()...)
		e.engine = false
		e.reconcile("scan")
		b := e.binding("scan")
		return cond(b, v1alpha1.ConditionResolved), cond(b, v1alpha1.ConditionProviderReady)
	}
	if c, pr := resolved(reg); c.Status == metav1.ConditionTrue || c.Reason != v1alpha1.ReasonContentUnavailable ||
		!strings.Contains(c.Message, trivy.Contract+" is not installed") || pr.Status == metav1.ConditionTrue {
		t.Fatalf("a reader-only Trivy binding: Resolved %+v, ProviderReady %+v, want the provider unknown", c, pr)
	}
	if c, pr := resolved(trivyRegistry(t)); c.Status != metav1.ConditionTrue || pr.Status != metav1.ConditionTrue {
		t.Fatalf("the runtime registration: Resolved %+v, ProviderReady %+v", c, pr)
	}

	sel := external.CatalogOptions{BuiltIn: reg, External: true}
	catalog, err := external.NewCatalog(sel)
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := catalog.Resolve(trivy.Contract); serr == nil || serr.Reason != provider.ReasonUnknownProvider {
		t.Errorf("catalog: %v, want %s", serr, provider.ReasonUnknownProvider)
	}
	caps := providersOver(t, newClusterAPIs(reportsAPI(), vulnerabilityReportsAPI()), reg.Descriptors()...)
	if slices.Contains(caps.Contracts(), trivy.Contract) {
		t.Errorf("readiness is checked for %s", trivy.Contract)
	}
	for _, w := range providerWatches(reg.Descriptors(), func(string) EngineAvailable { return nil }) {
		if strings.Contains(w.name, trivy.Name) || w.gvk.Group == "aquasecurity.github.io" {
			t.Errorf("watch %s %v for the reader", w.name, w.gvk)
		}
	}
	compat := bundlecontent.Compatibility{Controller: "0.6.0", Providers: reg.Contracts()}
	d := bundle.Descriptor{Compatibility: bundle.Compatibility{Provider: trivy.Contract, Konstapel: "0.1.0"}, Scope: bundle.Scope{Workloads: []string{"Pod"}, OS: []string{"linux"}}}
	if compat.Check(&d).Compatible {
		t.Errorf("bundle compatibility accepts %s content", trivy.Contract)
	}
	if got := reg.ReportingContracts(); len(got) != 0 {
		t.Errorf("the in-tree run writes %v", got)
	}
	if got := reg.Readers().Contracts(); !slices.Equal(got, []string{kyverno.Contract, trivy.Contract}) {
		t.Errorf("reader contracts %v", got)
	}
}
