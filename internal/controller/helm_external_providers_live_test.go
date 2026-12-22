//go:build live

package controller

// Installed external provider acceptance (add-external-assessment-providers
// 6.2.1 and 6.2.2): the Helm-installed controller, running the image built from this
// checkout (or, in release acceptance, the published image), consumes the
// reporting and scan protocols of the example reporting provider's
// Helm-installed reference chart (scan.enabled=true). Nothing runs in-process: the test only creates the
// administrator's and operator's objects and reads results.
//   - setup: a reporting-only bundle of the provider's contract
//     (example-reporting/v1), signed with a per-run key held in memory, in a
//     disposable TLS registry on the kind network; the runtime chart with
//     the documented OCI bundle and external provider values; the reference
//     chart with the controller's client identity authorized; an
//     AssessmentProvider registering its worker and evaluator, probed Ready
//     by the installed controller;
//   - request -> capture -> evaluation -> OSCAL export -> authorized
//     download: a scheduled run of a binding over two namespaces' Deployments
//     collects at the worker over mutual TLS, is evaluated at the evaluator
//     (team-a's Deployment carries the required label, team-b's does not),
//     exported with C2P and published to a test-owned S3 service; the
//     provider's result is acknowledged; the installed download server
//     serves the package to a platform operator and refuses a
//     ServiceAccount without the role; the package validates offline
//     (schema-valid OSCAL assessment results, the registered capture and
//     provider record) and replays its stored evaluation without source
//     access;
//   - failover: a run after the controller leader is lost, and after the
//     provider's worker pod is replaced, completes the same way; with the
//     evaluator gone a run ends Failed and publishes nothing; with the
//     worker gone a run is never a pass (a published Diagnostic, or a
//     selection refused once the installed probe sees the worker gone), and
//     after the worker returns a run completes again.
//   - SelfService on the registered check: InvalidConfiguration naming it,
//     the profile kept as written, new runs refused before provider contact,
//     earlier packages unchanged, and Forbidden resolving it again
//     (helm_external_exceptions_live_test.go, owner decision 2026-12-11).
//   - scans through disposable Jobs, including binding-only authorization
//     (no dispatch gate), leader loss, a replaced worker, a Job deleted
//     outside the provider and the removed --experimental-scan-dispatch
//     flag on upgrade: helm_external_scans_live_test.go (6.2.2, 4.3.a).
// No private key is written to the evidence. Run through scripts/targeting-live.sh
// (acceptance group "external-providers").

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

const (
	hxNS = "konstapel-system"
	// hxRefNS is the reference chart's namespace; its default
	// hostNamespaces admit the controller's namespace.
	hxRefNS = "hx-reference-provider"
	// hxClientSecret is the documented client certificate Secret
	// (docs/examples/charts/external-providers.yaml).
	hxClientSecret = "konstapel-external-provider-client-tls"
	hxTrust        = "hx-reference-provider-ca"
	hxRegistration = "hx-reference"
	hxBundle       = "example-reporting-checks"
	// hxCheck names the label the reference evaluator requires.
	hxCheck   = "workload-owner"
	hxBuilder = "https://ci.example.test/konstapel/external-provider-acceptance@refs/heads/main"
)

func TestLiveHelmExternalProviders(t *testing.T) {
	image, repo, imageDigest := liveImage(t)
	refImage := os.Getenv("KONSTAPEL_LIVE_REFERENCE_PROVIDER_IMAGE")
	m := refImagePattern.FindStringSubmatch(refImage)
	if m == nil {
		t.Fatalf("KONSTAPEL_LIVE_REFERENCE_PROVIDER_IMAGE=%q must be <repository>@sha256:<digest> (scripts/acceptance.sh loads it)", refImage)
	}
	refRepository, release := m[1], m[2]
	workload := os.Getenv("KONSTAPEL_WORKLOAD_IMAGE")
	if workload == "" {
		t.Fatal("KONSTAPEL_WORKLOAD_IMAGE is required")
	}
	l := newLive(t)
	// The reporting and scan steps together outlast newLive's 20 minutes
	// on a loaded host (about 8 minutes in CI); 30 stays inside the
	// group's 40-minute budget with its setup.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	t.Cleanup(cancel)
	l.ctx = ctx

	// 1. The reporting-only content: built from this checkout, signed and
	// attested with a per-run key that exists only in memory.
	reg := startOBRegistry(t, l)
	a, err := bundletest.Reporting("../..", bundletest.ReportingOptions{Name: hxBundle, Contract: "example-reporting/v1",
		APIVersion: "reporting.example.test/v1", Kind: "RequiredLabel", Checks: []bundletest.ReportingCheck{{Name: hxCheck}}, V2: true})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	source := func(host string) bundle.BundleSource {
		return bundle.BundleSource{Name: hxBundle, Repository: host + "/org/reporting/" + hxBundle,
			CredentialSecret: &bundle.ObjectRef{Name: obCredSecret},
			CA:               &bundle.ObjectRef{Kind: bundle.KindConfigMap, Name: obCAConfig},
			Publisher: bundle.Publisher{Type: bundle.SignerPublicKey, PublicKey: &bundle.ObjectRef{Kind: bundle.KindSecret, Name: obKeySecret, Key: "cosign.pub"},
				KeyFingerprint: signer.Fingerprint, Provenance: bundle.ProvenanceRule{SourceRepository: a.Descriptor.Source.Repository, Builder: hxBuilder}}}
	}
	res, err := signer.Result(a, source(reg.host).Repository, hxBuilder, a.Descriptor.Source.Revision)
	if err != nil {
		t.Fatal(err)
	}
	bhPush(t, l, reg, source(reg.host), res)
	l.record("reporting content published", map[string]any{"bundle": hxBundle, "digest": a.ManifestDigest, "contract": "example-reporting/v1", "proofs": len(res.Proofs)})

	// 2. PKI for the provider deployment and the controller's client
	// identity: one throwaway CA, keys in memory and in Secrets only.
	workerDNS, evaluatorDNS := refWorker+"."+hxRefNS+".svc", refEvaluator+"."+hxRefNS+".svc"
	ca := newRefCA(t, "installed external provider live CA")
	hostLeaf := ca.issue(t, refHost, x509.ExtKeyUsageClientAuth)

	// The operator's and administrator's objects in the controller
	// namespace, created before the chart as documented.
	if err := l.c.Create(l.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: hxNS}}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	operatorObjects := []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: obCAConfig}, Data: map[string]string{"ca.crt": string(reg.caPEM)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: obCredSecret}, Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{corev1.DockerConfigJsonKey: obDockerConfig(reg.inCluster(), "reader-a", reg.users["reader-a"])}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: obKeySecret}, Data: map[string][]byte{"cosign.pub": signer.PublicKey}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: obSourcesCM}, Data: map[string]string{"sources.yaml": obSourcesYAML(t, source(reg.inCluster()))}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: hxClientSecret}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": hostLeaf.cert, "tls.key": hostLeaf.key}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: hxTrust}, Data: map[string]string{"ca.crt": string(ca.pem)}},
	}
	for _, o := range operatorObjects {
		l.obApply(o)
	}
	t.Cleanup(func() {
		for _, o := range operatorObjects {
			_ = l.c.Delete(context.Background(), o)
		}
	})

	// 3. The reference chart, its controller's client identity authorized.
	// Its Secrets carry the serving certificates and the CA that verifies
	// the host.
	if err := l.c.Create(l.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: hxRefNS}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = l.c.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: hxRefNS}})
	})
	for name, leaf := range map[string]refLeaf{refWorker + "-tls": ca.issue(t, workerDNS, x509.ExtKeyUsageServerAuth),
		refEvaluator + "-tls": ca.issue(t, evaluatorDNS, x509.ExtKeyUsageServerAuth)} {
		if err := l.c.Create(l.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: hxRefNS, Name: name}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": leaf.cert, "tls.key": leaf.key, "ca.crt": ca.pem}}); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := l.helm("install", refRelease, "../../examples/external-provider/reporting/chart", "--namespace", hxRefNS,
		"--set", "image.repository="+refRepository, "--set", "image.digest="+release, "--set", "image.pullPolicy=Never",
		"--set", "worker.authorizedHosts[0]="+refHost, "--set", "evaluator.authorizedHosts[0]="+refHost, "--set", "scan.enabled=true",
		"--wait", "--timeout", "5m"); err != nil {
		t.Fatalf("install the reference chart: %v\n%s\n%s", err, out, l.podDiagnostics(hxRefNS))
	}
	t.Cleanup(func() { _, _ = l.helm("uninstall", refRelease, "--namespace", hxRefNS, "--wait", "--timeout", "2m") })

	// 4. The runtime chart with the documented bundle and external provider
	// values: two replicas of the packaged image.
	caPEM := l.installCharts(hxNS, repo, imageDigest, "-f", "../../docs/examples/charts/oci-bundles.yaml", "-f", "../../docs/examples/charts/external-providers.yaml")
	pods := l.readyPods(hxNS, "controller", 2)
	for _, p := range pods {
		c := p.Spec.Containers[0]
		if c.Image != image || !slices.Contains(c.Args, "--external-provider-client-cert-dir=/etc/konstapel/external-provider-client-tls") {
			t.Fatalf("pod %s does not run the packaged controller with the external provider client: %s %v", p.Name, c.Image, c.Args)
		}
	}
	l.record("installed", map[string]any{"controller": image, "provider": refImage, "replicas": len(pods)})

	// 5. The administrator's registration of both endpoints (Collect, Scan
	// and Evaluate allowed), probed by the installed controller.
	trust := v1alpha1.CATrust{ControllerNamespaceReference: v1alpha1.ControllerNamespaceReference{Name: hxTrust}, Key: "ca.crt"}
	ap := &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: hxRegistration}, Spec: v1alpha1.AssessmentProviderSpec{
		Provider: v1alpha1.ExpectedProvider{Name: "example-reporting", ReleaseDigest: release},
		Endpoint: &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: hxRefNS, Name: refWorker, Port: 8443},
			ServerName: workerDNS, ServerTrust: trust},
		EvaluatorEndpoint: &v1alpha1.ProviderEndpoint{Service: v1alpha1.ProviderServiceReference{Namespace: hxRefNS, Name: refEvaluator, Port: 8443},
			ServerName: evaluatorDNS, ServerTrust: trust},
		Compatibility: v1alpha1.ProviderCompatibility{Protocol: v1alpha1.ProviderProtocolV1, ContractVersion: 1, EvaluatorVersion: 1, PayloadVersion: 1},
		Capabilities: []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityScan,
			v1alpha1.ProviderCapabilityEvaluate},
		NewRequests: v1alpha1.ProviderNewRequestsEnabled,
	}}
	l.createWhenServed(ap)
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), ap) })
	l.hxRegistrationReady("registration probed Ready by the installed controller", release)

	// 6. The workloads: one Deployment in each bound namespace; team-a's
	// carries the label the check requires.
	for _, ns := range []string{"hx-team-a", "hx-team-b"} {
		if err := l.c.Create(l.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: map[string]string{"hx-runs": "bound"}}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = l.c.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
		})
		var labels map[string]string
		if ns == "hx-team-a" {
			labels = map[string]string{hxCheck: "team-a"}
		}
		zero := int32(0)
		d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "web", Labels: labels}, Spec: appsv1.DeploymentSpec{Replicas: &zero,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: workload}}}}}}
		if err := l.c.Create(l.ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// 7. The profile of the verified reporting content and a binding whose
	// first scheduled run collects through the registration.
	_, ed, _ := l.chartDestination(t, hxNS, "hx")
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "hx-reporting"}, Spec: v1alpha1.ComplianceProfileSpec{
		Bundle: v1alpha1.BundleReference{Name: hxBundle, Digest: a.ManifestDigest}, Baseline: reportingBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: hxCheck}}}}
	b := &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: "hx-runs"}, Spec: v1alpha1.ComplianceBindingSpec{
		ProfileRef: v1alpha1.ProfileReference{Name: p.Name}, Mode: v1alpha1.ModeAudit,
		NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"hx-runs": "bound"}}}}
	l.createWhenServed(p)
	l.createWhenServed(b)
	t.Cleanup(func() {
		l.dropRuns(b.Name)
		_ = l.c.Delete(context.Background(), b)
		_ = l.c.Delete(context.Background(), p)
	})
	l.waitProfile(p.Name, "Resolved", "")
	// Assessment is configured once the binding has resolved its two
	// namespaces through the registered contract, as an operator would: a
	// run frozen before that has no current scope.
	l.eventually("binding resolved over both namespaces", func() (bool, string) {
		got := l.binding(b.Name)
		c := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionResolved)
		return got.Status.ObservedGeneration == got.Generation && c != nil && c.Status == metav1.ConditionTrue && c.ObservedGeneration == got.Generation &&
			got.Status.TargetCount != nil && *got.Status.TargetCount == 2, toJSON(got.Status)
	})
	got := l.binding(b.Name)
	l.record("binding resolved", map[string]any{"binding": b.Name, "conditions": got.Status.Conditions})
	got.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "1m",
		DestinationRef: &v1alpha1.DestinationReference{Name: ed.Name, UID: string(ed.UID)}}
	if err := l.c.Update(l.ctx, got); err != nil {
		t.Fatal(err)
	}

	operator, _ := l.downloadOperator(hxNS, "hx-operator")
	nobody := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: hxNS, Name: "hx-nobody"}}
	if err := l.c.Create(l.ctx, nobody); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), nobody) })
	dl := hxDownloader{l: l, caPEM: caPEM, operator: operator, nobody: nobody.Name}

	first := l.hxFinished(b.Name, "")
	retained := dl.assessment("scheduled run", first)

	// The binding's current status comes from that run (task 6.1): Usable
	// with the run's own counts, then Expired once a smaller maxEvidenceAge
	// puts the oldest observation out of age, with no further run. This
	// runs before the leader is lost: the successor cannot prove observation
	// continuity for a run it did not start.
	l.hxCurrentStatus(b.Name, first)

	// 8. Failover: the controller leader is lost between runs; the
	// successor probes the registration and the next run completes.
	leader := l.leaderPod(hxNS, "")
	l.forceDelete(hxNS, leader)
	successor := l.leaderPod(hxNS, leader)
	l.hxRegistrationReady("registration Ready under the new leader", release)
	dl.assessment("after controller leader loss", l.hxFinished(b.Name, l.manualRun(b.Name, "hx-after-leader-loss")))
	l.record("controller leader failover", map[string]any{"lost": leader, "successor": successor})

	// The provider's worker pod is replaced: in-memory staging is gone and
	// the controller reaches the replacement through the Service.
	workers := l.podsReady(hxRefNS, "worker")
	for _, w := range workers {
		if err := l.c.Delete(l.ctx, &w); err != nil {
			t.Fatal(err)
		}
	}
	l.eventually("the replacement worker ready", func() (bool, string) {
		now := l.podsReady(hxRefNS, "worker")
		return len(now) == 1 && now[0].UID != workers[0].UID, l.podDiagnostics(hxRefNS)
	})
	l.hxRegistrationReady("registration Ready after the worker replacement", release)
	dl.assessment("after the worker pod replacement", l.hxFinished(b.Name, l.manualRun(b.Name, "hx-after-worker-replacement")))

	// The evaluator gone: whether the run reaches its capture first or the
	// probe sees the evaluator gone first, it ends Failed and publishes
	// nothing; never a pass.
	l.scaleDeployment(hxRefNS, refEvaluator, 0)
	r := l.hxFinished(b.Name, l.manualRun(b.Name, "hx-evaluator-gone"))
	l.hxFailed("evaluator gone", r, map[string]string{v1alpha1.ConditionPublished: ReasonEvaluationUnavailable, v1alpha1.ConditionScoped: ReasonProviderUnavailable})
	l.scaleDeployment(hxRefNS, refEvaluator, 1)
	l.hxRegistrationReady("registration Ready after the evaluator returned", release)

	// The worker gone: a run started before the probe notices is a
	// published Diagnostic without a capture; once the installed probe
	// reports the worker unavailable, a run is refused at selection.
	l.scaleDeployment(hxRefNS, refWorker, 0)
	r = l.hxFinished(b.Name, l.manualRun(b.Name, "hx-worker-gone"))
	if r.Status.Phase == v1alpha1.RunCompleted {
		dl.diagnostic("worker gone", r)
	} else {
		l.hxFailed("worker gone", r, map[string]string{v1alpha1.ConditionScoped: ReasonProviderUnavailable})
	}
	l.eventually("the installed probe reports the worker unavailable", func() (bool, string) {
		got := &v1alpha1.AssessmentProvider{}
		_ = l.c.Get(l.ctx, client.ObjectKey{Name: hxRegistration}, got)
		return meta.IsStatusConditionFalse(got.Status.Conditions, v1alpha1.ProviderConditionAvailable), toJSON(got.Status)
	})
	r = l.hxFinished(b.Name, l.manualRun(b.Name, "hx-worker-unavailable"))
	l.hxFailed("worker reported unavailable", r, map[string]string{v1alpha1.ConditionScoped: ReasonProviderUnavailable})
	l.scaleDeployment(hxRefNS, refWorker, 1)
	l.hxRegistrationReady("registration Ready after the worker returned", release)
	dl.assessment("after the worker returned", l.hxFinished(b.Name, l.manualRun(b.Name, "hx-worker-returned")))

	// The first package is unchanged by everything since: it still
	// validates and replays its stored evaluation.
	rp, err := c2p.ReplayPackage(retained)
	if err != nil || rp.Status != c2p.Unavailable || rp.Stored.Outcomes.Pass != 1 || rp.Stored.Outcomes.Fail != 1 {
		t.Fatalf("the first package after the failovers: %+v %v", rp, err)
	}

	// 9-14. Scans (6.2.2) and the removed scan dispatch flag (4.3.a).
	l.hxScans(hxScanEnv{refImage: refImage, release: release, profile: p.Name, dest: ed, dl: dl})

	// 15. SelfService on the registered check is rejected and remediated
	// (owner decision 2026-12-11).
	l.hxRegisteredSelfService(p.Spec.Bundle, ed, dl, retained, b.Name)
}

// hxRegistrationReady waits until the installed controller reports the
// registration Ready for its generation with the reference release.
func (l *live) hxRegistrationReady(what, release string) {
	l.t.Helper()
	l.eventually(what, func() (bool, string) {
		got := &v1alpha1.AssessmentProvider{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: hxRegistration}, got); err != nil {
			return false, err.Error()
		}
		ready := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ProviderConditionReady)
		return got.Status.ObservedGeneration == got.Generation && ready != nil && ready.Status == metav1.ConditionTrue &&
			got.Status.Identity != nil && got.Status.Identity.ReleaseDigest == release, toJSON(got.Status)
	})
	l.record(what, map[string]any{"registration": hxRegistration, "release": release})
}

// hxCurrentStatus checks the current status of a binding whose basis run
// closed: Usable with the run's counts, then Expired without another run
// after maxEvidenceAge is reduced below the age of the oldest observation.
// It restores maxEvidenceAge, so later runs freeze the original limit.
func (l *live) hxCurrentStatus(binding string, run *v1alpha1.AssessmentRun) {
	l.t.Helper()
	sum := run.Status.Summary
	if sum == nil || sum.OldestEvaluation == nil {
		l.t.Fatalf("the basis run %s has no summary with an oldest evaluation: %s", run.Name, toJSON(run.Status))
	}
	runs := func() []string {
		var list v1alpha1.AssessmentRunList
		if err := l.c.List(l.ctx, &list); err != nil {
			l.t.Fatal(err)
		}
		var names []string
		for i := range list.Items {
			if list.Items[i].Spec.BindingRef.Name == binding {
				names = append(names, list.Items[i].Name)
			}
		}
		slices.Sort(names)
		return names
	}
	basis := func(state v1alpha1.CurrentBasisState) func() (bool, string) {
		return func() (bool, string) {
			cur := l.binding(binding).Status.Assessment
			if cur == nil || cur.Current == nil || cur.Current.Basis == nil {
				return false, "no current basis yet"
			}
			c := cur.Current
			if c.Basis.State != state || c.Basis.Run == nil || c.Basis.Run.Name != run.Name {
				return false, toJSON(c)
			}
			if state == v1alpha1.BasisUsable && (c.Evidence != sum.Evidence || c.Outcomes != sum.Outcomes) {
				return false, toJSON(c)
			}
			return true, ""
		}
	}
	before := runs()
	l.eventually("current status Usable with the basis run's counts", basis(v1alpha1.BasisUsable))
	l.record("current status Usable", map[string]any{"binding": binding, "run": run.Name, "evidence": sum.Evidence, "outcomes": sum.Outcomes})

	setAge := func(age v1alpha1.Duration) {
		l.eventually("maxEvidenceAge updated to "+string(age), func() (bool, string) {
			b := l.binding(binding)
			b.Spec.Assessment.MaxEvidenceAge = age
			if err := l.c.Update(l.ctx, b); err != nil {
				return false, err.Error()
			}
			return true, ""
		})
	}
	// The oldest observation was evaluated before the run closed, so one
	// second is already out of age. Expired is a distinct state, so the
	// wait cannot match the snapshot from before the update.
	setAge("1s")
	l.eventually("current status Expired after the maxEvidenceAge reduction", basis(v1alpha1.BasisExpired))
	got := l.binding(binding).Status.Assessment.Current
	if got.NextExpiry == nil || !got.NextExpiry.Time.Before(time.Now()) || got.Basis.Reason == "" {
		l.t.Fatalf("an Expired basis keeps its passed nextExpiry and a reason: %s", toJSON(got))
	}
	// No run is created for the expiry: the set is unchanged now and after
	// the controller had time to reconcile again.
	time.Sleep(15 * time.Second)
	if after := runs(); !slices.Equal(before, after) {
		l.t.Fatalf("runs of %s changed with the expiry: before %v, after %v", binding, before, after)
	}
	l.record("current status Expired without a run", map[string]any{"binding": binding, "run": run.Name, "current": toJSON(got)})
	setAge("2h")
}

// hxFinished waits for the named run (or the binding's first) to end:
// Failed, or Completed and published.
func (l *live) hxFinished(binding, name string) *v1alpha1.AssessmentRun {
	l.t.Helper()
	var out *v1alpha1.AssessmentRun
	l.eventually(fmt.Sprintf("run %q of %s finished", name, binding), func() (bool, string) {
		var runs v1alpha1.AssessmentRunList
		if err := l.c.List(l.ctx, &runs); err != nil {
			return false, err.Error()
		}
		for i := range runs.Items {
			r := &runs.Items[i]
			if r.Spec.BindingRef.Name != binding || name != "" && r.Name != name {
				continue
			}
			published := r.Status.Publication != nil && r.Status.Publication.PublishedAt != nil
			if r.Status.Phase == v1alpha1.RunFailed || r.Status.Phase == v1alpha1.RunCompleted && published {
				out = r
				return true, ""
			}
			return false, toJSON(r.Status)
		}
		return false, "no run yet: " + toJSON(l.binding(binding).Status.Assessment)
	})
	return out
}

// hxFailed checks a run ended Failed, unpublished, with one of the
// condition reasons in reasons (condition type -> reason).
func (l *live) hxFailed(step string, r *v1alpha1.AssessmentRun, reasons map[string]string) {
	l.t.Helper()
	var matched string
	for typ, reason := range reasons {
		if c := meta.FindStatusCondition(r.Status.Conditions, typ); c != nil && c.Reason == reason {
			matched = typ + "=" + reason
		}
	}
	if r.Status.Phase != v1alpha1.RunFailed || matched == "" || r.Status.Publication != nil && r.Status.Publication.PublishedAt != nil {
		l.t.Fatalf("%s: run %s %s, want Failed and unpublished with one of %v: %s", step, r.Name, r.Status.Phase, reasons, toJSON(r.Status))
	}
	l.record("run failed explicitly: "+step, map[string]any{"run": r.Name, "reason": matched})
}

// hxDownloader downloads packages from the installed download server.
type hxDownloader struct {
	l                *live
	caPEM            []byte
	operator, nobody string
}

// download fetches run's package as the operator, after checking that a
// ServiceAccount without the role is refused, and returns its extracted
// directory and validated descriptor.
func (d hxDownloader) download(step string, r *v1alpha1.AssessmentRun) (string, publication.Descriptor) {
	l, t := d.l, d.l.t
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(d.caPEM)
	hc := &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "konstapel-download.konstapel-system.svc"}}}
	url := "https://" + l.portForward(hxNS, "svc/konstapel-download", 443) + "/v1/assessmentruns/" + string(r.UID) + "/download"
	if code, body := fetch(t, hc, url, l.token(hxNS, d.nobody, downloadAudience)); code != http.StatusForbidden {
		t.Fatalf("%s: a ServiceAccount without the operator role downloaded: %d %s", step, code, body)
	}
	code, body := fetch(t, hc, url, l.token(hxNS, d.operator, downloadAudience))
	if code != http.StatusOK {
		t.Fatalf("%s: download as the operator: %d %s", step, code, body)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(body)); sum != r.Status.Publication.PackageSHA256 {
		t.Fatalf("%s: downloaded sha256 %s, receipt %s", step, sum, r.Status.Publication.PackageSHA256)
	}
	dir := t.TempDir()
	if err := publication.Extract(bytes.NewReader(body), dir); err != nil {
		t.Fatal(err)
	}
	desc, err := s3store.ValidatePackage(dir)
	if err != nil {
		t.Fatalf("%s: the downloaded package does not validate offline: %v", step, err)
	}
	return dir, desc
}

// assessment checks a run of the reference chart end to end and returns
// its downloaded package: Completed, evaluated (one pass, one fail), the
// provider's result acknowledged after the durable publish, and the
// package an Assessment with OSCAL assessment results, the registered
// capture and provider record, replaying its stored evaluation.
func (d hxDownloader) assessment(step string, r *v1alpha1.AssessmentRun) string {
	l, t := d.l, d.l.t
	t.Helper()
	s := r.Status.Summary
	pubc := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	if r.Status.Phase != v1alpha1.RunCompleted || s == nil || s.Export != "Assessment" || pubc == nil ||
		!strings.Contains(pubc.Message, "the provider's result is acknowledged") {
		t.Fatalf("%s: run %s %s, want a published, acknowledged Assessment: %s", step, r.Name, r.Status.Phase, toJSON(r.Status))
	}
	if s.Outcomes.Pass != 1 || s.Outcomes.Fail != 1 || s.Evidence.Expected != 2 || s.Evidence.Attributable != 2 || s.Evidence.Completeness != "Complete" {
		t.Errorf("%s: summary %s, want team-a passing and team-b failing, both attributable", step, toJSON(s))
	}
	dir, desc := d.download(step, r)
	if desc.PackageKind != publication.KindAssessment {
		t.Fatalf("%s: package kind %s", step, desc.PackageKind)
	}
	roles := map[publication.FileRole][]string{}
	for _, f := range desc.Files {
		roles[f.Role] = append(roles[f.Role], f.Path)
	}
	for _, want := range []string{collector.CaptureFile, collector.RegisteredRecordFile, collector.EvaluationFile} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("%s: the package has no %s: %v", step, want, err)
		}
	}
	if len(roles[publication.RoleAssessmentResults]) == 0 {
		t.Errorf("%s: the package has no OSCAL assessment results: %v", step, roles)
	}
	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Status != c2p.Unavailable || rp.Stored.Outcomes.Pass != 1 || rp.Stored.Outcomes.Fail != 1 {
		t.Fatalf("%s: replay without source access %+v: %v", step, rp, err)
	}
	l.record("installed run published, downloaded and replayed: "+step, map[string]any{"run": r.Name, "descriptor": desc.Digest(),
		"sha256": r.Status.Publication.PackageSHA256, "outcomes": s.Outcomes, "evidence": s.Evidence, "assessmentResults": roles[publication.RoleAssessmentResults],
		"replay": rp.Status, "published": pubc.Message})
	return dir
}

// diagnostic checks a run that closed without a capture: a published,
// downloadable Diagnostic (CollectionIncomplete) with no capture, nothing
// evaluated.
func (d hxDownloader) diagnostic(step string, r *v1alpha1.AssessmentRun) {
	l, t := d.l, d.l.t
	t.Helper()
	s := r.Status.Summary
	if s == nil || s.Export != "Diagnostic" || s.Evidence.Completeness != "Incomplete" || s.Outcomes.Pass != 0 {
		t.Fatalf("%s: run %s, want a published Diagnostic: %s", step, r.Name, toJSON(r.Status))
	}
	dir, desc := d.download(step, r)
	if desc.PackageKind != publication.KindDiagnostic || desc.Diagnostic == nil || desc.Diagnostic.Reason != ReasonCollectionIncomplete {
		t.Fatalf("%s: package %s %+v, want a CollectionIncomplete Diagnostic", step, desc.PackageKind, desc.Diagnostic)
	}
	if _, err := os.Stat(filepath.Join(dir, collector.CaptureFile)); err == nil {
		t.Errorf("%s: a package without a capture retains one", step)
	}
	l.record("installed run without a capture published as a diagnostic: "+step, map[string]any{"run": r.Name, "descriptor": desc.Digest(),
		"diagnostic": desc.Diagnostic.Reason, "evidence": s.Evidence})
}
