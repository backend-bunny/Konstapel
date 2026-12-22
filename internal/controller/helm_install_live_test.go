//go:build live

package controller

// Live Helm installation (add-helm-oci-distribution 3.1): both charts are
// installed with the pinned Helm, the runtime chart running the controller
// image built from this checkout (KONSTAPEL_LIVE_IMAGE, loaded into the
// disposable node by scripts/acceptance.sh). Nothing runs in-process:
//   - both replicas become ready with the hardened pod spec (non-root,
//     read-only root, no capabilities, bounded staging) and one holds the
//     Lease;
//   - a Deny binding is delivered and enforced by the installed controller;
//   - a scheduled run is collected, exported to OSCAL with C2P, and
//     published to a test-owned S3 service the pods reach on the kind
//     network, using only the chart's writable volumes.
// Run through scripts/targeting-live.sh (charts acceptance group).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

func TestLiveHelmInstall(t *testing.T) {
	image := os.Getenv("KONSTAPEL_LIVE_IMAGE")
	repo, digest, ok := strings.Cut(image, "@")
	if !ok {
		t.Fatalf("KONSTAPEL_LIVE_IMAGE=%q is not repository@digest (scripts/acceptance.sh builds and loads it for the charts group)", image)
	}
	l := newLive(t)
	const ns = "konstapel-system"
	if out, err := l.helm("install", "konstapel-crds", chartArchive(t, "konstapel-crds"), "--namespace", ns, "--create-namespace", "--wait"); err != nil {
		t.Fatalf("install CRD chart: %v\n%s", err, out)
	}
	// Helm does not wait for CRDs to be established, discovery can lag
	// behind Established, and a client caches the group's mapping on first
	// use: wait until a new client maps every chart kind, then use it.
	l.eventually("chart CRDs established and discoverable", func() (bool, string) {
		var list apiextensionsv1.CustomResourceDefinitionList
		if err := l.c.List(l.ctx, &list); err != nil {
			return false, err.Error()
		}
		fresh, err := client.New(l.cfg, client.Options{Scheme: l.c.Scheme()})
		if err != nil {
			return false, err.Error()
		}
		ready := 0
		for _, c := range list.Items {
			if c.Spec.Group != v1alpha1.GroupVersion.Group {
				continue
			}
			established := false
			for _, cond := range c.Status.Conditions {
				established = established || cond.Type == apiextensionsv1.Established && cond.Status == apiextensionsv1.ConditionTrue
			}
			if !established {
				return false, c.Name + " not established"
			}
			gk := schema.GroupKind{Group: c.Spec.Group, Kind: c.Spec.Names.Kind}
			if _, err := fresh.RESTMapper().RESTMapping(gk, v1alpha1.GroupVersion.Version); err != nil {
				return false, err.Error()
			}
			ready++
		}
		want, _ := filepath.Glob(filepath.Join(chartDir(t, "konstapel-crds"), "templates/*.yaml"))
		if ready != len(want) {
			return false, fmt.Sprintf("%d of %d established and discoverable", ready, len(want))
		}
		l.c = fresh
		return true, ""
	})
	// Operator-managed TLS: a test CA issues the download server's
	// certificate for its service name, without cert-manager.
	tlsSecret, caPEM := downloadTLSSecret(t, ns)
	if err := l.c.Create(l.ctx, tlsSecret); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(l.ctx, tlsSecret) })
	if out, err := l.helm(append([]string{"install", "konstapel", chartArchive(t, "konstapel"), "--namespace", ns, "--wait", "--timeout", "5m",
		"-f", "../../docs/examples/charts/operator-tls.yaml"}, imageValues(repo, digest)...)...); err != nil {
		t.Fatalf("install runtime chart: %v\n%s\n%s", err, out, l.podDiagnostics(ns))
	}
	t.Cleanup(func() {
		_, _ = l.helm("uninstall", "konstapel", "--namespace", ns, "--wait")
		_, _ = l.helm("uninstall", "konstapel-crds", "--namespace", ns)
	})

	// 1. Two ready replicas from the packaged image, hardened as rendered.
	var pods corev1.PodList
	l.eventually("two ready controller pods", func() (bool, string) {
		_ = l.c.List(l.ctx, &pods, client.InNamespace(ns), client.MatchingLabels{"app.kubernetes.io/component": "controller"})
		ready := 0
		for _, p := range pods.Items {
			for _, c := range p.Status.Conditions {
				if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
					ready++
				}
			}
		}
		return ready == 2, l.podDiagnostics(ns)
	})
	for _, p := range pods.Items {
		c := p.Spec.Containers[0]
		sc := c.SecurityContext
		if c.Image != image || p.Spec.SecurityContext.RunAsNonRoot == nil || !*p.Spec.SecurityContext.RunAsNonRoot ||
			sc == nil || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem || len(sc.Capabilities.Drop) != 1 {
			t.Fatalf("pod %s is not the hardened packaged runtime: %s", p.Name, toJSON(p.Spec))
		}
	}
	lease := &coordinationv1.Lease{}
	l.eventually("a replica holds the Lease", func() (bool, string) {
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: LeaderElectionID}, lease); err != nil || lease.Spec.HolderIdentity == nil {
			return false, fmt.Sprint(err)
		}
		for _, p := range pods.Items {
			if strings.HasPrefix(*lease.Spec.HolderIdentity, p.Name+"_") {
				return true, ""
			}
		}
		return false, *lease.Spec.HolderIdentity
	})
	l.record("installed", map[string]any{"image": image, "pods": len(pods.Items), "leader": *lease.Spec.HolderIdentity})

	// 2. The installed controller delivers and enforces a Deny binding.
	l.setNamespace("hi-prod", "hi-production")
	p := profileObj(t, "hi-baseline", pol)
	b := bindingObj("hi-deny", p.Name, v1alpha1.ModeDeny, map[string]v1alpha1.LabelValue{envLabel: "hi-production"})
	for _, o := range []client.Object{p, b} {
		o.SetUID("")
		// The API server's admission policies learn a new CRD kind
		// shortly after it is served and answer 503 until then.
		l.eventually("create "+o.GetName(), func() (bool, string) {
			err := l.c.Create(l.ctx, o)
			if apierrors.IsServiceUnavailable(err) {
				return false, err.Error()
			}
			if err != nil {
				t.Fatal(err)
			}
			return true, ""
		})
	}
	t.Cleanup(func() {
		_ = l.c.Delete(l.ctx, b)
		_ = l.c.Delete(l.ctx, p)
	})
	l.waitReady(b.Name, 1)
	l.eventually("installed controller enforces", func() (bool, string) { return l.denied("hi-prod") })
	l.record("delivered", map[string]any{"binding": b.Name, "policies": l.policiesFor(b.Name)})

	// 3. A scheduled run collects, exports with C2P, and publishes to S3
	// from inside the pod.
	pub := startS3(t, l)
	if out, err := exec.Command("docker", "network", "connect", "kind", l.s3Container).CombinedOutput(); err != nil {
		t.Fatalf("attach the S3 service to the kind network: %v %s", err, out)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "hi-s3"},
		Data: map[string][]byte{"accessKeyID": []byte(l.s3Access), "secretAccessKey": []byte(l.s3Secret)}}
	ed := &v1alpha1.EvidenceDestination{ObjectMeta: metav1.ObjectMeta{Name: "hi-dest"}, Spec: v1alpha1.EvidenceDestinationSpec{S3: v1alpha1.S3Location{
		Endpoint: "http://" + l.s3Container + ":9000", Bucket: pub.Dest.Bucket, Region: "us-east-1", Prefix: "konstapel-test/hi", DevelopmentFixture: true,
		CredentialSecret: &v1alpha1.S3CredentialSecret{ControllerNamespaceReference: v1alpha1.ControllerNamespaceReference{Name: secret.Name}}}}}
	for _, o := range []client.Object{secret, ed} {
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		var runs v1alpha1.AssessmentRunList
		_ = l.c.List(l.ctx, &runs)
		for i := range runs.Items {
			if r := &runs.Items[i]; r.Spec.BindingRef.Name == b.Name {
				r.Finalizers = nil
				_ = l.c.Update(l.ctx, r)
				_ = l.c.Delete(l.ctx, r)
			}
		}
		got := &v1alpha1.EvidenceDestination{}
		if l.c.Get(l.ctx, client.ObjectKeyFromObject(ed), got) == nil {
			got.Finalizers = nil
			_ = l.c.Update(l.ctx, got)
			_ = l.c.Delete(l.ctx, got)
		}
		_ = l.c.Delete(l.ctx, secret)
	})
	l.eventually("destination ready from inside the cluster", func() (bool, string) {
		got := &v1alpha1.EvidenceDestination{}
		_ = l.c.Get(l.ctx, client.ObjectKeyFromObject(ed), got)
		return meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionDestinationReady), toJSON(got.Status)
	})
	got := l.binding(b.Name)
	got.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "20s",
		DestinationRef: &v1alpha1.DestinationReference{Name: ed.Name, UID: string(ed.UID)}}
	if err := l.c.Update(l.ctx, got); err != nil {
		t.Fatal(err)
	}
	var run *v1alpha1.AssessmentRun
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		var runs v1alpha1.AssessmentRunList
		_ = l.c.List(l.ctx, &runs)
		for i := range runs.Items {
			if r := &runs.Items[i]; r.Spec.BindingRef.Name == b.Name && r.Status.Phase == v1alpha1.RunCompleted {
				run = r
			}
		}
		if run != nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if run == nil {
		t.Fatalf("no published run from the installed controller: %s\n%s", toJSON(l.binding(b.Name).Status.Assessment), l.podDiagnostics(ns))
	}
	if run.Status.Summary == nil || run.Status.Summary.Export != "Assessment" || run.Status.Publication == nil || run.Status.Publication.Phase != "Committed" ||
		run.Status.Destination == nil || run.Status.Destination.UID != string(ed.UID) {
		t.Fatalf("installed controller run: %s", toJSON(run.Status))
	}
	l.record("published", map[string]any{"run": run.Name, "export": run.Status.Summary.Export, "publication": run.Status.Publication.PublicationID})

	// 4. The installed download server serves the package over TLS trusted
	// only through the operator's CA, authorizing a platform operator.
	operator := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "hi-operator"}}
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "hi-operator"},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "konstapel-assessment-operator"},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Namespace: ns, Name: operator.Name}}}
	for _, o := range []client.Object{operator, crb} {
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = l.c.Delete(l.ctx, crb); _ = l.c.Delete(l.ctx, operator) })
	local := l.portForward(ns, "svc/konstapel-download", 443)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	hc := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "konstapel-download.konstapel-system.svc"}}}
	code, body := fetch(t, hc, "https://"+local+"/v1/assessmentruns/"+string(run.UID)+"/download", l.token(ns, operator.Name, downloadAudience))
	if code != http.StatusOK || len(body) == 0 {
		t.Fatalf("download through the installed server: %d %s", code, body)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(body)); sum != run.Status.Publication.PackageSHA256 {
		t.Fatalf("downloaded %d bytes with sha256 %s, receipt %s", len(body), sum, run.Status.Publication.PackageSHA256)
	}
	l.record("downloaded", map[string]any{"bytes": len(body), "sha256": run.Status.Publication.PackageSHA256, "tls": "operator Secret"})
	// 4a. The installed image's package keeps its contract after the
	// provider migration (add-assessment-provider-contract 5.1): it
	// validates offline (capture read through the provider boundary,
	// schema-valid OSCAL, policies re-rendered from the packaged content),
	// and its capture carries the frozen evaluation inputs. The installed
	// descriptor writes payload 3, and a capture that records a named
	// baseline is payload 4 only: the profile selects the vendored named
	// baseline (enable-independent-bundle-authoring 6.1), so the capture
	// is the Kyverno payload 4 envelope that records it.
	pkg := t.TempDir()
	if err := publication.Extract(bytes.NewReader(body), pkg); err != nil {
		t.Fatal(err)
	}
	if _, err := s3store.ValidatePackage(pkg); err != nil {
		t.Fatalf("the installed controller's package does not validate offline: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(pkg, "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(raw, installed.Registry())
	if err != nil {
		t.Fatalf("the installed controller's capture is unreadable: %v", err)
	}
	if doc.Header.Provider != collector.LegacyProvider || doc.Header.PayloadVersion != collector.CaptureV4Version {
		t.Fatalf("the installed controller wrote %s, want %s payload %d", doc.Header, collector.LegacyProvider, collector.CaptureV4Version)
	}
	frozen, err := doc.Frozen()
	if err != nil {
		t.Fatalf("the installed controller's payload 4 carries no frozen inputs: %v", err)
	}
	if !frozen.Capture.HasBaselines() {
		t.Fatal("the installed controller's payload 4 records no baseline")
	}
	l.record("package-contract", map[string]any{"validated": true, "captureVersion": doc.Header.PayloadVersion})

	// 4b. Rotating the operator's Secret to a new CA and leaf is served by
	// every download replica without a restart; an invalid rotation takes
	// them out of the Service while authorization stays enforced, and a
	// repair brings them back.
	before := l.downloadPods(ns)
	rotated, rotatedCA := downloadTLSData(t, ns, nil)
	l.setSecretData(tlsSecret, rotated)
	rotatedRoots := x509.NewCertPool()
	rotatedRoots.AppendCertsFromPEM(rotatedCA)
	podAddrs := map[string]string{}
	for name := range before {
		podAddrs[name] = l.portForward(ns, "pod/"+name, 8443)
	}
	l.eventually("every download replica serves the rotated CA's certificate", func() (bool, string) {
		for name, addr := range podAddrs {
			if _, err := servedSerial(addr, rotatedRoots); err != nil {
				return false, name + ": " + err.Error()
			}
			if _, err := servedSerial(addr, roots); err == nil {
				return false, name + " still serves the old CA's certificate"
			}
		}
		return true, ""
	})
	local = l.portForward(ns, "svc/konstapel-download", 443)
	hc = &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: rotatedRoots, ServerName: "konstapel-download.konstapel-system.svc"}}}
	if code, body = fetch(t, hc, "https://"+local+"/v1/assessmentruns/"+string(run.UID)+"/download", l.token(ns, operator.Name, downloadAudience)); code != http.StatusOK ||
		fmt.Sprintf("%x", sha256.Sum256(body)) != run.Status.Publication.PackageSHA256 {
		t.Fatalf("download after CA rotation: %d", code)
	}
	l.assertNoRestarts(ns, before)
	misnamed, _ := downloadTLSData(t, ns, []string{"elsewhere.example"})
	l.setSecretData(tlsSecret, misnamed)
	l.eventually("download replicas not ready with a misnamed certificate", func() (bool, string) {
		for name, ready := range l.downloadReadiness(ns) {
			if ready {
				return false, name + " still ready"
			}
		}
		return true, ""
	})
	for name, addr := range podAddrs {
		pc := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: rotatedRoots, ServerName: "konstapel-download.konstapel-system.svc"}}}
		if code, _ := fetch(t, pc, "https://"+addr+"/v1/assessmentruns/"+string(run.UID)+"/download", ""); code != http.StatusUnauthorized {
			t.Fatalf("%s served an unauthenticated download while not ready: %d", name, code)
		}
	}
	l.setSecretData(tlsSecret, rotated)
	l.eventually("download replicas ready after the repair", func() (bool, string) {
		for name, ready := range l.downloadReadiness(ns) {
			if !ready {
				return false, name + " not ready"
			}
		}
		return true, ""
	})
	l.assertNoRestarts(ns, before)
	l.record("tls-rotation", map[string]any{"replicas": len(before), "caRotated": true, "invalidNotReady": true, "restarts": 0})

	// 4c. Downloads do not depend on the controller that published: with
	// no controller running, each download replica serves the same packages
	// under current authorization, credentials and namespace identity.
	l.followerDownloads(ns, b, run, operator.Name, crb, rotatedRoots, ed, secret)

	// 5. Uninstalling keeps the operator's Secret: the chart never owned it.
	// It also keeps the binding and its delivered policies, which Kyverno
	// keeps enforcing with no controller installed (docs/charts.md,
	// "Uninstalling the runtime chart").
	delivered := l.policiesFor(b.Name)
	targets := l.binding(b.Name).Status.TargetCount
	if targets == nil {
		t.Fatalf("binding %s has no target count before the runtime uninstall", b.Name)
	}
	if out, err := l.helm("uninstall", "konstapel", "--namespace", ns, "--wait"); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, out)
	}
	if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(tlsSecret), &corev1.Secret{}); err != nil {
		t.Fatalf("operator TLS Secret removed by uninstall: %v", err)
	}
	if got := l.policiesFor(b.Name); len(delivered) == 0 || !slices.Equal(got, delivered) {
		t.Fatalf("runtime uninstall changed the delivered policies: %v, before %v", got, delivered)
	}
	if ok, msg := l.denied("hi-prod"); !ok {
		t.Fatalf("Kyverno stopped enforcing after the runtime uninstall: %s", msg)
	}
	l.record("runtime-uninstalled", map[string]any{"policiesKept": delivered, "enforcing": true, "operatorSecretKept": true})

	// 6. Default TLS mode: cert-manager (installed separately) issues the
	// download certificate from the chart's CA for the Service's names.
	if os.Getenv("KONSTAPEL_LIVE_CERT_MANAGER") != "true" {
		t.Log("cert-manager is not installed in this environment; the default TLS mode is covered by the charts acceptance group")
		return
	}
	if out, err := l.helm(append([]string{"install", "konstapel", chartArchive(t, "konstapel"), "--namespace", ns, "--wait", "--timeout", "5m"},
		imageValues(repo, digest)...)...); err != nil {
		t.Fatalf("install in cert-manager mode: %v\n%s\n%s", err, out, l.podDiagnostics(ns))
	}
	// The reinstalled runtime resumes from the retained objects: the
	// binding is ready again on the same delivered revisions.
	l.waitReady(b.Name, *targets)
	if got := l.policiesFor(b.Name); !slices.Equal(got, delivered) {
		t.Fatalf("reinstall rewrote the delivered policies: %v, before %v", got, delivered)
	}
	issued := &corev1.Secret{}
	l.eventually("download certificate issued", func() (bool, string) {
		err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: "konstapel-download-tls"}, issued)
		return err == nil && len(issued.Data["ca.crt"]) > 0 && len(issued.Data["tls.crt"]) > 0, fmt.Sprint(err)
	})
	block, _ := pem.Decode(issued.Data["tls.crt"])
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(leaf.DNSNames, "konstapel-download.konstapel-system.svc") {
		t.Fatalf("issued certificate names %v, not the Service", leaf.DNSNames)
	}
	issuedRoots := x509.NewCertPool()
	issuedRoots.AppendCertsFromPEM(issued.Data["ca.crt"])
	local = l.portForward(ns, "svc/konstapel-download", 443)
	hc = &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: issuedRoots, ServerName: "konstapel-download.konstapel-system.svc"}}}
	l.eventually("download through the cert-manager certificate", func() (bool, string) {
		code, body = fetch(t, hc, "https://"+local+"/v1/assessmentruns/"+string(run.UID)+"/download", l.token(ns, operator.Name, downloadAudience))
		return code == http.StatusOK && fmt.Sprintf("%x", sha256.Sum256(body)) == run.Status.Publication.PackageSHA256, fmt.Sprint(code)
	})
	l.record("cert-manager", map[string]any{"issuer": leaf.Issuer.CommonName, "dnsNames": leaf.DNSNames, "downloadSha256": run.Status.Publication.PackageSHA256})

	// 7. cert-manager renewal with a new chart CA: removing both Secrets
	// makes cert-manager reissue the CA and then the leaf. Every replica
	// serves the new leaf, trusted through the new ca.crt, without a restart.
	before = l.downloadPods(ns)
	podAddrs = map[string]string{}
	for name := range before {
		podAddrs[name] = l.portForward(ns, "pod/"+name, 8443)
	}
	oldSerial := leaf.SerialNumber.String()
	for _, name := range []string{"konstapel-ca", "konstapel-download-tls"} {
		if err := l.c.Delete(l.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}); err != nil {
			t.Fatal(err)
		}
	}
	var renewed *x509.Certificate
	renewedRoots := x509.NewCertPool()
	l.eventually("cert-manager reissued the CA and download certificate", func() (bool, string) {
		ca, s := &corev1.Secret{}, &corev1.Secret{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: "konstapel-ca"}, ca); err != nil {
			return false, err.Error()
		}
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: "konstapel-download-tls"}, s); err != nil {
			return false, err.Error()
		}
		b, _ := pem.Decode(s.Data["tls.crt"])
		if b == nil {
			return false, "no leaf yet"
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil || c.SerialNumber.String() == oldSerial {
			return false, "leaf not renewed"
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(ca.Data["tls.crt"])
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return false, "leaf not from the new CA: " + err.Error()
		}
		renewed = c
		renewedRoots = x509.NewCertPool()
		renewedRoots.AppendCertsFromPEM(s.Data["ca.crt"])
		return true, ""
	})
	l.eventually("every download replica serves the renewed certificate", func() (bool, string) {
		for name, addr := range podAddrs {
			serial, err := servedSerial(addr, renewedRoots)
			if err != nil || serial != renewed.SerialNumber.String() {
				return false, fmt.Sprintf("%s: %s %v", name, serial, err)
			}
		}
		return true, ""
	})
	local = l.portForward(ns, "svc/konstapel-download", 443)
	hc = &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: renewedRoots, ServerName: "konstapel-download.konstapel-system.svc"}}}
	if code, body = fetch(t, hc, "https://"+local+"/v1/assessmentruns/"+string(run.UID)+"/download", l.token(ns, operator.Name, downloadAudience)); code != http.StatusOK ||
		fmt.Sprintf("%x", sha256.Sum256(body)) != run.Status.Publication.PackageSHA256 {
		t.Fatalf("download after cert-manager renewal: %d", code)
	}
	l.assertNoRestarts(ns, before)
	l.record("cert-manager-renewal", map[string]any{"oldSerial": oldSerial, "newSerial": renewed.SerialNumber.String(), "replicas": len(before), "restarts": 0})

	// 8. The documented platform-issuer example: upgrading to a platform
	// CA ClusterIssuer reissues the download certificate from it, which
	// every replica serves in place.
	l.platformIssuer()
	if out, err := l.helm(append([]string{"upgrade", "konstapel", chartArchive(t, "konstapel"), "--namespace", ns, "--wait", "--timeout", "5m",
		"-f", "../../docs/examples/charts/platform-issuer.yaml"}, imageValues(repo, digest)...)...); err != nil {
		t.Fatalf("upgrade to the platform issuer: %v\n%s\n%s", err, out, l.podDiagnostics(ns))
	}
	before = l.downloadPods(ns)
	var platformLeaf *x509.Certificate
	platformRoots := x509.NewCertPool()
	l.eventually("download certificate reissued by the platform issuer", func() (bool, string) {
		s := &corev1.Secret{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: "konstapel-download-tls"}, s); err != nil {
			return false, err.Error()
		}
		b, _ := pem.Decode(s.Data["tls.crt"])
		if b == nil {
			return false, "no leaf"
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil || c.Issuer.CommonName != "konstapel platform test CA" {
			return false, fmt.Sprintf("issuer %v %v", c.Issuer.CommonName, err)
		}
		platformLeaf = c
		platformRoots = x509.NewCertPool()
		platformRoots.AppendCertsFromPEM(s.Data["ca.crt"])
		return true, ""
	})
	podAddrs = map[string]string{}
	for name := range before {
		podAddrs[name] = l.portForward(ns, "pod/"+name, 8443)
	}
	l.eventually("every download replica serves the platform certificate", func() (bool, string) {
		for name, addr := range podAddrs {
			serial, err := servedSerial(addr, platformRoots)
			if err != nil || serial != platformLeaf.SerialNumber.String() {
				return false, fmt.Sprintf("%s: %s %v", name, serial, err)
			}
		}
		return true, ""
	})
	for _, name := range []string{"konstapel-ca", "konstapel-selfsigned"} {
		if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: ns, Name: name}, issuerObj("Issuer")); !apierrors.IsNotFound(err) {
			t.Errorf("chart Issuer %s with a platform issuer: %v", name, err)
		}
	}
	local = l.portForward(ns, "svc/konstapel-download", 443)
	hc = &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: platformRoots, ServerName: "konstapel-download.konstapel-system.svc"}}}
	if code, body = fetch(t, hc, "https://"+local+"/v1/assessmentruns/"+string(run.UID)+"/download", l.token(ns, operator.Name, downloadAudience)); code != http.StatusOK ||
		fmt.Sprintf("%x", sha256.Sum256(body)) != run.Status.Publication.PackageSHA256 {
		t.Fatalf("download through the platform issuer's certificate: %d", code)
	}
	l.assertNoRestarts(ns, before)
	l.record("platform-issuer", map[string]any{"issuer": platformLeaf.Issuer.CommonName, "serial": platformLeaf.SerialNumber.String(), "restarts": 0})
}

func issuerObj(kind string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("cert-manager.io/v1")
	u.SetKind(kind)
	return u
}

// platformIssuer creates what a platform team would already have: a CA
// ClusterIssuer named platform-ca, backed by a cert-manager-issued root in
// the cert-manager namespace. It is removed when the test ends.
func (l *live) platformIssuer() {
	l.t.Helper()
	root := issuerObj("ClusterIssuer")
	root.SetName("platform-root")
	_ = unstructured.SetNestedMap(root.Object, map[string]any{}, "spec", "selfSigned")
	ca := issuerObj("Certificate")
	ca.SetNamespace("cert-manager")
	ca.SetName("platform-ca")
	_ = unstructured.SetNestedMap(ca.Object, map[string]any{
		"isCA": true, "commonName": "konstapel platform test CA", "secretName": "platform-ca",
		"privateKey": map[string]any{"algorithm": "ECDSA", "size": int64(256)},
		"issuerRef":  map[string]any{"name": "platform-root", "kind": "ClusterIssuer", "group": "cert-manager.io"},
	}, "spec")
	issuer := issuerObj("ClusterIssuer")
	issuer.SetName("platform-ca")
	_ = unstructured.SetNestedMap(issuer.Object, map[string]any{"secretName": "platform-ca"}, "spec", "ca")
	for _, o := range []*unstructured.Unstructured{root, ca, issuer} {
		if err := l.c.Create(l.ctx, o); err != nil {
			l.t.Fatal(err)
		}
	}
	l.t.Cleanup(func() {
		for _, o := range []client.Object{issuer, ca, root, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "platform-ca"}}} {
			_ = l.c.Delete(context.Background(), o)
		}
	})
	l.eventually("platform-ca ClusterIssuer ready", func() (bool, string) {
		u := issuerObj("ClusterIssuer")
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: "platform-ca"}, u); err != nil {
			return false, err.Error()
		}
		conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
		for _, c := range conds {
			m, _ := c.(map[string]any)
			if m["type"] == "Ready" && m["status"] == "True" {
				return true, ""
			}
		}
		return false, fmt.Sprint(conds)
	})
}

// downloadTLSSecret issues a test CA and a serving certificate for the
// download Service, as an operator would provide them.
func downloadTLSSecret(t *testing.T, ns string) (*corev1.Secret, []byte) {
	t.Helper()
	data, caPEM := downloadTLSData(t, ns, nil)
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "operator-download-tls"}, Type: corev1.SecretTypeTLS, Data: data}, caPEM
}

// downloadTLSData issues a fresh CA and a leaf for names (the download
// Service's names when nil), returning Secret data and the CA PEM.
func downloadTLSData(t *testing.T, ns string, names []string) (map[string][]byte, []byte) {
	t.Helper()
	if names == nil {
		names = []string{"konstapel-download", "konstapel-download." + ns, "konstapel-download." + ns + ".svc"}
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "konstapel live test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano() + 1), Subject: pkix.Name{CommonName: "konstapel-download"}, DNSNames: names,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return map[string][]byte{"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), "ca.crt": caPEM}, caPEM
}

// setSecretData replaces a Secret's data, retrying on conflict.
func (l *live) setSecretData(s *corev1.Secret, data map[string][]byte) {
	l.t.Helper()
	l.eventually("Secret "+s.Name+" updated", func() (bool, string) {
		cur := &corev1.Secret{}
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(s), cur); err != nil {
			return false, err.Error()
		}
		cur.Data = data
		err := l.c.Update(l.ctx, cur)
		return err == nil, fmt.Sprint(err)
	})
}

// downloadPods returns the download replicas' names and restart counts.
func (l *live) downloadPods(ns string) map[string]int32 {
	l.t.Helper()
	var pods corev1.PodList
	if err := l.c.List(l.ctx, &pods, client.InNamespace(ns), client.MatchingLabels{"app.kubernetes.io/component": "download"}); err != nil {
		l.t.Fatal(err)
	}
	out := map[string]int32{}
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil {
			continue
		}
		var n int32
		for _, c := range p.Status.ContainerStatuses {
			n += c.RestartCount
		}
		out[p.Name] = n
	}
	if len(out) == 0 {
		l.t.Fatal("no download pods")
	}
	return out
}

// downloadReadiness reports each download replica's Ready condition.
func (l *live) downloadReadiness(ns string) map[string]bool {
	var pods corev1.PodList
	_ = l.c.List(l.ctx, &pods, client.InNamespace(ns), client.MatchingLabels{"app.kubernetes.io/component": "download"})
	out := map[string]bool{}
	for _, p := range pods.Items {
		ready := false
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady {
				ready = c.Status == corev1.ConditionTrue
			}
		}
		out[p.Name] = ready
	}
	return out
}

// assertNoRestarts fails unless the same download pods run with the same
// restart counts: TLS changes are picked up in place.
func (l *live) assertNoRestarts(ns string, before map[string]int32) {
	l.t.Helper()
	if now := l.downloadPods(ns); !maps.Equal(now, before) {
		l.t.Fatalf("download pods changed or restarted: before %v, now %v", before, now)
	}
}

// servedSerial completes a TLS handshake trusting roots and returns the
// serving certificate's serial number.
func servedSerial(addr string, roots *x509.CertPool) (string, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: "konstapel-download.konstapel-system.svc"})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String(), nil
}

// portForward forwards a local port to target's port for the rest of the
// test and returns the local address.
func (l *live) portForward(ns, target string, port int) string {
	l.t.Helper()
	cmd := exec.CommandContext(l.ctx, "kubectl", "--kubeconfig", os.Getenv("KONSTAPEL_LIVE_KUBECONFIG"), "--context", os.Getenv("KONSTAPEL_LIVE_CONTEXT"),
		"-n", ns, "port-forward", target, fmt.Sprintf("0:%d", port))
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	buf := make([]byte, 256)
	n, _ := stdout.Read(buf)
	// "Forwarding from 127.0.0.1:41235 -> 8443"
	line := string(buf[:n])
	i, j := strings.Index(line, "127.0.0.1:"), strings.Index(line, " ->")
	if i < 0 || j < i {
		l.t.Fatalf("port-forward: %q", line)
	}
	return line[i:j]
}

// podDiagnostics summarizes the namespace's pods for a failure message.
func (l *live) podDiagnostics(ns string) string {
	var pods corev1.PodList
	_ = l.c.List(l.ctx, &pods, client.InNamespace(ns))
	var b strings.Builder
	for _, p := range pods.Items {
		fmt.Fprintf(&b, "%s %s", p.Name, p.Status.Phase)
		for _, s := range p.Status.ContainerStatuses {
			if s.State.Waiting != nil {
				fmt.Fprintf(&b, " waiting:%s %s", s.State.Waiting.Reason, s.State.Waiting.Message)
			}
			if s.LastTerminationState.Terminated != nil {
				fmt.Fprintf(&b, " lastExit:%d %s", s.LastTerminationState.Terminated.ExitCode, s.LastTerminationState.Terminated.Message)
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}
