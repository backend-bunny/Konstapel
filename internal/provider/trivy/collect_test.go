package trivy_test

// Task 3.2: the read-only collection adapter trivy.Collect, called through
// the host's provider.Collect over provider.ClientSources and the
// conformance recording client. The attribution it produces is checked
// against the 1.2 correlation rule (correlate) on the real retained
// reports, and its normalized provenance is checked against the 1.6
// verdict: nothing it records is scan provenance.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/conformance"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

var reportGVK = schema.GroupVersionKind{Group: "aquasecurity.github.io", Version: "v1alpha1", Kind: "VulnerabilityReport"}

// reportCluster serves reports (and any other objects) through the
// recording client, the most capable client available: whatever Collect
// does with it is recorded.
func reportCluster(t *testing.T, reports []object, others ...client.Object) *conformance.RecordingClient {
	t.Helper()
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(reportGVK, meta.RESTScopeNamespace)
	objs := slices.Clone(others)
	for _, r := range reports {
		u := &unstructured.Unstructured{Object: deepCopy(t, r)}
		u.SetGroupVersionKind(reportGVK)
		u.SetResourceVersion("")
		objs = append(objs, u)
	}
	return conformance.NewRecordingClient(fake.NewClientBuilder().WithRESTMapper(mapper).WithReturnManagedFields().WithObjects(objs...).Build())
}

func deepCopy(t *testing.T, o object) object {
	t.Helper()
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var out object
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// collectionOf is the frozen collection input of an inventory: the
// container inventory exactly as recorded and its workload subjects.
func collectionOf(t *testing.T, inv collector.ContainerInventory, scope provider.Scope) provider.ReportingCollection {
	t.Helper()
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	in := provider.ReportingCollection{Scope: scope, Containers: raw, MaxEvidenceAge: 2 * time.Hour}
	seen := map[string]bool{}
	for _, u := range inv.Uses {
		w := u.Workload
		if !seen[w.NamespaceUID+"/"+w.UID] {
			seen[w.NamespaceUID+"/"+w.UID] = true
			in.Subjects = append(in.Subjects, provider.ReportingSubject{UID: w.UID, NamespaceUID: w.NamespaceUID, Resource: w.Resource, Name: w.Name})
		}
	}
	return in
}

// hostCollect runs trivy.Collect the way the host's in-tree run does.
func hostCollect(ctx context.Context, c client.Reader, in provider.ReportingCollection, l provider.Limits) (trivy.Collection, []string, error) {
	return provider.Collect(ctx, c, trivy.Descriptor(), in.Scope, l, func(ctx context.Context, src provider.Sources) (trivy.Collection, []string, error) {
		return trivy.Collect(ctx, in, src)
	})
}

func mustCollect(t *testing.T, c client.Reader, in provider.ReportingCollection) (trivy.Collection, []string) {
	t.Helper()
	got, limits, err := hostCollect(context.Background(), c, in, provider.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return got, limits
}

// onlyReads requires the recorded requests to be exactly one list of
// VulnerabilityReports in each namespace given, and nothing else.
func onlyReads(t *testing.T, rec *conformance.RecordingClient, namespaces ...string) {
	t.Helper()
	if w := rec.Writes(); len(w) != 0 {
		t.Errorf("collection wrote: %v", w)
	}
	var want []conformance.Call
	for _, ns := range namespaces {
		want = append(want, conformance.Call{Verb: "list", Kind: "VulnerabilityReportList", Namespace: ns})
	}
	if got := rec.Calls(); !slices.Equal(got, want) {
		t.Errorf("requests %v, want %v", got, want)
	}
}

func freeze(t *testing.T, ps ...phase) collector.ContainerInventory {
	t.Helper()
	var workloads, host []collector.ListedObject
	for _, p := range ps {
		w, h := hostListing(p)
		workloads, host = append(workloads, w...), append(host, h...)
	}
	inv, err := collector.FreezeContainers(workloads, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func scopeOf(nss ...phase) provider.Scope {
	s := provider.Scope{Cluster: "fixture"}
	for _, p := range nss {
		s.Namespaces = append(s.Namespaces, provider.Namespace{Name: p.Namespace.Name, UID: p.Namespace.UID})
	}
	return s
}

func byContainer(t *testing.T, c trivy.Collection) map[string]trivy.UseAttribution {
	t.Helper()
	out := map[string]trivy.UseAttribution{}
	for _, u := range c.Uses {
		if _, dup := out[u.Container.Name]; dup {
			t.Fatalf("two uses of container %s", u.Container.Name)
		}
		out[u.Container.Name] = u
	}
	return out
}

func refNames(rs []trivy.ReportRef) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}

// ---- The task 1.1 rollout fixtures ----

const fixtureNamespaceUID = "ns-fixtures"

func rolloutPhase(t *testing.T) phase {
	t.Helper()
	var ws []workload
	readJSON(t, "workloads.json", &ws)
	p := phase{Workloads: ws}
	p.Namespace.Name, p.Namespace.UID = "fixtures", fixtureNamespaceUID
	return p
}

func rawReports(t *testing.T, name string) []object {
	t.Helper()
	var rs []object
	readJSON(t, name, &rs)
	return rs
}

// operatorWritten adds the managed-fields entry an API server records for
// the operator's write; the 1.1 capture does not retain managed fields.
func operatorWritten(t *testing.T, rs []object) []object {
	t.Helper()
	var out []object
	for _, r := range rs {
		r = deepCopy(t, r)
		m := r["metadata"].(object)
		m["managedFields"] = []any{object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "trivy-operator", "operation": "Update", "time": str(t, r, "report", "updateTimestamp"),
			"fieldsType": "FieldsV1", "fieldsV1": object{"f:metadata": object{}, "f:report": object{".": object{}}}}}
		out = append(out, r)
	}
	return out
}

// The retained reports of the rolled-out Deployment correlate one to one
// with the Pod's init and regular containers. The superseded ReplicaSet's
// reports are listed but never retained, the Deployment's and ReplicaSet's
// associations share the Pod's use, and the one list request is the only
// request: no write of any kind.
func TestCollectAttributesTheRetainedReports(t *testing.T) {
	p := rolloutPhase(t)
	inv := freeze(t, p)
	current := operatorWritten(t, rawReports(t, "vulnerabilityreports.json"))
	rec := reportCluster(t, append(slices.Clone(current), rawReports(t, "vulnerabilityreports-before-rollout.json")...))
	got, limits := mustCollect(t, rec, collectionOf(t, inv, scopeOf(p)))
	if len(limits) != 0 {
		t.Errorf("limitations %v", limits)
	}
	onlyReads(t, rec, "fixtures")
	uses := byContainer(t, got)
	if len(uses) != 3 {
		t.Fatalf("uses %+v, want init-wait, init-os and app", got.Uses)
	}
	findings := map[string]int{"init-wait": 0, "init-os": 29, "app": 49}
	for name, u := range uses {
		want := "replicaset-web-68cc6759ff-" + name
		if u.Status != trivy.Correlated || len(u.Reasons) != 0 || !slices.Equal(refNames(u.Reports), []string{want}) || len(u.Rejected) != 0 {
			t.Errorf("%s: %+v, want correlated with %s", name, u, want)
		}
		if u.Subject == nil || *u.Subject != (trivy.ScanSubject{Kind: "ReplicaSet", Name: "web-68cc6759ff", UID: "994d367f-e60f-44aa-91b0-c5b6312508c5"}) {
			t.Errorf("%s: scan subject %+v", name, u.Subject)
		}
		if u.PodUID == "" || u.Digest == "" {
			t.Errorf("%s: no Pod or digest: %+v", name, u)
		}
	}
	var names []string
	for _, r := range got.Reports {
		names = append(names, r.Name)
		if n := findings[r.Container]; len(r.Findings) != n || len(r.Problems) != 0 || r.Summary == nil {
			t.Errorf("%s: %d findings (want %d), problems %v", r.Name, len(r.Findings), n, r.Problems)
		}
		if !slices.IsSortedFunc(r.Findings, func(a, b trivy.Finding) int { return strings.Compare(a.VulnerabilityID, b.VulnerabilityID) }) {
			t.Errorf("%s: findings not in canonical order", r.Name)
		}
		if r.Provenance.WriterProblem != "" || r.Provenance.ProcessedAtProblem != "" || r.Provenance.ProcessedAt == "" {
			t.Errorf("%s: provenance %+v", r.Name, r.Provenance)
		}
	}
	if !slices.Equal(names, []string{"replicaset-web-68cc6759ff-app", "replicaset-web-68cc6759ff-init-os", "replicaset-web-68cc6759ff-init-wait"}) {
		t.Errorf("retained reports %v: the superseded revision's reports must not be retained", names)
	}
	// Every association of a use (the Pod, the Deployment) has the
	// attribution's UseKey.
	keys := map[string]bool{}
	for _, u := range got.Uses {
		keys[u.UseKey()] = true
	}
	for _, u := range inv.Uses {
		if u.Scope == collector.UseIncluded && !keys[u.UseKey()] {
			t.Errorf("use %s/%s of %s has no attribution", u.Workload.Name, u.Container.Name, u.Workload.Resource)
		}
	}
	if got.Namespaces[0] != (trivy.NamespaceRead{Name: "fixtures", UID: fixtureNamespaceUID}) {
		t.Errorf("namespaces %+v", got.Namespaces)
	}
}

// A superseded revision's reports never fill the gap of the current one,
// and a report the operator updated in place for another image is rejected
// by digest. A failed scan leaves no report (task 1.4): the use is missing.
func TestCollectNeverFillsAGapWithAnOldRevision(t *testing.T) {
	p := rolloutPhase(t)
	in := collectionOf(t, freeze(t, p), scopeOf(p))
	t.Run("superseded ReplicaSet", func(t *testing.T) {
		rec := reportCluster(t, rawReports(t, "vulnerabilityreports-before-rollout.json"))
		got, _ := mustCollect(t, rec, in)
		for name, u := range byContainer(t, got) {
			if u.Status != trivy.Missing || !slices.Equal(u.Reasons, []string{trivy.ReasonReportMissing}) || len(u.Reports)+len(u.Rejected) != 0 {
				t.Errorf("%s: %+v, want missing", name, u)
			}
		}
		if len(got.Reports) != 0 {
			t.Errorf("retained %d reports of another revision", len(got.Reports))
		}
		onlyReads(t, rec, "fixtures")
	})
	t.Run("old image under the same owner", func(t *testing.T) {
		rs := rawReports(t, "vulnerabilityreports.json")
		for _, r := range rs {
			if str(t, r, "metadata", "name") == "replicaset-web-68cc6759ff-app" {
				// The 3.17.0 index the Deployment ran before the rollout.
				r["report"].(object)["artifact"].(object)["digest"] = "sha256:8914eb54f968791faf6a8638949e480fef81e697984fba772b3976835194c6d4"
			}
		}
		got, _ := mustCollect(t, reportCluster(t, rs), in)
		app := byContainer(t, got)["app"]
		if app.Status != trivy.Rejected || !slices.Equal(app.Reasons, []string{trivy.ReasonReportDigestMismatch}) || len(app.Reports) != 0 ||
			len(app.Rejected) != 1 || app.Rejected[0].Reason != trivy.ReasonReportDigestMismatch {
			t.Errorf("app: %+v", app)
		}
	})
	t.Run("failed scan", func(t *testing.T) {
		var rs []object
		for _, r := range rawReports(t, "vulnerabilityreports.json") {
			if str(t, r, "metadata", "name") != "replicaset-web-68cc6759ff-init-os" {
				rs = append(rs, r)
			}
		}
		got, _ := mustCollect(t, reportCluster(t, rs), in)
		uses := byContainer(t, got)
		if u := uses["init-os"]; u.Status != trivy.Missing {
			t.Errorf("init-os without a report: %+v", u)
		}
		if u := uses["app"]; u.Status != trivy.Correlated {
			t.Errorf("app: %+v", u)
		}
	})
}

// ---- The task 1.2 correlation fixtures ----

// correlationReports are a scenario phase's retained reports as listed
// objects. The correlation capture drops the findings list, which the
// operator always writes; it is restored empty, because a report without
// it is malformed.
func correlationReports(t *testing.T, scenario, phaseName string) []object {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(correlationDir, scenario+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Phases []struct {
			Name    string
			Reports []object
		}
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	for _, p := range s.Phases {
		if p.Name == phaseName {
			for _, r := range p.Reports {
				body := r["report"].(object)
				if _, ok := body["vulnerabilities"]; ok {
					t.Fatalf("%s/%s: the capture retains findings now; drop the restoration", scenario, phaseName)
				}
				body["vulnerabilities"] = []any{}
			}
			return p.Reports
		}
	}
	t.Fatalf("%s has no phase %s", scenario, phaseName)
	return nil
}

// Collect reproduces the 1.2 verdict of every expected container of every
// correlation scenario, with the inventory of one phase and the reports of
// each phase of the same scenario: owner kinds, init and regular
// containers with one image, namespace recreation (owner UID mismatch),
// index and platform digests (pinned digest mismatch), and the mutable tag
// moved after the scan (report digest mismatch). A rejected report stays
// traceable.
func TestCollectFollowsTheCorrelationRule(t *testing.T) {
	statuses := map[string]trivy.AttributionStatus{}
	for _, scenario := range []string{"owners", "platform", "recreate", "retag"} {
		phases := loadScenario(t, scenario)
		for invName, ip := range phases {
			inv := freeze(t, ip)
			in := collectionOf(t, inv, scopeOf(ip))
			for repName, rp := range phases {
				rec := reportCluster(t, correlationReports(t, scenario, repName))
				got, limits := mustCollect(t, rec, in)
				onlyReads(t, rec, ip.Namespace.Name)
				if len(limits) != 0 {
					t.Errorf("%s %s/%s: limitations %v", scenario, invName, repName, limits)
				}
				byKey := map[string]trivy.UseAttribution{}
				for _, a := range got.Uses {
					byKey[a.UseKey()] = a
				}
				for _, u := range inv.Uses {
					if u.Workload.Resource != "/v1/pods" && !(u.Pod == nil && u.Workload.Resource == "batch/v1/cronjobs") {
						continue
					}
					pod := ""
					if u.Pod != nil {
						pod = u.Pod.Name
					}
					e := expected{Namespace: u.Workload.Namespace, NamespaceUID: u.Workload.NamespaceUID, Pod: pod, Subject: scanSubject(u),
						Container: u.Container.Name, Init: u.Container.Kind == collector.ContainerInit, Requested: u.Image.Requested, Runtime: u.Image.ImageID}
					v := correlate(e, rp.Reports)
					a, ok := byKey[u.UseKey()]
					if !ok {
						t.Errorf("%s %s/%s %s: no attribution", scenario, invName, repName, e)
						continue
					}
					statuses[string(a.Status)+"/"+v.Reason] = a.Status
					rejected := func(reason string) bool {
						return slices.ContainsFunc(a.Rejected, func(r trivy.RejectedReport) bool { return r.Name == v.Report && r.Reason == reason })
					}
					ok = false
					switch v.Reason {
					case resolved:
						ok = a.Status == trivy.Correlated && slices.Equal(refNames(a.Reports), []string{v.Report})
					case noReport:
						ok = a.Status == trivy.Missing && slices.Equal(a.Reasons, []string{trivy.ReasonReportMissing})
					case ownerUIDMismatch:
						ok = a.Status == trivy.Rejected && slices.Equal(a.Reasons, []string{trivy.ReasonOwnerUIDMismatch}) && rejected(trivy.ReasonOwnerUIDMismatch)
					case noRuntimeDigest, requestedDigestMismatch:
						ok = a.Status == trivy.Unresolved && slices.Equal(a.Reasons, []string{trivy.ReasonImageIdentityUnresolved}) &&
							(v.Report == "" || rejected(trivy.ReasonImageIdentityUnresolved)) && len(a.Reports) == 0
					case reportDigestMismatch:
						ok = a.Status == trivy.Rejected && slices.Equal(a.Reasons, []string{trivy.ReasonReportDigestMismatch}) && rejected(trivy.ReasonReportDigestMismatch)
					case ambiguousReports:
						ok = a.Status == trivy.Competing || a.Status == trivy.Correlated && len(a.Reports) > 1
					}
					if !ok {
						t.Errorf("%s inventory %s, reports %s, %s: 1.2 verdict %+v, collected %+v", scenario, invName, repName, e, v, a)
					}
				}
			}
		}
	}
	// The fixtures exercise every verdict but ambiguity, which the
	// synthetic competing-report test covers.
	for _, want := range []string{"Correlated/", "Missing/" + noReport, "Rejected/" + ownerUIDMismatch, "Unresolved/" + noRuntimeDigest,
		"Unresolved/" + requestedDigestMismatch, "Rejected/" + reportDigestMismatch} {
		if _, ok := statuses[want]; !ok {
			t.Errorf("no fixture case gives %s (cases %v)", want, statuses)
		}
	}
}

// ---- Synthetic cases ----

const (
	digestApp  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestInit = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	digestOld  = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// shopPhase is a Deployment web (ReplicaSet web-1, one Pod) with an init
// container and a regular container, in namespace name.
func shopPhase(name string, initImageID string) phase {
	p := phase{}
	p.Namespace.Name, p.Namespace.UID = name, "ns-"+name
	containers := []containerSpec{{Name: "app", Image: "registry.example/app@" + digestApp}}
	inits := []containerSpec{{Name: "init", Image: "registry.example/init:1"}}
	p.Workloads = []workload{
		{Kind: "Deployment", Name: "web", Namespace: name, UID: name + "-deploy", Containers: containers, InitContainers: inits},
		{Kind: "ReplicaSet", Name: "web-1", Namespace: name, UID: name + "-rs", Containers: containers, InitContainers: inits,
			OwnerReferences: []ownerRef{{Kind: "Deployment", Name: "web", UID: name + "-deploy", Controller: true}}},
		{Kind: "Pod", Name: "web-1-x", Namespace: name, UID: name + "-pod", Containers: containers, InitContainers: inits,
			OwnerReferences:       []ownerRef{{Kind: "ReplicaSet", Name: "web-1", UID: name + "-rs", Controller: true}},
			ContainerStatuses:     []containerStatus{{Name: "app", ImageID: "registry.example/app@" + digestApp}},
			InitContainerStatuses: []containerStatus{{Name: "init", ImageID: initImageID}}},
	}
	return p
}

type vuln struct{ ID, Pkg, Severity, Fixed string }

// vulnerabilityReport is a report as the operator writes it, owned by
// ReplicaSet web-1 of namespace ns.
func vulnerabilityReport(ns, name, container, digest string, fs ...vuln) object {
	vulns := []any{}
	for _, f := range fs {
		vulns = append(vulns, object{"vulnerabilityID": f.ID, "resource": f.Pkg, "installedVersion": "1", "fixedVersion": f.Fixed, "severity": f.Severity,
			"title": "ignored", "score": 7.5, "links": []any{}})
	}
	return object{
		"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
		"metadata": object{
			"name": name, "namespace": ns, "uid": "uid-" + name,
			"annotations": object{"trivy-operator.aquasecurity.github.io/report-ttl": "24h0m0s"},
			"labels": object{"app.kubernetes.io/managed-by": "trivy-operator", "resource-spec-hash": "abc", "trivy-operator.container.name": container,
				"trivy-operator.resource.kind": "ReplicaSet", "trivy-operator.resource.name": "web-1", "trivy-operator.resource.namespace": ns},
			"ownerReferences": []any{object{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "uid": ns + "-rs", "controller": true}},
			"managedFields": []any{object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "trivy-operator", "operation": "Update", "time": "2026-12-14T10:00:00Z", "fieldsType": "FieldsV1",
				"fieldsV1": object{"f:report": object{}}}},
		},
		"report": object{
			"updateTimestamp": "2026-12-14T10:00:00Z",
			"scanner":         object{"name": "Trivy", "vendor": "Aqua Security", "version": "0.76.1"},
			"registry":        object{"server": "registry.example"},
			"artifact":        object{"repository": "app", "tag": "1", "digest": digest},
			"os":              object{"family": "alpine", "name": "3.18.0"},
			"summary":         object{"criticalCount": 0, "highCount": len(fs), "mediumCount": 0, "lowCount": 0, "unknownCount": 0, "noneCount": 0},
			"vulnerabilities": vulns,
		},
	}
}

func set(o object, value any, path ...string) object {
	m := o
	for _, p := range path[:len(path)-1] {
		m = m[p].(object)
	}
	if value == nil {
		delete(m, path[len(path)-1])
	} else {
		m[path[len(path)-1]] = value
	}
	return o
}

func shopReports() []object {
	return []object{
		vulnerabilityReport("shop", "replicaset-web-1-app", "app", digestApp, vuln{"CVE-1", "openssl", "HIGH", ""}),
		vulnerabilityReport("shop", "replicaset-web-1-init", "init", digestInit),
	}
}

// Several reports that pass the correlation rule for one use are one
// piece of evidence only when their content is identical; otherwise the
// use is Competing and every report is kept, whatever their order.
func TestCollectCompetingReports(t *testing.T) {
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	inv := freeze(t, p)
	in := collectionOf(t, inv, scopeOf(p))
	high := vuln{"CVE-1", "openssl", "HIGH", ""}
	for name, c := range map[string]struct {
		second object
		want   trivy.AttributionStatus
	}{
		"identical":          {vulnerabilityReport("shop", "replicaset-web-1-app-copy", "app", digestApp, high), trivy.Correlated},
		"different findings": {vulnerabilityReport("shop", "replicaset-web-1-app-copy", "app", digestApp), trivy.Competing},
		"different processing time": {set(vulnerabilityReport("shop", "replicaset-web-1-app-copy", "app", digestApp, high),
			"2026-12-14T11:00:00Z", "report", "updateTimestamp"), trivy.Competing},
		"different scanner": {set(vulnerabilityReport("shop", "replicaset-web-1-app-copy", "app", digestApp, high),
			"0.0.0", "report", "scanner", "version"), trivy.Competing},
	} {
		t.Run(name, func(t *testing.T) {
			reports := append(shopReports(), c.second)
			got, _ := mustCollect(t, reportCluster(t, reports), in)
			app := byContainer(t, got)["app"]
			if app.Status != c.want || !slices.Equal(refNames(app.Reports), []string{"replicaset-web-1-app", "replicaset-web-1-app-copy"}) {
				t.Fatalf("app: %+v, want %s with both reports", app, c.want)
			}
			if c.want == trivy.Competing && !slices.Equal(app.Reasons, []string{trivy.ReasonCompetingReports}) {
				t.Errorf("reasons %v", app.Reasons)
			}
			// A function of the set: any listing order gives the same
			// attribution.
			var normalized []trivy.Report
			for _, r := range got.Reports {
				normalized = append(normalized, r)
			}
			want := trivy.Attribute(inv, got.Namespaces, normalized)
			slices.Reverse(normalized)
			if again := trivy.Attribute(inv, got.Namespaces, normalized); !reflect.DeepEqual(again, want) || !reflect.DeepEqual(want, got.Uses) {
				t.Errorf("attribution depends on report order:\n%+v\n%+v", again, want)
			}
		})
	}
}

// A malformed report that names a use is never evidence: the use is
// Unresolved, the report is rejected and named in a limitation, and a
// well-formed report beside it is kept but does not decide. A listed object
// without identity keeps every use of its namespace from being correlated
// or missing.
func TestCollectMalformedReports(t *testing.T) {
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	in := collectionOf(t, freeze(t, p), scopeOf(p))
	bad := func() object { return vulnerabilityReport("shop", "replicaset-web-1-app-bad", "app", digestApp) }
	for name, c := range map[string]struct {
		report  object
		problem string
	}{
		"tag as digest":      {set(bad(), "latest", "report", "artifact", "digest"), "ArtifactDigestInvalid"},
		"no digest":          {set(bad(), nil, "report", "artifact", "digest"), "ArtifactDigestInvalid"},
		"findings not list":  {set(bad(), "none", "report", "vulnerabilities"), "ReportBodyInvalid"},
		"no findings list":   {set(bad(), nil, "report", "vulnerabilities"), "FindingsMissing"},
		"no body":            {set(bad(), nil, "report"), "ReportBodyMissing"},
		"finding without id": {set(bad(), []any{object{"severity": "HIGH"}}, "report", "vulnerabilities"), "FindingWithoutID"},
		"summary incomplete": {set(bad(), object{"criticalCount": 1}, "report", "summary"), "SummaryIncomplete"},
		"other layout":       {set(bad(), "ClusterVulnerabilityReport", "kind"), "UnsupportedLayout(aquasecurity.github.io/v1alpha1/ClusterVulnerabilityReport)"},
	} {
		t.Run(name, func(t *testing.T) {
			// The fake cluster stores objects under their own kind, so the
			// layout case is served through stub sources.
			objects := append(shopReports(), c.report)
			got, limits, err := trivy.Collect(context.Background(), in, stubSources{lists: map[string][]object{"shop": objects}})
			if err != nil {
				t.Fatal(err)
			}
			app := byContainer(t, got)["app"]
			if app.Status != trivy.Unresolved || !slices.Equal(app.Reasons, []string{trivy.ReasonReportMalformed}) ||
				!slices.Equal(refNames(app.Reports), []string{"replicaset-web-1-app"}) ||
				!slices.Equal(app.Rejected, []trivy.RejectedReport{{ReportRef: trivy.ReportRef{Namespace: "shop", Name: "replicaset-web-1-app-bad", UID: "uid-replicaset-web-1-app-bad"}, Reason: trivy.ReasonReportMalformed}}) {
				t.Fatalf("app: %+v", app)
			}
			if u := byContainer(t, got)["init"]; u.Status != trivy.Correlated {
				t.Errorf("init: %+v", u)
			}
			if len(limits) != 1 || !strings.Contains(limits[0], "replicaset-web-1-app-bad is not used as evidence") || !strings.Contains(limits[0], c.problem) {
				t.Errorf("limitations %v, want %s", limits, c.problem)
			}
		})
	}
	t.Run("no identity", func(t *testing.T) {
		anonymous := set(vulnerabilityReport("shop", "x", "app", digestApp), nil, "metadata", "uid")
		got, limits, err := trivy.Collect(context.Background(), in, stubSources{lists: map[string][]object{"shop": append(shopReports(), anonymous)}})
		if err != nil {
			t.Fatal(err)
		}
		for name, u := range byContainer(t, got) {
			if u.Status != trivy.Unresolved || !slices.Contains(u.Reasons, trivy.ReasonUnidentifiedReport) || len(u.Reports) != 1 {
				t.Errorf("%s: %+v", name, u)
			}
		}
		if got.Namespaces[0].Unidentified != 1 || len(limits) != 1 || !strings.Contains(limits[0], "no readable identity") {
			t.Errorf("namespaces %+v limitations %v", got.Namespaces, limits)
		}
	})
}

// stubSources serves fixed lists, or fails them, without a cluster.
type stubSources struct {
	lists map[string][]object
	errs  map[string]error
}

func (s stubSources) Source(r provider.Read) (provider.SourceReader, error) {
	if r.ID() != trivy.VulnerabilityReports().ID() {
		return nil, errors.New("undeclared read")
	}
	return s, nil
}

func (s stubSources) List(_ context.Context, ns string) ([]map[string]any, error) {
	if err := s.errs[ns]; err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, o := range s.lists[ns] {
		out = append(out, o)
	}
	return out, nil
}

// Missing or unusable metadata never turns into evidence: the report's
// time and writer stay explicit problems for the evaluator, a report
// without its owner reference is rejected, one without its container
// label names no use, an unresolved image or scan subject leaves the use
// unresolved, and a namespace whose reports cannot be listed leaves its
// uses unresolved while other namespaces are collected.
func TestCollectUnavailableMetadata(t *testing.T) {
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	in := collectionOf(t, freeze(t, p), scopeOf(p))
	collectWith := func(t *testing.T, in provider.ReportingCollection, rs ...object) map[string]trivy.UseAttribution {
		t.Helper()
		got, _ := mustCollect(t, reportCluster(t, rs), in)
		return byContainer(t, got)
	}
	app := func(change func(object) object) object {
		return change(vulnerabilityReport("shop", "replicaset-web-1-app", "app", digestApp))
	}
	t.Run("report time and writer", func(t *testing.T) {
		for name, c := range map[string]struct {
			report        object
			time, problem string
		}{
			"no update time":  {app(func(o object) object { return set(o, nil, "report", "updateTimestamp") }), trivy.ReasonEvaluationTimeMissing, ""},
			"bad update time": {app(func(o object) object { return set(o, "yesterday", "report", "updateTimestamp") }), trivy.ReasonEvaluationTimeInvalid, ""},
			"no writers":      {app(func(o object) object { return set(o, nil, "metadata", "managedFields") }), "", trivy.ReasonReportWriterUnknown},
			"foreign writer": {app(func(o object) object {
				return set(o, []any{
					object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "trivy-operator", "operation": "Update", "time": "2026-12-14T10:00:00Z", "fieldsType": "FieldsV1", "fieldsV1": object{"f:report": object{}}},
					object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "kubectl-edit", "operation": "Update", "time": "2026-12-14T10:05:00Z", "fieldsType": "FieldsV1", "fieldsV1": object{"f:report": object{}}},
				}, "metadata", "managedFields")
			}), "", trivy.ReasonForeignReportWriter},
			"metadata-only writer is not a body writer": {app(func(o object) object {
				return set(o, []any{
					object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "trivy-operator", "operation": "Update", "time": "2026-12-14T10:00:00Z", "fieldsType": "FieldsV1", "fieldsV1": object{"f:report": object{}}},
					object{"apiVersion": "aquasecurity.github.io/v1alpha1", "manager": "kubectl-annotate", "operation": "Update", "time": "2026-12-14T10:05:00Z", "fieldsType": "FieldsV1", "fieldsV1": object{"f:metadata": object{}}},
				}, "metadata", "managedFields")
			}), "", ""},
		} {
			got, _ := mustCollect(t, reportCluster(t, []object{c.report}), in)
			u := byContainer(t, got)["app"]
			if u.Status != trivy.Correlated || len(got.Reports) != 1 {
				t.Fatalf("%s: %+v", name, u)
			}
			pv := got.Reports[0].Provenance
			if pv.ProcessedAtProblem != c.time || pv.WriterProblem != c.problem {
				t.Errorf("%s: provenance %+v, want time %q writer %q", name, pv, c.time, c.problem)
			}
		}
	})
	t.Run("owner reference", func(t *testing.T) {
		u := collectWith(t, in, app(func(o object) object { return set(o, nil, "metadata", "ownerReferences") }))["app"]
		if u.Status != trivy.Rejected || !slices.Equal(u.Reasons, []string{trivy.ReasonOwnerUIDMismatch}) || len(u.Rejected) != 1 {
			t.Errorf("no owner reference: %+v", u)
		}
		u = collectWith(t, in, app(func(o object) object {
			return set(o, []any{object{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "uid": "shop-rs", "controller": false}}, "metadata", "ownerReferences")
		}))["app"]
		if u.Status != trivy.Rejected {
			t.Errorf("owner reference without controller: %+v", u)
		}
	})
	t.Run("container label", func(t *testing.T) {
		u := collectWith(t, in, app(func(o object) object { return set(o, nil, "metadata", "labels", "trivy-operator.container.name") }))["app"]
		if u.Status != trivy.Missing {
			t.Errorf("no container label: %+v", u)
		}
		// A sibling container's report with the same digest never covers
		// the container.
		u = collectWith(t, in, vulnerabilityReport("shop", "replicaset-web-1-init", "init", digestApp))["app"]
		if u.Status != trivy.Missing {
			t.Errorf("sibling's report: %+v", u)
		}
	})
	t.Run("no kubelet digest", func(t *testing.T) {
		pending := shopPhase("shop", "")
		got, _ := mustCollect(t, reportCluster(t, shopReports()), collectionOf(t, freeze(t, pending), scopeOf(pending)))
		u := byContainer(t, got)["init"]
		if u.Status != trivy.Unresolved || !slices.Equal(u.Reasons, []string{trivy.ReasonImageIdentityUnresolved}) || len(u.Reports) != 0 ||
			len(u.Rejected) != 1 || u.Rejected[0].Reason != trivy.ReasonImageIdentityUnresolved {
			t.Errorf("init without imageID: %+v", u)
		}
	})
	t.Run("owner chain unavailable", func(t *testing.T) {
		// The ReplicaSet is not listed, so the scan subject is unknown.
		partial := shopPhase("shop", "registry.example/init@"+digestInit)
		partial.Workloads = slices.DeleteFunc(partial.Workloads, func(w workload) bool { return w.Kind == "ReplicaSet" })
		got, _ := mustCollect(t, reportCluster(t, shopReports()), collectionOf(t, freeze(t, partial), scopeOf(partial)))
		// The Pod's uses and the Deployment's template uses (it has no
		// Pod it can reach) all stay unresolved.
		if len(got.Uses) != 4 {
			t.Errorf("uses %+v", got.Uses)
		}
		for _, u := range got.Uses {
			if u.Status != trivy.Unresolved || u.Subject != nil || !slices.Contains(u.Reasons, trivy.ReasonScanSubjectUnknown) {
				t.Errorf("%s: %+v", u.Container.Name, u)
			}
		}
	})
	t.Run("source unavailable", func(t *testing.T) {
		shop, api := shopPhase("shop", "registry.example/init@"+digestInit), shopPhase("api", "registry.example/init@"+digestInit)
		both := collectionOf(t, freeze(t, shop, api), scopeOf(api, shop))
		reports := append(shopReports(), vulnerabilityReport("api", "replicaset-web-1-app", "app", digestApp), vulnerabilityReport("api", "replicaset-web-1-init", "init", digestInit))
		for name, failure := range map[string]error{
			"forbidden":  apierrors.NewForbidden(schema.GroupResource{Group: "aquasecurity.github.io", Resource: "vulnerabilityreports"}, "", errors.New("denied")),
			"not served": &meta.NoKindMatchError{GroupKind: reportGVK.GroupKind(), SearchedVersions: []string{"v1alpha1"}},
		} {
			rec := reportCluster(t, reports)
			rec.Fail = func(c conformance.Call) error {
				if c.Namespace == "api" {
					return failure
				}
				return nil
			}
			got, limits := mustCollect(t, rec, both)
			onlyReads(t, rec, "api", "shop")
			for _, u := range got.Uses {
				switch {
				case u.Namespace == "api" && (u.Status != trivy.Unresolved || !slices.Equal(u.Reasons, []string{trivy.ReasonSourceUnavailable})):
					t.Errorf("%s: api/%s: %+v", name, u.Container.Name, u)
				case u.Namespace == "shop" && u.Status != trivy.Correlated:
					t.Errorf("%s: shop/%s: %+v", name, u.Container.Name, u)
				}
			}
			if len(limits) != 1 || !strings.Contains(limits[0], "VulnerabilityReports in namespace api are unavailable") || !got.Namespaces[0].Unavailable {
				t.Errorf("%s: limitations %v namespaces %+v", name, limits, got.Namespaces)
			}
			for _, r := range got.Reports {
				if r.Namespace != "shop" {
					t.Errorf("%s: retained %s/%s", name, r.Namespace, r.Name)
				}
			}
		}
	})
}

// The host bounds the collection: a bound or the deadline discards the
// whole result for one limitation, cancellation returns the host's error
// and records nothing, and Collect never turns a stop into evidence of its
// own (a stopped read is returned, not made a limitation).
func TestCollectStaysWithinTheHostBounds(t *testing.T) {
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	in := collectionOf(t, freeze(t, p), scopeOf(p))
	t.Run("object limit", func(t *testing.T) {
		l := provider.DefaultLimits()
		l.MaxObjects, l.PageSize = 1, 1
		rec := reportCluster(t, shopReports())
		got, limits, err := hostCollect(context.Background(), rec, in, l)
		if err != nil || len(limits) != 1 || !reflect.DeepEqual(got, trivy.Collection{}) {
			t.Fatalf("collection %+v limitations %v error %v", got, limits, err)
		}
		if len(rec.Writes()) != 0 {
			t.Errorf("writes %v", rec.Writes())
		}
	})
	t.Run("deadline", func(t *testing.T) {
		l := provider.DefaultLimits()
		l.Timeout = 20 * time.Millisecond
		rec := reportCluster(t, shopReports())
		rec.Fail = func(conformance.Call) error {
			time.Sleep(60 * time.Millisecond)
			return nil
		}
		got, limits, err := hostCollect(context.Background(), rec, in, l)
		if err != nil || len(limits) != 1 || !strings.Contains(limits[0], "deadline") || !reflect.DeepEqual(got, trivy.Collection{}) {
			t.Fatalf("collection %+v limitations %v error %v", got, limits, err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := reportCluster(t, shopReports())
		rec.Fail = func(conformance.Call) error {
			cancel()
			return nil
		}
		got, limits, err := hostCollect(ctx, rec, in, provider.DefaultLimits())
		if !errors.Is(err, context.Canceled) || limits != nil || !reflect.DeepEqual(got, trivy.Collection{}) {
			t.Fatalf("collection %+v limitations %v error %v", got, limits, err)
		}
	})
	t.Run("a stopped read is returned", func(t *testing.T) {
		stop := &provider.LimitError{Code: provider.StopByteLimit, Message: "byte limit"}
		_, limits, err := trivy.Collect(context.Background(), in, stubSources{errs: map[string]error{"shop": stop}})
		if !errors.Is(err, provider.ErrCollectionStopped) || limits != nil {
			t.Fatalf("limitations %v error %v", limits, err)
		}
	})
}

// Collect reads only VulnerabilityReports, only in scope namespaces that
// hold an included use, and never a workload, Pod, scan Job, ConfigMap or
// Node, even when they are in the cluster. Reports of other workloads in a
// read namespace are not retained. Without an included use nothing is
// read, and frozen inputs that would widen the scope are refused before
// any read.
func TestCollectReadsOnlyItsDeclaredReportsInScope(t *testing.T) {
	p := shopPhase("shop", "registry.example/init@"+digestInit)
	inv := freeze(t, p)
	idle := phase{}
	idle.Namespace.Name, idle.Namespace.UID = "idle", "ns-idle"
	configMap := &unstructured.Unstructured{Object: object{"data": object{"trivy.severity": "CRITICAL"}}}
	configMap.SetGroupVersionKind(schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"})
	configMap.SetNamespace("shop")
	configMap.SetName("trivy-operator-trivy-config")
	other := vulnerabilityReport("shop", "replicaset-other-1-app", "app", digestApp)
	set(other, []any{object{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "other-1", "uid": "other-rs", "controller": true}}, "metadata", "ownerReferences")
	set(other, "other-1", "metadata", "labels", "trivy-operator.resource.name")
	rec := reportCluster(t, append(shopReports(), other, vulnerabilityReport("idle", "replicaset-web-1-app", "app", digestApp)), configMap)

	got, _ := mustCollect(t, rec, collectionOf(t, inv, scopeOf(idle, p)))
	onlyReads(t, rec, "shop")
	if names := func() (n []string) {
		for _, r := range got.Reports {
			n = append(n, r.Namespace+"/"+r.Name)
		}
		return n
	}(); !slices.Equal(names, []string{"shop/replicaset-web-1-app", "shop/replicaset-web-1-init"}) {
		t.Errorf("retained %v", names)
	}

	rec.Reset()
	empty, limits := mustCollect(t, rec, collectionOf(t, collector.ContainerInventory{Version: collector.ContainerInventoryVersion, Uses: []collector.ContainerUse{},
		Unattributed: []collector.UnattributedPod{}}, scopeOf(p)))
	if len(empty.Uses)+len(empty.Reports)+len(empty.Namespaces)+len(limits) != 0 {
		t.Errorf("empty inventory: %+v %v", empty, limits)
	}
	onlyReads(t, rec)

	for name, in := range map[string]provider.ReportingCollection{
		"use outside the scope": collectionOf(t, inv, scopeOf(idle)),
		"namespace renamed": func() provider.ReportingCollection {
			s := scopeOf(p)
			s.Namespaces[0].Name = "shop-2"
			return collectionOf(t, inv, s)
		}(),
		"use of no frozen subject": func() provider.ReportingCollection {
			in := collectionOf(t, inv, scopeOf(p))
			in.Subjects = in.Subjects[:1]
			return in
		}(),
		"no container inventory": func() provider.ReportingCollection {
			in := collectionOf(t, inv, scopeOf(p))
			in.Containers = nil
			return in
		}(),
	} {
		rec.Reset()
		if _, _, err := hostCollect(context.Background(), rec, in, provider.DefaultLimits()); err == nil {
			t.Errorf("%s: collected", name)
		}
		onlyReads(t, rec)
	}
}

// ---- Provenance (task 1.6 verdict) ----

// allRetainedReports are every retained report in the real report shape:
// the 1.1 rollout, the 1.4 scanner-behavior scenarios and the 1.2
// correlation phases.
func allRetainedReports(t *testing.T) map[string]object {
	t.Helper()
	out := map[string]object{}
	for _, f := range []string{"vulnerabilityreports.json", "vulnerabilityreports-before-rollout.json"} {
		for _, r := range rawReports(t, f) {
			out[f+"/"+str(t, r, "metadata", "name")] = r
		}
	}
	entries, err := os.ReadDir(filepath.Join(fixtureDir, scannerDir, "reports"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		for _, r := range rawReports(t, scannerDir+"reports/"+e.Name()) {
			out[e.Name()+"/"+str(t, r, "metadata", "name")] = r
		}
	}
	for _, s := range []string{"owners", "platform", "recreate", "retag"} {
		for name := range loadScenario(t, s) {
			for _, r := range correlationReports(t, s, name) {
				out[s+"/"+name+"/"+str(t, r, "metadata", "name")] = r
			}
		}
	}
	return out
}

// No retained real report yields scan provenance: the scan time and the
// database are Unknown, and the scanner and configuration are Unattributed
// observations. Every finding the report lists is kept, at every
// severity. Under the 1.4 scenarios, filtered and unfiltered reports have
// the same configuration observation, so the observation cannot tell them
// apart: it is a diagnostic only. This pins the blocked criterion of task
// 3.2 (design seam row 13).
func TestCollectedProvenanceIsNeverScanProvenance(t *testing.T) {
	reports := allRetainedReports(t)
	if len(reports) < 20 {
		t.Fatalf("only %d retained reports", len(reports))
	}
	observations := map[string]trivy.ConfigurationObservation{}
	for name, raw := range reports {
		ns := provider.Namespace{Name: str(t, raw, "metadata", "namespace"), UID: "ns"}
		r, err := trivy.Normalize(raw, ns)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pv := r.Provenance
		if pv.ScanTime != (trivy.Unknown{State: trivy.ProvenanceUnknown, Reason: trivy.ReasonScanTimeNotRecorded}) ||
			pv.Database != (trivy.Unknown{State: trivy.ProvenanceUnknown, Reason: trivy.ReasonDatabaseNotRecorded}) ||
			pv.Scanner.Attribution != trivy.ProvenanceUnattributed || pv.Scanner.Reason != trivy.ReasonScannerIsConfiguration ||
			pv.Configuration.Attribution != trivy.ProvenanceUnattributed || pv.Configuration.Reason != trivy.ReasonScannerConfigurationUnknown {
			t.Errorf("%s: provenance %+v", name, pv)
		}
		if pv.ProcessedAt != str(t, raw, "report", "updateTimestamp") || pv.ProcessedAtProblem != "" {
			t.Errorf("%s: processed at %q (%s)", name, pv.ProcessedAt, pv.ProcessedAtProblem)
		}
		if pv.Scanner.Version != "0.76.1" {
			t.Errorf("%s: scanner observation %+v", name, pv.Scanner)
		}
		vulns := raw["report"].(object)["vulnerabilities"].([]any)
		if len(r.Problems) != 0 || len(r.Findings) != len(vulns) {
			t.Errorf("%s: problems %v, %d of %d findings", name, r.Problems, len(r.Findings), len(vulns))
		}
		if strings.HasSuffix(filepath.Dir(name), ".json") && filepath.Dir(name) != "vulnerabilityreports.json" && filepath.Dir(name) != "vulnerabilityreports-before-rollout.json" {
			observations[name] = pv.Configuration
		}
	}
	// No member of the normalized report claims the configuration at scan
	// time: the encoding has no such member.
	r, _ := trivy.Normalize(reports["baseline.json/replicaset-baseline-57c97888c7-app"], provider.Namespace{Name: "scanner-behavior", UID: "ns"})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, claim := range []string{"configAtScanTime", "atScanTime", "scanTime\":\"20", "databaseVersion"} {
		if strings.Contains(string(b), claim) {
			t.Errorf("normalized report claims %s", claim)
		}
	}
	baseline := observations["baseline.json/replicaset-baseline-57c97888c7-app"]
	if baseline.ReportTTL == "" {
		t.Fatalf("baseline observation %+v", baseline)
	}
	for name, o := range observations {
		if o != baseline {
			t.Errorf("%s: configuration observation %+v differs from the unfiltered baseline's %+v", name, o, baseline)
		}
	}
	if len(observations) != 8 {
		t.Errorf("%d scanner-behavior reports, want 8", len(observations))
	}
}

// Normalization is a function of the report's content: the order of its
// findings does not change it, and no finding is merged or dropped.
func TestNormalizeIsCanonical(t *testing.T) {
	raw := rawReports(t, "vulnerabilityreports.json")[0]
	ns := provider.Namespace{Name: "fixtures", UID: fixtureNamespaceUID}
	want, err := trivy.Normalize(raw, ns)
	if err != nil {
		t.Fatal(err)
	}
	shuffled := deepCopy(t, raw)
	slices.Reverse(shuffled["report"].(object)["vulnerabilities"].([]any))
	got, err := trivy.Normalize(shuffled, ns)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("reordered findings normalize differently: %v", err)
	}
	if _, err := trivy.Normalize(raw, provider.Namespace{Name: "other", UID: "x"}); err == nil {
		t.Error("a report of another namespace was normalized")
	}
}
