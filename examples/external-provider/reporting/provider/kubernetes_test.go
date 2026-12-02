package provider_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/konstapel-reporting/certs"
	"example.com/konstapel-reporting/provider"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// fakeAPI serves Namespace gets the way the API server does, and records
// the bearer token of every request.
type fakeAPI struct {
	mu     sync.Mutex
	tokens []string
	paths  []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.tokens = append(f.tokens, r.Header.Get("Authorization"))
	f.paths = append(f.paths, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/namespaces/team-a":
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Namespace", "apiVersion": "v1",
			"metadata": map[string]any{"name": "team-a", "uid": "uid-a", "labels": map[string]string{"owner": "alice"}}})
	case "/api/v1/namespaces/team-b":
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Namespace", "apiVersion": "v1", "metadata": map[string]any{"name": "team-b", "uid": "uid-b"}})
	case "/api/v1/namespaces/wrong":
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Secret", "metadata": map[string]any{"name": "wrong", "uid": "uid-w"}})
	case "/apis/apps/v1/namespaces/team-a/deployments/web":
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Deployment", "apiVersion": "apps/v1",
			"metadata": map[string]any{"name": "web", "namespace": "team-a", "uid": "uid-web", "labels": map[string]string{"owner": "alice"}}})
	case "/apis/apps/v1/namespaces/team-a/deployments/moved":
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Deployment", "apiVersion": "apps/v1",
			"metadata": map[string]any{"name": "moved", "namespace": "team-b", "uid": "uid-moved"}})
	case "/apis/apps/v1/namespaces/team-a/statefulsets/db", "/api/v1/namespaces/forbidden":
		http.Error(w, `{"kind":"Status","reason":"Forbidden"}`, http.StatusForbidden)
	default:
		http.Error(w, `{"kind":"Status","reason":"NotFound"}`, http.StatusNotFound)
	}
}

func kubernetesSource(t *testing.T) (*provider.Kubernetes, *fakeAPI, string) {
	t.Helper()
	api := &fakeAPI{}
	srv := httptest.NewTLSServer(api)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("first-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := provider.NewKubernetes(srv.URL, token, ca)
	if err != nil {
		t.Fatal(err)
	}
	return k, api, token
}

// The source gets one Namespace per call with the current token, reports
// 404 as absent and every other failure as an error, never as absent.
func TestKubernetesSource(t *testing.T) {
	k, api, token := kubernetesSource(t)
	ctx := context.Background()
	ns, ok, err := k.Namespace(ctx, "team-a")
	if err != nil || !ok || ns.UID != "uid-a" || ns.Labels["owner"] != "alice" {
		t.Fatalf("team-a: %+v %v %v", ns, ok, err)
	}
	if ns, ok, err := k.Namespace(ctx, "team-b"); err != nil || !ok || ns.Labels == nil || len(ns.Labels) != 0 {
		t.Fatalf("unlabeled team-b: %+v %v %v", ns, ok, err)
	}
	if _, ok, err := k.Namespace(ctx, "team-c"); err != nil || ok {
		t.Fatalf("missing team-c: %v %v, want absent", ok, err)
	}
	if _, ok, err := k.Namespace(ctx, "forbidden"); err == nil || ok || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("denied namespace: %v %v, want an error", ok, err)
	}
	if _, ok, err := k.Namespace(ctx, "wrong"); err == nil || ok {
		t.Fatalf("a response that is not the Namespace: %v %v, want an error", ok, err)
	}
	// A rotated projected token is used from the next request.
	if err := os.WriteFile(token, []byte("rotated-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := k.Namespace(ctx, "team-a"); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if got := api.tokens[len(api.tokens)-1]; got != "Bearer rotated-token" {
		t.Errorf("after rotation the source sent %q", got)
	}
	if got := api.tokens[0]; got != "Bearer first-token" {
		t.Errorf("first request sent %q", got)
	}
	for _, p := range api.paths {
		if !strings.HasPrefix(p, "GET /api/v1/namespaces/") {
			t.Errorf("the source made request %s; it only gets Namespaces", p)
		}
	}
}

// The source gets one workload per call at its API path, reports 404 as
// absent, 403 as ErrForbidden and an object of another namespace as an
// error, and refuses resources that are not plain path segments.
func TestKubernetesWorkloads(t *testing.T) {
	k, api, _ := kubernetesSource(t)
	ctx := context.Background()
	obj, ok, err := k.Workload(ctx, "apps/v1/deployments", "team-a", "web")
	if err != nil || !ok || obj.UID != "uid-web" || obj.Labels["owner"] != "alice" {
		t.Fatalf("web: %+v %v %v", obj, ok, err)
	}
	if _, ok, err := k.Workload(ctx, "apps/v1/deployments", "team-a", "gone"); err != nil || ok {
		t.Fatalf("absent deployment: %v %v", ok, err)
	}
	if _, ok, err := k.Workload(ctx, "apps/v1/statefulsets", "team-a", "db"); !errors.Is(err, provider.ErrForbidden) || ok {
		t.Fatalf("denied resource: %v %v, want ErrForbidden", ok, err)
	}
	if _, ok, err := k.Workload(ctx, "apps/v1/deployments", "team-a", "moved"); err == nil || ok {
		t.Fatalf("an object of another namespace: %v %v, want an error", ok, err)
	}
	for _, r := range []string{"apps/v1", "apps/v1/deployments/x", "../v1/deployments", "apps/v1/deploy.ments", "Apps/v1/deployments"} {
		if _, _, err := k.Workload(ctx, r, "team-a", "web"); err == nil {
			t.Errorf("resource %q was accepted", r)
		}
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	for _, p := range api.paths {
		if !strings.HasPrefix(p, "GET /apis/apps/v1/namespaces/team-a/") {
			t.Errorf("the source made request %s", p)
		}
	}
}

// The source only talks HTTPS to a CA it was given.
func TestKubernetesSourceRefusesUnverifiableServers(t *testing.T) {
	dir := t.TempDir()
	if _, err := provider.NewKubernetes("http://127.0.0.1:1", filepath.Join(dir, "token"), filepath.Join(dir, "ca.crt")); err == nil {
		t.Error("an http API server was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.NewKubernetes("https://127.0.0.1:1", filepath.Join(dir, "token"), filepath.Join(dir, "ca.crt")); err == nil {
		t.Error("a CA file without a certificate was accepted")
	}
	// A CA other than the server's: the quickstart's throwaway one.
	srv := httptest.NewTLSServer(&fakeAPI{})
	defer srv.Close()
	other := filepath.Join(dir, "other")
	if err := certs.Generate(other, certs.Options{}); err != nil {
		t.Fatal(err)
	}
	k, err := provider.NewKubernetes(srv.URL, filepath.Join(dir, "token"), filepath.Join(other, "server", "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := k.Namespace(context.Background(), "team-a"); err == nil {
		t.Error("a server the CA does not verify answered")
	}
}

// A collection whose source fails stages nothing and fails explicitly.
func TestCollectFailsWhenTheSourceFails(t *testing.T) {
	k, _, _ := kubernetesSource(t)
	p := provider.New(k)
	_, err := p.Collect(context.Background(), collectRequest("team-a", "uid-a", "forbidden", "uid-f"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("collect over a denied namespace: %v", err)
	}
	if p.Staged() != 0 {
		t.Errorf("a failed collection staged %d results", p.Staged())
	}
	ref, err := p.Collect(context.Background(), collectRequest("team-a", "uid-a", "team-c", "uid-c"))
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := p.Result(context.Background(), ref.GetResultId())
	if err != nil {
		t.Fatal(err)
	}
	res, err := providerkit.ParseCollectionResult(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.GetLimitations(); len(got) != 1 || got[0].GetSubject() != "uid-c" || got[0].GetMessage() != "namespace team-c is not in the Kubernetes API" {
		t.Errorf("limitations %v", got)
	}
	if got := res.GetEvidence(); len(got) != 1 || got[0].GetAttributions()[0].GetSubject() != "uid-a" {
		t.Errorf("evidence %v", got)
	}
}

// Workload subjects of the inventory are read from their scope namespace
// and attributed to their uid and checks; every other workload subject is a
// limitation, and the evaluator observes the attributed workloads.
func TestCollectAndEvaluateWorkloads(t *testing.T) {
	k, _, _ := kubernetesSource(t)
	p := provider.New(k)
	req := collectRequest("team-a", "uid-a")
	req.Inventory.Subjects = nil
	workload := func(uid, nsUID, resource, name string) {
		req.Inventory.Subjects = append(req.Inventory.Subjects, &providerv1.InventorySubject{Uid: uid, NamespaceUid: nsUID,
			Resource: resource, Name: name, Revision: "rev", Checks: []string{"workload-owner"}})
	}
	workload("uid-web", "uid-a", "apps/v1/deployments", "web")
	workload("uid-gone", "uid-a", "apps/v1/deployments", "gone")
	workload("uid-other", "uid-a", "apps/v1/deployments", "web") // the same name under another uid
	workload("uid-db", "uid-a", "apps/v1/statefulsets", "db")    // not granted
	workload("uid-out", "uid-z", "apps/v1/deployments", "web")   // outside the scope
	ctx := context.Background()
	ref, err := p.Collect(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := p.Result(ctx, ref.GetResultId())
	if err != nil {
		t.Fatal(err)
	}
	res, err := providerkit.ParseCollectionResult(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev := res.GetEvidence()
	if len(ev) != 1 || ev[0].GetId() != "workload/uid-web" || len(ev[0].GetAttributions()) != 1 ||
		ev[0].GetAttributions()[0].GetSubject() != "uid-web" || ev[0].GetAttributions()[0].GetCheck() != "workload-owner" {
		t.Fatalf("evidence %v", ev)
	}
	limits := map[string]string{}
	for _, l := range res.GetLimitations() {
		limits[l.GetSubject()] = l.GetMessage()
	}
	want := map[string]string{
		"uid-gone":  "apps/v1/deployments team-a/gone is not in the Kubernetes API",
		"uid-other": "apps/v1/deployments team-a/web has another uid in the Kubernetes API",
		"uid-db":    "apps/v1/statefulsets team-a/db is not assessed: the Kubernetes API does not grant reading apps/v1/statefulsets",
		"uid-out":   "apps/v1/deployments web is not in a scope namespace",
	}
	if len(limits) != len(want) {
		t.Errorf("limitations %v, want %v", limits, want)
	}
	for k, v := range want {
		if limits[k] != v {
			t.Errorf("limitation of %s: %q, want %q", k, limits[k], v)
		}
	}

	def, _ := json.Marshal(map[string]string{"label": "owner"})
	got, err := provider.Evaluator{}.Evaluate(ctx, &providerv1.EvaluateStart{EvaluationTime: timestamppb.New(time.Now().Add(time.Minute)), Scope: req.GetScope(),
		Checks: []*providerv1.CheckDefinition{{Kind: provider.CheckKind, Name: "workload-owner", Definition: def}}}, data)
	if err != nil {
		t.Fatal(err)
	}
	obs := map[string]*providerv1.Observation{}
	for _, o := range got.Observations {
		obs[o.GetSubject()] = o
	}
	w := obs["apps/v1/deployments team-a/web"]
	if len(obs) != 2 || w.GetState() != providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE || w.GetOutcome() != providerv1.Outcome_OUTCOME_PASS ||
		obs["team-a"].GetState() != providerv1.EvidenceState_EVIDENCE_STATE_MISSING {
		t.Errorf("observations %v", got.Observations)
	}
}
