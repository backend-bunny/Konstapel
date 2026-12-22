package main

// add-kubectl-plugin 1.3: caller context, credentials and authorization are
// the same through both entry points. Each case runs the built standalone
// program (konstapel), the built plugin (kubectl-konstapel) and, when kubectl
// is available, the plugin through the real kubectl. The cluster is a
// recording Kubernetes API test server that authenticates bearer tokens and
// authorizes every request with the shipped RBAC roles
// (config/rbac/evidence-attachments.yaml, config/rbac/compliance-viewer.yaml)
// and the documented preview reader roles
// (docs/examples/policy-preview/reader-rbac.yaml). The download service is the
// real download.Server attachment routes over TLS, with its own service
// tokens authorized against the same roles.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/attachments"
	attfake "github.com/backend-bunny/Konstapel/internal/attachments/fake"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/download"
	"github.com/backend-bunny/Konstapel/internal/preview"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// ---- entry points ----------------------------------------------------------

// invoker runs one entry point as a separate process.
type invoker struct {
	name string
	argv func(args ...string) []string
}

type result struct {
	code           int
	stdout, stderr string
}

type entryPoints struct {
	bin      string
	invokers []invoker
}

// built holds both programs, built once for the package's tests and
// removed by TestMain.
var built struct {
	once sync.Once
	dir  string
	err  error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if built.dir != "" {
		_ = os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// buildEntryPoints builds both programs and returns the invokers: the
// standalone program, the plugin run directly, and the plugin run by the
// real kubectl (required in CI, skipped locally without kubectl).
func buildEntryPoints(t *testing.T) *entryPoints {
	t.Helper()
	built.once.Do(func() {
		if built.dir, built.err = os.MkdirTemp("", "konstapel-entry-points-"); built.err != nil {
			return
		}
		for out, pkg := range map[string]string{"konstapel": "../konstapel", "kubectl-konstapel": "."} {
			build := exec.Command("go", "build", "-ldflags", "-X main.version=9.9.9", "-o", filepath.Join(built.dir, out), pkg)
			if b, err := build.CombinedOutput(); err != nil {
				built.err = fmt.Errorf("build %s: %v\n%s", pkg, err, b)
				return
			}
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	bin := built.dir
	e := &entryPoints{bin: bin, invokers: []invoker{
		{"standalone", func(args ...string) []string { return append([]string{filepath.Join(bin, "konstapel")}, args...) }},
		{"plugin", func(args ...string) []string {
			return append([]string{filepath.Join(bin, "kubectl-konstapel")}, args...)
		}},
	}}
	kubectl, err := exec.LookPath("kubectl")
	switch {
	case err == nil:
		e.bin += string(os.PathListSeparator) + filepath.Dir(kubectl)
		e.invokers = append(e.invokers, invoker{"kubectl", func(args ...string) []string { return append([]string{kubectl, "konstapel"}, args...) }})
	case os.Getenv("CI") != "":
		t.Fatal("kubectl is not on PATH; the pinned Devbox environment provides it")
	default:
		t.Log("kubectl is not on PATH: the kubectl invocation is not checked")
	}
	return e
}

// run starts argv with only PATH (the built programs and kubectl), a private
// HOME without a kubeconfig, and env. No variable of the test process, such
// as its KUBECONFIG, reaches the command.
func (e *entryPoints) run(t *testing.T, argv []string, env ...string) result {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append([]string{"PATH=" + e.bin, "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir()}, env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return result{0, out.String(), errOut.String()}
	case errors.As(err, &exitErr) && exitErr.Exited():
		return result{exitErr.ExitCode(), out.String(), errOut.String()}
	}
	t.Fatalf("%v: %v\n%s", argv, err, errOut.String())
	return result{}
}

// unify removes the invocation name, the only intended difference in text.
func unify(s string) string { return strings.ReplaceAll(s, pluginName, "konstapel") }

// ---- RBAC ------------------------------------------------------------------

// grant is a role's rules and, for a Role, its namespace.
type grant struct {
	namespace string
	rules     []rbacv1.PolicyRule
}

// authorizer evaluates RBAC rules the way the RBAC authorizer does: verb,
// API group, resource (with subresource) and resource name, with wildcards.
type authorizer struct {
	roles    map[string]grant
	bindings map[string][]string // user -> role names
}

func loadRoles(t *testing.T, files ...string) map[string]grant {
	t.Helper()
	roles := map[string]grant{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range bytes.Split(raw, []byte("\n---")) {
			var r struct {
				Kind     string
				Metadata metav1.ObjectMeta   `json:"metadata"`
				Rules    []rbacv1.PolicyRule `json:"rules"`
			}
			if err := yaml.Unmarshal(doc, &r); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			switch r.Kind {
			case "ClusterRole":
				roles[r.Metadata.Name] = grant{rules: r.Rules}
			case "Role":
				roles[r.Kind+"/"+r.Metadata.Name] = grant{namespace: r.Metadata.Namespace, rules: r.Rules}
			}
		}
	}
	return roles
}

func has(list []string, v string) bool { return slices.Contains(list, v) || slices.Contains(list, "*") }

func (a *authorizer) allows(user string, attrs authzv1.ResourceAttributes) bool {
	res := attrs.Resource
	if attrs.Subresource != "" {
		res += "/" + attrs.Subresource
	}
	for _, name := range a.bindings[user] {
		g, ok := a.roles[name]
		if !ok {
			panic("unknown role " + name)
		}
		if g.namespace != "" && g.namespace != attrs.Namespace {
			continue
		}
		for _, r := range g.rules {
			if has(r.Verbs, attrs.Verb) && has(r.APIGroups, attrs.Group) && has(r.Resources, res) &&
				(len(r.ResourceNames) == 0 || (attrs.Name != "" && slices.Contains(r.ResourceNames, attrs.Name))) {
				return true
			}
		}
	}
	return false
}

// ---- Kubernetes API --------------------------------------------------------

const (
	group          = "compliance.erenius.io"
	pathNamespaces = "/api/v1/namespaces"
	pathProfiles   = "/apis/compliance.erenius.io/v1alpha1/complianceprofiles"
	pathBindings   = "/apis/compliance.erenius.io/v1alpha1/compliancebindings"
	pathExceptions = "/apis/compliance.erenius.io/v1alpha1/complianceexceptions"
	pathPolicies   = "/apis/policies.kyverno.io/v1/validatingpolicies"
	pathConfigMaps = "/api/v1/namespaces/konstapel-system/configmaps"
	pathAttachment = "/apis/compliance.erenius.io/v1alpha1/evidenceattachments"
	pathRuns       = "/apis/compliance.erenius.io/v1alpha1/assessmentruns"
)

// apiRequest is one recorded API request, after authentication.
type apiRequest struct {
	Method, Path, Query string
	// User is the effective user; Authenticated differs from it only for
	// impersonation.
	User, Authenticated string
	Token               string
	Verb, Resource      string
	Namespace, Name     string
	Allowed             bool
}

// apiServer is a recording API server with bearer-token authentication,
// impersonation and RBAC. It serves fixed lists for preview and the
// EvidenceAttachments of a controller-runtime fake client.
type apiServer struct {
	srv    *httptest.Server
	tokens map[string]string
	authz  *authorizer
	lists  map[string][]map[string]any
	att    client.Client

	mu       sync.Mutex
	requests []apiRequest
}

func (s *apiServer) take() []apiRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests
	s.requests = nil
	return r
}

func writeStatus(w http.ResponseWriter, code int, reason metav1.StatusReason, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusFailure, Code: int32(code), Reason: reason, Message: msg})
}

// parse derives the request attributes as the API server's request info
// does. ok is false for a non-resource (discovery) path.
func parse(r *http.Request) (attrs authzv1.ResourceAttributes, ok bool) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	var rest []string
	switch {
	case len(parts) >= 2 && parts[0] == "api":
		attrs.Version, rest = parts[1], parts[2:]
	case len(parts) >= 3 && parts[0] == "apis":
		attrs.Group, attrs.Version, rest = parts[1], parts[2], parts[3:]
	}
	if len(rest) == 0 {
		return attrs, false
	}
	watch := false
	if rest[0] == "watch" {
		watch, rest = true, rest[1:]
	}
	if len(rest) >= 3 && rest[0] == "namespaces" {
		attrs.Namespace, rest = rest[1], rest[2:]
	}
	attrs.Resource = rest[0]
	if len(rest) > 1 {
		attrs.Name = rest[1]
	}
	if len(rest) > 2 {
		attrs.Subresource = rest[2]
	}
	q := r.URL.Query().Get("watch")
	switch r.Method {
	case http.MethodGet:
		switch {
		case watch || q == "true" || q == "1":
			attrs.Verb = "watch"
		case attrs.Name != "":
			attrs.Verb = "get"
		default:
			attrs.Verb = "list"
		}
	case http.MethodPost:
		attrs.Verb = "create"
	case http.MethodPut:
		attrs.Verb = "update"
	case http.MethodPatch:
		attrs.Verb = "patch"
	case http.MethodDelete:
		attrs.Verb = map[bool]string{true: "delete", false: "deletecollection"}[attrs.Name != ""]
	default:
		attrs.Verb = strings.ToLower(r.Method)
	}
	return attrs, true
}

func (s *apiServer) serve(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	rec := apiRequest{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Token: token}
	attrs, isResource := parse(r)
	rec.Verb, rec.Resource, rec.Namespace, rec.Name = attrs.Verb, attrs.Resource, attrs.Namespace, attrs.Name
	if attrs.Subresource != "" {
		rec.Resource += "/" + attrs.Subresource
	}
	defer func() {
		s.mu.Lock()
		s.requests = append(s.requests, rec)
		s.mu.Unlock()
	}()
	user, ok := s.tokens[token]
	if !ok {
		writeStatus(w, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, "Unauthorized")
		return
	}
	rec.User, rec.Authenticated = user, user
	if as := r.Header.Get("Impersonate-User"); as != "" {
		if !s.authz.allows(user, authzv1.ResourceAttributes{Verb: "impersonate", Resource: "users", Name: as}) {
			writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, fmt.Sprintf("users %q is forbidden: User %q cannot impersonate resource \"users\" in API group \"\" at the cluster scope", as, user))
			return
		}
		rec.User = as
	}
	if !isResource {
		s.discovery(w, r)
		rec.Allowed = true
		return
	}
	if !s.authz.allows(rec.User, attrs) {
		writeStatus(w, http.StatusForbidden, metav1.StatusReasonForbidden, fmt.Sprintf("%s %q is forbidden: User %q cannot %s resource %q in API group %q", rec.Resource, attrs.Name, rec.User, attrs.Verb, rec.Resource, attrs.Group))
		return
	}
	rec.Allowed = true
	w.Header().Set("Content-Type", "application/json")
	if attrs.Resource == "evidenceattachments" && attrs.Subresource == "" {
		s.attachment(w, r, attrs)
		return
	}
	if r.Method != http.MethodGet {
		writeStatus(w, http.StatusMethodNotAllowed, metav1.StatusReasonMethodNotAllowed, "not served by this test server")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	collection := strings.TrimSuffix(r.URL.Path, "/"+attrs.Name)
	items, ok := s.lists[collection]
	if attrs.Name == "" && ok {
		// The list kind of a real API server where a typed client needs
		// it; a generic List elsewhere.
		apiVersion, kind := "v1", "List"
		if k, typed := map[string]string{"compliancebindings": "ComplianceBindingList", "assessmentruns": "AssessmentRunList"}[attrs.Resource]; typed {
			apiVersion, kind = attrs.Group+"/"+attrs.Version, k
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"resourceVersion": "100"}, "items": items})
		return
	}
	for _, it := range items {
		if it["metadata"].(map[string]any)["name"] == attrs.Name {
			_ = json.NewEncoder(w).Encode(it)
			return
		}
	}
	writeStatus(w, http.StatusNotFound, metav1.StatusReasonNotFound, fmt.Sprintf("%s %q not found", attrs.Resource, attrs.Name))
}

// discovery answers the group-version documents that preview requires.
func (s *apiServer) discovery(w http.ResponseWriter, r *http.Request) {
	verbs := []string{"get", "list", "watch", "create", "update", "patch", "delete"}
	names := map[string][]string{
		"/api/v1":                              {"namespaces", "configmaps", "secrets"},
		"/apis/compliance.erenius.io/v1alpha1": {"complianceprofiles", "compliancebindings", "complianceexceptions", "evidenceattachments"},
		"/apis/policies.kyverno.io/v1":         {"validatingpolicies"},
	}[r.URL.Path]
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api":
		_ = json.NewEncoder(w).Encode(metav1.APIVersions{TypeMeta: metav1.TypeMeta{Kind: "APIVersions"}, Versions: []string{"v1"}})
		return
	case "/apis":
		var groups []metav1.APIGroup
		for _, gv := range []metav1.GroupVersionForDiscovery{{GroupVersion: "compliance.erenius.io/v1alpha1", Version: "v1alpha1"}, {GroupVersion: "policies.kyverno.io/v1", Version: "v1"}} {
			groups = append(groups, metav1.APIGroup{Name: strings.Split(gv.GroupVersion, "/")[0], Versions: []metav1.GroupVersionForDiscovery{gv}, PreferredVersion: gv})
		}
		_ = json.NewEncoder(w).Encode(metav1.APIGroupList{TypeMeta: metav1.TypeMeta{Kind: "APIGroupList", APIVersion: "v1"}, Groups: groups})
		return
	}
	if names == nil {
		writeStatus(w, http.StatusNotFound, metav1.StatusReasonNotFound, "not found")
		return
	}
	var res []metav1.APIResource
	for _, n := range names {
		kind := map[string]string{"namespaces": "Namespace", "configmaps": "ConfigMap", "secrets": "Secret", "complianceprofiles": "ComplianceProfile",
			"compliancebindings": "ComplianceBinding", "complianceexceptions": "ComplianceException", "evidenceattachments": "EvidenceAttachment",
			"validatingpolicies": "ValidatingPolicy"}[n]
		res = append(res, metav1.APIResource{Name: n, Kind: kind, SingularName: strings.ToLower(kind),
			Namespaced: n == "configmaps" || n == "secrets" || n == "complianceexceptions", Verbs: verbs})
	}
	_ = json.NewEncoder(w).Encode(metav1.APIResourceList{TypeMeta: metav1.TypeMeta{Kind: "APIResourceList", APIVersion: "v1"},
		GroupVersion: strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/apis/"), "/api/"), APIResources: res})
}

// attachment serves get and (dry-run) create of EvidenceAttachments.
func (s *apiServer) attachment(w http.ResponseWriter, r *http.Request, attrs authzv1.ResourceAttributes) {
	ctx := r.Context()
	a := &v1alpha1.EvidenceAttachment{}
	switch attrs.Verb {
	case "get":
		if err := s.att.Get(ctx, client.ObjectKey{Name: attrs.Name}, a); err != nil {
			writeStatus(w, http.StatusNotFound, metav1.StatusReasonNotFound, fmt.Sprintf("evidenceattachments %q not found", attrs.Name))
			return
		}
	case "create":
		if err := json.NewDecoder(r.Body).Decode(a); err != nil {
			writeStatus(w, http.StatusBadRequest, metav1.StatusReasonBadRequest, err.Error())
			return
		}
		if r.URL.Query().Get("dryRun") != "All" {
			a.UID = types.UID("uid-created-" + a.Name)
			if err := s.att.Create(ctx, a); err != nil {
				writeStatus(w, http.StatusConflict, metav1.StatusReasonAlreadyExists, err.Error())
				return
			}
			w.WriteHeader(http.StatusCreated)
		}
	default:
		writeStatus(w, http.StatusMethodNotAllowed, metav1.StatusReasonMethodNotAllowed, "not served by this test server")
		return
	}
	a.APIVersion, a.Kind = v1alpha1.GroupVersion.String(), "EvidenceAttachment"
	_ = json.NewEncoder(w).Encode(a)
}

// ---- world -----------------------------------------------------------------

func obj(t *testing.T, doc string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func vendoredDigest(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../content/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func ns(name, uid, labels string) string {
	return fmt.Sprintf("{apiVersion: v1, kind: Namespace, metadata: {name: %s, uid: %s, resourceVersion: \"1\", labels: {%s}}}", name, uid, labels)
}

const assessmentDefaults = "assessment: {interval: 24h, maxEvidenceAge: 2h, collectionTimeout: 5m, retention: 2160h}"

// previewWorld is the cluster of cmd/konstapel's preview tests: the profile
// baseline (two vendored policies) used by the bindings audit-all and
// deny-prod.
func previewWorld(t *testing.T) map[string][]map[string]any {
	d := vendoredDigest(t)
	return map[string][]map[string]any{
		pathNamespaces: {obj(t, ns("konstapel-system", "ns-konstapel", "")), obj(t, ns("kube-system", "ks-0001", "")),
			obj(t, ns("prod", "ns-prod", "env: production")), obj(t, ns("staging", "ns-staging", "env: staging"))},
		pathProfiles: {obj(t, `{apiVersion: compliance.erenius.io/v1alpha1, kind: ComplianceProfile,
  metadata: {name: baseline, uid: p-baseline, resourceVersion: "11", generation: 1},
  spec: {bundle: {name: konstapel-vendored, digest: "`+d+`"}, baseline: nist-800-53-rev5-moderate, policies: [
    {name: disallow-privileged-containers, exceptions: {eligibility: Forbidden}},
    {name: disallow-privilege-escalation, exceptions: {eligibility: Forbidden}}]}}`)},
		pathBindings: {
			obj(t, `{apiVersion: compliance.erenius.io/v1alpha1, kind: ComplianceBinding,
  metadata: {name: audit-all, uid: b-audit-all, resourceVersion: "12", generation: 1},
  spec: {profileRef: {name: baseline}, namespaceSelector: {}, mode: Audit, enforcementEpoch: 1, `+assessmentDefaults+`}}`),
			obj(t, `{apiVersion: compliance.erenius.io/v1alpha1, kind: ComplianceBinding,
  metadata: {name: deny-prod, uid: b-deny-prod, resourceVersion: "13", generation: 1},
  spec: {profileRef: {name: baseline}, namespaceSelector: {matchLabels: {env: production}}, mode: Deny, enforcementEpoch: 1, `+assessmentDefaults+`}}`),
			obj(t, `{apiVersion: compliance.erenius.io/v1alpha1, kind: ComplianceBinding,
  metadata: {name: baseline-audit, uid: uid-binding-1, resourceVersion: "14", generation: 1},
  spec: {profileRef: {name: baseline}, namespaceSelector: {matchLabels: {env: none}}, mode: Audit, enforcementEpoch: 1, `+assessmentDefaults+`}}`),
		},
		pathExceptions: {},
		pathPolicies:   {},
		pathConfigMaps: {},
	}
}

// Kubeconfig bearer tokens and their users.
var kubeTokens = map[string]string{
	"previewer-token": "previewer",     // documented preview reader roles
	"partial-token":   "partial",       // the preview ClusterRole only
	"registrar-token": "registrar",     // registrar and compliance viewer
	"viewer-token":    "viewer",        // compliance viewer only
	"reader-token":    "reader",        // EvidenceAttachment reader
	"nobody-token":    "nobody",        // authenticated, no roles
	"operator-token":  "operator",      // may impersonate alice only
	"status-token":    "status-reader", // documented status reader (status tests)
	"named-token":     "named-reader",  // one binding by name and run gets (status tests)
}

// Download service tokens and their users. The service never accepts a
// kubeconfig token, and the API server never accepts a service token.
var serviceTokens = map[string]string{
	"svc-uploader-token": "platform-uploader",
	"svc-auditor-token":  "platform-auditor",
	"svc-reader-token":   "platform-reader",
}

func newAuthorizer(t *testing.T) *authorizer {
	roles := loadRoles(t, "../../config/rbac/evidence-attachments.yaml", "../../config/rbac/compliance-viewer.yaml",
		"../../docs/examples/policy-preview/reader-rbac.yaml")
	roles["impersonate-alice"] = grant{rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"users"}, ResourceNames: []string{"alice"}, Verbs: []string{"impersonate"}}}}
	preview := []string{"konstapel-policy-preview-reader", "Role/konstapel-policy-preview-reader"}
	return &authorizer{roles: roles, bindings: map[string][]string{
		"previewer":         preview,
		"partial":           {"konstapel-policy-preview-reader"},
		"registrar":         {"konstapel-evidence-attachment-registrar", "konstapel-compliance-viewer"},
		"viewer":            {"konstapel-compliance-viewer"},
		"reader":            {"konstapel-evidence-attachment-reader"},
		"operator":          {"impersonate-alice"},
		"alice":             append(slices.Clone(preview), "konstapel-evidence-attachment-reader"),
		"platform-uploader": {"konstapel-evidence-attachment-uploader"},
		"platform-auditor":  {"konstapel-evidence-attachment-downloader"},
		"platform-reader":   {"konstapel-evidence-attachment-reader"},
	}}
}

func newAPIServer(t *testing.T, authz *authorizer, lists map[string][]map[string]any, att client.Client) *apiServer {
	s := &apiServer{tokens: kubeTokens, authz: authz, lists: lists, att: att}
	// TLS: client-go sends kubeconfig credentials only over TLS.
	s.srv = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

// writeKubeconfig writes the caller kubeconfig. Every context sets the
// namespace team-a, which no cluster-scoped command may use. The context
// other-cluster reaches a second cluster. current is the current context.
func writeKubeconfig(t *testing.T, path string, server, other *httptest.Server, current string) string {
	t.Helper()
	cfg := clientcmdapi.NewConfig()
	for name, srv := range map[string]*httptest.Server{"lab": server, "other": other} {
		c := &clientcmdapi.Cluster{Server: srv.URL}
		if srv.TLS != nil {
			c.CertificateAuthorityData = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		}
		cfg.Clusters[name] = c
	}
	for token, user := range kubeTokens {
		cfg.AuthInfos[user] = &clientcmdapi.AuthInfo{Token: token}
		cfg.Contexts[user] = &clientcmdapi.Context{Cluster: "lab", AuthInfo: user, Namespace: "team-a"}
	}
	cfg.AuthInfos["anonymous"] = &clientcmdapi.AuthInfo{}
	cfg.Contexts["anonymous"] = &clientcmdapi.Context{Cluster: "lab", AuthInfo: "anonymous", Namespace: "team-a"}
	cfg.AuthInfos["revoked"] = &clientcmdapi.AuthInfo{Token: "revoked-token"}
	cfg.Contexts["revoked"] = &clientcmdapi.Context{Cluster: "lab", AuthInfo: "revoked", Namespace: "team-a"}
	cfg.AuthInfos["operator-as-alice"] = &clientcmdapi.AuthInfo{Token: "operator-token", Impersonate: "alice"}
	cfg.Contexts["as-alice"] = &clientcmdapi.Context{Cluster: "lab", AuthInfo: "operator-as-alice", Namespace: "team-a"}
	cfg.Contexts["other-cluster"] = &clientcmdapi.Context{Cluster: "other", AuthInfo: "previewer", Namespace: "team-a"}
	cfg.CurrentContext = current
	if err := clientcmd.WriteToFile(*cfg, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// checkRequests fails when a request is not by want (the effective user),
// uses a namespace other than the allowed ones, or carries a token other
// than the kubeconfig token of the selected context.
func checkRequests(t *testing.T, reqs []apiRequest, want string) {
	t.Helper()
	for _, r := range reqs {
		if want != "" && r.User != want {
			t.Errorf("%s %s ran as %q, want %q", r.Method, r.Path, r.User, want)
		}
		if strings.Contains(r.Path, "/namespaces/team-a") {
			t.Errorf("%s %s uses the kubeconfig context namespace", r.Method, r.Path)
		}
		if _, ok := serviceTokens[r.Token]; ok {
			t.Errorf("%s %s carries a download service token", r.Method, r.Path)
		}
	}
}

// readOnly fails unless every request is a GET of discovery, or a get or
// list without watch.
func readOnly(t *testing.T, reqs []apiRequest) {
	t.Helper()
	for _, r := range reqs {
		if r.Method != http.MethodGet || (r.Verb != "" && r.Verb != "get" && r.Verb != "list") {
			t.Errorf("not a read: %s %s?%s (verb %q)", r.Method, r.Path, r.Query, r.Verb)
		}
	}
}

// ---- preview ---------------------------------------------------------------

// previewOutcome is what must be equal under each entry point: the exit
// status, the report without its observation times, and the requests.
type previewOutcome struct {
	code     int
	report   string
	stderr   string
	requests []string
}

func decodePreview(t *testing.T, raw string) *preview.Report {
	t.Helper()
	var r preview.Report
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, raw)
	}
	return &r
}

func requestSet(reqs []apiRequest) []string {
	var out []string
	for _, r := range reqs {
		out = append(out, fmt.Sprintf("%s %s %s %s?%s", r.User, r.Verb, r.Method, r.Path, r.Query))
	}
	slices.Sort(out)
	return out
}

// TestPreviewCallerAccess: preview selects the caller's credentials from
// --kubeconfig, KUBECONFIG and --context (including a kubeconfig
// impersonation) in the same way under each entry point, sends only reads,
// and reports a denied, unauthenticated or unselectable identity as an
// incomplete preview (exit 1) without another identity or the in-cluster
// ServiceAccount.
func TestPreviewCallerAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	e := buildEntryPoints(t)
	authz := newAuthorizer(t)
	lab := newAPIServer(t, authz, previewWorld(t), nil)
	// The second cluster has the same objects, but no role is bound there.
	other := newAPIServer(t, &authorizer{roles: authz.roles}, previewWorld(t), nil)
	dir := t.TempDir()
	kc := writeKubeconfig(t, filepath.Join(dir, "kubeconfig"), lab.srv, other.srv, "previewer")
	// KUBECONFIG of the environment selects the identity without roles;
	// an explicit --kubeconfig must win.
	envKC := writeKubeconfig(t, filepath.Join(dir, "env-kubeconfig"), lab.srv, other.srv, "nobody")
	inputs := []string{"-f", "../../testdata/preview/cli/unchanged.yaml", "--content-root", "../../content", "--format", "json"}
	port := lab.srv.URL[strings.LastIndex(lab.srv.URL, ":")+1:]

	for _, tc := range []struct {
		name     string
		args     []string
		env      []string
		code     int
		complete bool
		context  string
		user     string // the effective user of every request; "-" for none
		codes    []string
		other    bool // requests go to the second cluster
	}{
		{name: "explicit kubeconfig, current context", args: []string{"--kubeconfig", kc}, env: []string{"KUBECONFIG=" + envKC}, complete: true, context: "previewer", user: "previewer"},
		{name: "KUBECONFIG", env: []string{"KUBECONFIG=" + kc}, complete: true, context: "previewer", user: "previewer"},
		{name: "named context", args: []string{"--kubeconfig", envKC, "--context", "previewer"}, complete: true, context: "previewer", user: "previewer"},
		{name: "kubeconfig impersonation", args: []string{"--kubeconfig", kc, "--context", "as-alice"}, complete: true, context: "as-alice", user: "alice"},
		{name: "forbidden", args: []string{"--kubeconfig", kc, "--context", "nobody"}, code: 1, context: "nobody", user: "nobody", codes: []string{"access-denied"}},
		{name: "missing namespace role", args: []string{"--kubeconfig", kc, "--context", "partial"}, code: 1, context: "partial", user: "partial", codes: []string{"access-denied"}},
		{name: "impersonation right only", args: []string{"--kubeconfig", kc, "--context", "operator"}, code: 1, context: "operator", user: "operator", codes: []string{"access-denied"}},
		{name: "no credentials", args: []string{"--kubeconfig", kc, "--context", "anonymous"}, code: 1, context: "anonymous", user: "", codes: []string{"unauthorized"}},
		{name: "rejected credentials", args: []string{"--kubeconfig", kc, "--context", "revoked"}, code: 1, context: "revoked", user: "", codes: []string{"unauthorized"}},
		{name: "context of another cluster", args: []string{"--kubeconfig", kc, "--context", "other-cluster"}, code: 1, context: "other-cluster", user: "previewer", codes: []string{"access-denied"}, other: true},
		{name: "unknown context", args: []string{"--kubeconfig", kc, "--context", "absent"}, code: 1, user: "-", codes: []string{"kubeconfig-invalid"}},
		{name: "no kubeconfig and no in-cluster fallback", env: []string{"KUBECONFIG=" + filepath.Join(dir, "absent"), "KUBERNETES_SERVICE_HOST=127.0.0.1", "KUBERNETES_SERVICE_PORT=" + port},
			code: 1, user: "-", codes: []string{"kubeconfig-invalid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first *previewOutcome
			for _, inv := range e.invokers {
				res := e.run(t, inv.argv(append(append([]string{"preview"}, inputs...), tc.args...)...), tc.env...)
				reqs, elsewhere := lab.take(), other.take()
				if tc.other {
					reqs, elsewhere = elsewhere, reqs
				}
				if len(elsewhere) != 0 {
					t.Errorf("%s: requests reached the cluster of another context: %v", inv.name, requestSet(elsewhere))
				}
				r := decodePreview(t, res.stdout)
				if res.code != tc.code || r.Complete != tc.complete {
					t.Fatalf("%s: exit %d complete %v, want %d %v\nstderr: %s", inv.name, res.code, r.Complete, tc.code, tc.complete, res.stderr)
				}
				var got []string
				for _, d := range r.Errors {
					got = append(got, string(d.Code))
				}
				for _, c := range tc.codes {
					if !slices.Contains(got, c) {
						t.Errorf("%s: errors %v lack %s", inv.name, got, c)
					}
				}
				switch {
				case tc.context != "" && (r.Observation == nil || r.Observation.Context != tc.context):
					t.Errorf("%s: observation %+v, want context %s", inv.name, r.Observation, tc.context)
				case tc.user == "-" && len(reqs) != 0:
					t.Errorf("%s: an unselectable identity sent requests: %v", inv.name, requestSet(reqs))
				case tc.user != "-" && len(reqs) == 0:
					t.Errorf("%s: no request reached the selected cluster", inv.name)
				}
				if tc.user != "-" {
					checkRequests(t, reqs, tc.user)
				}
				readOnly(t, reqs)
				if r.Observation != nil {
					r.Observation.Start, r.Observation.End = time.Time{}, time.Time{}
				}
				norm, _ := json.Marshal(r)
				out := &previewOutcome{code: res.code, report: string(norm), stderr: unify(res.stderr), requests: requestSet(reqs)}
				if first == nil {
					first = out
					continue
				}
				if out.code != first.code || out.report != first.report || out.stderr != first.stderr || !slices.Equal(out.requests, first.requests) {
					t.Errorf("%s differs from %s:\n%+v\n%+v", inv.name, e.invokers[0].name, out, first)
				}
			}
		})
	}

	// kubectl does not pass its own flags to a plugin: a flag before the
	// plugin name is a kubectl error and the plugin does not run. Generic
	// kubectl flags after the command name are not preview flags.
	for _, inv := range e.invokers {
		for _, args := range [][]string{{"--namespace", "prod"}, {"-n", "prod"}, {"--as", "alice"}, {"--token", "previewer-token"}, {"--server", lab.srv.URL}} {
			res := e.run(t, inv.argv(append(append([]string{"preview"}, inputs...), args...)...), "KUBECONFIG="+kc)
			if res.code != 1 || res.stdout != "" || !strings.Contains(res.stderr, "flag provided but not defined") {
				t.Errorf("%s %v: exit %d stdout %q stderr %q", inv.name, args, res.code, res.stdout, res.stderr)
			}
		}
		if inv.name == "kubectl" {
			res := e.run(t, []string{inv.argv()[0], "--context", "nobody", "konstapel", "preview"}, "KUBECONFIG="+kc)
			if res.code == 0 || !strings.Contains(res.stderr, "flags cannot be placed before plugin name") {
				t.Errorf("kubectl flag before the plugin: exit %d stderr %q", res.code, res.stderr)
			}
		}
	}
	if reqs := append(lab.take(), other.take()...); len(reqs) != 0 {
		t.Errorf("a flag error reached a cluster: %v", requestSet(reqs))
	}
}

// ---- evidence --------------------------------------------------------------

type evidenceWorld struct {
	att     client.Client
	store   *attfake.Store
	api     *apiServer
	service *httptest.Server
	// serviceTokens are the bearer tokens the service received.
	mu       sync.Mutex
	received []string
	doc      []byte
	uid      string
}

func (w *evidenceWorld) takeReceived() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.received
	w.received = nil
	return r
}

// serviceReviews authenticates download service tokens only and authorizes
// with the same RBAC roles, as TokenReview and SubjectAccessReview do.
type serviceReviews struct{ authz *authorizer }

func (s serviceReviews) Authenticate(_ context.Context, token string) (authnv1.UserInfo, error) {
	u, ok := serviceTokens[token]
	if !ok {
		return authnv1.UserInfo{}, download.ErrUnauthenticated
	}
	return authnv1.UserInfo{Username: u, UID: "uid-" + u}, nil
}

func (s serviceReviews) Authorize(_ context.Context, u authnv1.UserInfo, a authzv1.ResourceAttributes) (bool, error) {
	return s.authz.allows(u.Username, a), nil
}

const attachmentManifest = `apiVersion: compliance.erenius.io/v1alpha1
kind: EvidenceAttachment
metadata:
  name: dc-north-2026
spec:
  document:
    title: DC North physical access control audit 2026
    mediaType: application/pdf
  source:
    issuer: Example Audit AB
  validity:
    validFrom: "2026-01-01T00:00:00Z"
    validUntil: "2027-01-01T00:00:00Z"
  scope:
    description: DC North halls A and B
  associations:
    - binding: {name: baseline-audit}
      catalogDigest: sha256:64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb
      controls:
        - id: pe-3
`

func newEvidenceWorld(t *testing.T, dir string) *evidenceWorld {
	w := &evidenceWorld{doc: []byte("%PDF-1.7 DC North physical access control audit 2026"), uid: "uid-att-1"}
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	a := &v1alpha1.EvidenceAttachment{}
	if err := yaml.UnmarshalStrict([]byte(attachmentManifest), a); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(w.doc)
	a.UID = types.UID(w.uid)
	a.Spec.Document.SHA256, a.Spec.Document.Size = "sha256:"+hex.EncodeToString(sum[:]), int64(len(w.doc))
	a.Spec.Associations[0].Binding.UID = "uid-binding-1"
	a.Spec.RegisteredBy = &v1alpha1.Requester{Username: "registrar", UID: "uid-registrar"}
	a.Status.Storage = &v1alpha1.AttachmentStorage{Destination: &v1alpha1.DestinationReference{Name: "primary", UID: "dest-uid"}, DestinationID: "dest-uid"}
	w.att = fake.NewClientBuilder().WithScheme(s).WithObjects(a).WithStatusSubresource(&v1alpha1.EvidenceAttachment{}).Build()
	if got := w.record(t); string(got.UID) != w.uid || got.Status.Storage == nil {
		t.Fatalf("seeded record %+v", got)
	}
	clock := func() time.Time { return time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC) }
	w.store = attfake.New(clock)
	w.store.Dest.ID = "dest-uid"
	authz := newAuthorizer(t)
	w.api = newAPIServer(t, authz, previewWorld(t), w.att)
	srv := &download.Server{Reader: w.att, Reviews: serviceReviews{authz}, TempDir: t.TempDir(), Cluster: "kube-system:cluster-1", Now: clock,
		AttachmentStores: func(context.Context, v1alpha1.DestinationReference) (attachments.Store, error) { return w.store, nil }}
	h := srv.Handler()
	w.service = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.mu.Lock()
		w.received = append(w.received, token)
		w.mu.Unlock()
		h.ServeHTTP(rw, r)
	}))
	t.Cleanup(w.service.Close)
	for name, content := range map[string][]byte{
		"attachment.yaml": []byte(attachmentManifest), "doc.pdf": w.doc,
		"ca.crt":         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.service.Certificate().Raw}),
		"uploader.token": []byte("svc-uploader-token\n"), "auditor.token": []byte("svc-auditor-token"), "svc-reader.token": []byte("svc-reader-token"),
		"kubeconfig.token": []byte("reader-token"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func (w *evidenceWorld) record(t *testing.T) *v1alpha1.EvidenceAttachment {
	t.Helper()
	a := &v1alpha1.EvidenceAttachment{}
	if err := w.att.Get(context.Background(), client.ObjectKey{Name: "dc-north-2026"}, a); err != nil {
		t.Fatal(err)
	}
	return a
}

// recordCommitment stands in for the controller after the upload.
func (w *evidenceWorld) recordCommitment(t *testing.T) {
	t.Helper()
	a := w.record(t)
	r, err := w.store.Committed(context.Background(), attachments.Ref{ClusterID: "kube-system:cluster-1", UID: w.uid})
	if err != nil {
		t.Fatal(err)
	}
	a.Status.Storage.Commitment = &v1alpha1.AttachmentCommitment{ManifestKey: r.ManifestKey, DocumentKey: r.DocumentKey, DocumentVersionID: r.DocumentVersionID,
		SHA256: r.Document.SHA256, Size: r.Document.Size, SpecDigest: r.SpecDigest, Uploader: v1alpha1.Requester{Username: r.Uploader.Username, UID: r.Uploader.UID},
		CommittedAt: metav1.NewTime(r.CommittedAt), Retention: metav1.Duration{Duration: r.Retention}, ExpiresAt: metav1.NewTime(r.ExpiresAt)}
	if err := w.att.Status().Update(context.Background(), a); err != nil {
		t.Fatal(err)
	}
}

// TestEvidenceCallerAccess: evidence uses the caller's selected kubeconfig
// identity for the API and only the --token-file token for the download
// service, under each entry point with the same output. Metadata access
// (the reader role) does not permit an upload or a download, a kubeconfig
// token is not a service token, and a denied API read sends nothing to the
// service. Every request uses the cluster scope.
func TestEvidenceCallerAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	e := buildEntryPoints(t)
	dir := t.TempDir()
	w := newEvidenceWorld(t, dir)
	other := newAPIServer(t, &authorizer{roles: w.api.authz.roles}, previewWorld(t), w.att)
	kc := writeKubeconfig(t, filepath.Join(dir, "kubeconfig"), w.api.srv, other.srv, "reader")
	p := func(name string) string { return filepath.Join(dir, name) }
	transfer := func(op, token string, extra ...string) []string {
		return append([]string{"evidence", op, "dc-north-2026", "--uid", w.uid, "--server", w.service.URL, "--ca-file", p("ca.crt"), "--token-file", p(token)}, extra...)
	}
	attempts := func() int { return w.store.Attempts(attachments.Ref{ClusterID: "kube-system:cluster-1", UID: w.uid}) }

	type step struct {
		name string
		args []string
		env  []string
		code int
		// out and errs must be in the combined output.
		out []string
		// user is the effective API user of every request; "-" for none.
		user string
		// service is the number of service requests; tokens they carry
		// must be in serviceTokens unless kubeToken is set.
		service   int
		kubeToken bool
		other     bool
		// perInvoker replaces the per-invoker output path in the output.
		perInvoker func(i int) []string
	}
	steps := []step{
		{name: "status, explicit kubeconfig and context", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--context", "reader"}, out: []string{"UID:           " + w.uid}, user: "reader"},
		{name: "status, KUBECONFIG and current context", args: []string{"evidence", "status", "dc-north-2026", "-o", "json"}, env: []string{"KUBECONFIG=" + kc}, out: []string{`"uid": "` + w.uid + `"`}, user: "reader"},
		{name: "status, kubeconfig impersonation", args: []string{"evidence", "status", "dc-north-2026", "--context", "as-alice"}, env: []string{"KUBECONFIG=" + kc}, out: []string{"Name:          dc-north-2026"}, user: "alice"},
		{name: "status, forbidden", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--context", "nobody"}, code: 1,
			out: []string{"EvidenceAttachment dc-north-2026: forbidden; this needs get on evidenceattachments (konstapel-evidence-attachment-reader)"}, user: "nobody"},
		{name: "status, no credentials", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--context", "anonymous"}, code: 1,
			out: []string{"the kubeconfig credentials were not accepted"}, user: ""},
		{name: "status, rejected credentials", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--context", "revoked"}, code: 1,
			out: []string{"the kubeconfig credentials were not accepted"}, user: ""},
		{name: "status, context of another cluster", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--context", "other-cluster"}, code: 1,
			out: []string{"forbidden"}, user: "previewer", other: true},
		{name: "status, unknown context", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--context", "absent"}, code: 1,
			out: []string{"select one with --kubeconfig or KUBECONFIG, and a context with --context"}, user: "-"},
		{name: "status, no kubeconfig", args: []string{"evidence", "status", "dc-north-2026"}, env: []string{"KUBECONFIG=" + p("absent")}, code: 1,
			out: []string{"select one with --kubeconfig or KUBECONFIG"}, user: "-"},
		{name: "status, namespace flag", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "-n", "team-a"}, code: 1,
			out: []string{"flag provided but not defined: -n"}, user: "-"},
		{name: "status, impersonation flag", args: []string{"evidence", "status", "dc-north-2026", "--kubeconfig", kc, "--as", "alice"}, code: 1,
			out: []string{"flag provided but not defined: -as"}, user: "-"},
		{name: "register, dry run", args: []string{"evidence", "register", "-f", p("attachment.yaml"), "--document", p("doc.pdf"), "--dry-run", "--kubeconfig", kc, "--context", "registrar"},
			out: []string{"nothing was created", "uid: uid-binding-1"}, user: "registrar"},
		{name: "register, no binding read", args: []string{"evidence", "register", "-f", p("attachment.yaml"), "--document", p("doc.pdf"), "--dry-run", "--kubeconfig", kc, "--context", "reader"}, code: 1,
			out: []string{"ComplianceBinding baseline-audit: forbidden; this needs read access to compliancebindings"}, user: "reader"},
		{name: "register, no create", args: []string{"evidence", "register", "-f", p("attachment.yaml"), "--document", p("doc.pdf"), "--dry-run", "--kubeconfig", kc, "--context", "viewer"}, code: 1,
			out: []string{"forbidden; this needs konstapel-evidence-attachment-registrar"}, user: "viewer"},
		{name: "upload, API read denied", args: append(transfer("upload", "uploader.token", "--file", p("doc.pdf")), "--kubeconfig", kc, "--context", "nobody"), code: 1,
			out: []string{"forbidden; this needs get on evidenceattachments (konstapel-evidence-attachment-uploader)"}, user: "nobody"},
		{name: "upload, metadata access only", args: append(transfer("upload", "svc-reader.token", "--file", p("doc.pdf")), "--kubeconfig", kc), code: 1,
			out: []string{"upload failed: 403", "konstapel-evidence-attachment-uploader"}, user: "reader", service: 1},
		{name: "upload, kubeconfig token as service token", args: append(transfer("upload", "kubeconfig.token", "--file", p("doc.pdf")), "--kubeconfig", kc), code: 1,
			out: []string{"upload failed: 401"}, user: "reader", service: 1, kubeToken: true},
		{name: "upload", args: append(transfer("upload", "uploader.token", "--file", p("doc.pdf")), "--kubeconfig", kc),
			out: []string{"evidenceattachment/dc-north-2026 committed", "uploader: platform-uploader"}, user: "reader", service: 1},
	}
	commitment := len(steps)
	steps = append(steps,
		step{name: "download, metadata access only", code: 1, out: []string{"download failed: 403", "konstapel-evidence-attachment-downloader"}, user: "reader", service: 1,
			perInvoker: func(i int) []string {
				return append(transfer("download", "svc-reader.token", "--output", p(fmt.Sprintf("denied-%d.pdf", i))), "--kubeconfig", kc)
			}},
		step{name: "download, kubeconfig token as service token", code: 1, out: []string{"download failed: 401"}, user: "reader", service: 1, kubeToken: true,
			perInvoker: func(i int) []string {
				return append(transfer("download", "kubeconfig.token", "--output", p(fmt.Sprintf("unauthenticated-%d.pdf", i))), "--kubeconfig", kc)
			}},
		step{name: "download, API read denied", code: 1, out: []string{"forbidden; this needs get on evidenceattachments (konstapel-evidence-attachment-downloader)"}, user: "nobody",
			perInvoker: func(i int) []string {
				return append(transfer("download", "auditor.token", "--output", p(fmt.Sprintf("api-denied-%d.pdf", i))), "--kubeconfig", kc, "--context", "nobody")
			}},
		step{name: "download", out: []string{"verified against evidenceattachment/dc-north-2026"}, user: "reader", service: 1,
			perInvoker: func(i int) []string {
				return append(transfer("download", "auditor.token", "--output", p(fmt.Sprintf("copy-%d.pdf", i))), "--kubeconfig", kc)
			}},
	)

	for i, st := range steps {
		if i == commitment {
			w.recordCommitment(t)
		}
		t.Run(st.name, func(t *testing.T) {
			var first *result
			before := attempts()
			for n, inv := range e.invokers {
				args := st.args
				if st.perInvoker != nil {
					args = st.perInvoker(n)
				}
				res := e.run(t, inv.argv(args...), st.env...)
				reqs, elsewhere, received := w.api.take(), other.take(), w.takeReceived()
				if st.other {
					reqs, elsewhere = elsewhere, reqs
				}
				combined := res.stdout + res.stderr
				if res.code != st.code {
					t.Fatalf("%s: exit %d, want %d\n%s", inv.name, res.code, st.code, combined)
				}
				for _, want := range st.out {
					if !strings.Contains(combined, want) {
						t.Errorf("%s: output lacks %q:\n%s", inv.name, want, combined)
					}
				}
				if len(elsewhere) != 0 {
					t.Errorf("%s: requests reached the cluster of another context: %v", inv.name, requestSet(elsewhere))
				}
				switch {
				case st.user == "-" && len(reqs) != 0:
					t.Errorf("%s: an unselectable identity sent requests: %v", inv.name, requestSet(reqs))
				case st.user != "-" && len(reqs) == 0:
					t.Errorf("%s: no request reached the selected cluster", inv.name)
				}
				if st.user != "-" {
					checkRequests(t, reqs, st.user)
				}
				for _, r := range reqs {
					if r.Namespace != "" {
						t.Errorf("%s: %s %s is namespaced; EvidenceAttachments and bindings are cluster-scoped", inv.name, r.Method, r.Path)
					}
					if r.Verb == "create" && !strings.Contains(r.Query, "dryRun=All") {
						t.Errorf("%s: a dry run created a record: %s?%s", inv.name, r.Path, r.Query)
					}
				}
				if len(received) != st.service {
					t.Errorf("%s: %d download service requests, want %d", inv.name, len(received), st.service)
				}
				for _, tok := range received {
					if _, ok := serviceTokens[tok]; !ok && !st.kubeToken {
						t.Errorf("%s: the download service received a token that is not a service token", inv.name)
					}
					if _, ok := kubeTokens[tok]; ok && !st.kubeToken {
						t.Errorf("%s: a kubeconfig token reached the download service", inv.name)
					}
				}
				out := result{res.code, unify(res.stdout), unify(res.stderr)}
				if st.perInvoker != nil {
					out.stdout = strings.ReplaceAll(out.stdout, fmt.Sprintf("-%d.pdf", n), "-N.pdf")
					out.stderr = strings.ReplaceAll(out.stderr, fmt.Sprintf("-%d.pdf", n), "-N.pdf")
					if path := args[slices.Index(args, "--output")+1]; st.code != 0 {
						if _, err := os.Stat(path); !os.IsNotExist(err) {
							t.Errorf("%s: a refused download wrote %s", inv.name, path)
						}
					} else if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, w.doc) {
						t.Errorf("%s: downloaded %q, %v", inv.name, got, err)
					}
				}
				if first == nil {
					first = &out
					continue
				}
				if out != *first {
					t.Errorf("%s differs from %s:\n%+v\n%+v", inv.name, e.invokers[0].name, out, *first)
				}
			}
			if st.name != "upload" && attempts() != before {
				t.Errorf("a refused transfer reached storage")
			}
		})
	}
}

// ---- replay ----------------------------------------------------------------

// replayPackage exports the saved capture's closure, with its frozen
// evaluation inputs when frozen is set (as in cmd/konstapel's replay tests).
func replayPackage(t *testing.T, frozen bool) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "testdata/assessments/kyverno-1.19.2-background/capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(raw, installed.Registry())
	if err != nil {
		t.Fatal(err)
	}
	c, err := doc.V2()
	if err != nil {
		t.Fatal(err)
	}
	// The capture was recorded against the vendored tree before it declared
	// a named baseline: export it from that historical tree.
	for _, k := range c.Contributions {
		if k.BundleDigest != vendoredtest.HistoricalDigest {
			t.Fatalf("the saved capture names %s, not the historical vendored digest", k.BundleDigest)
		}
	}
	root = vendoredtest.HistoricalRoot(t, root)
	const age = 2 * time.Hour
	ev, err := kyverno.Evaluate(kyverno.EvaluationInput{Capture: c, MaxEvidenceAge: age}, c.Window.Closed)
	if err != nil {
		t.Fatal(err)
	}
	var inputs *collector.EvaluationInputs
	if frozen {
		in := collector.FreezeEvaluationInputs(age, []collector.Boundary{})
		inputs = &in
	}
	var nsUIDs []string
	for _, s := range c.Subjects {
		if !slices.Contains(nsUIDs, string(s.NamespaceUID)) {
			nsUIDs = append(nsUIDs, string(s.NamespaceUID))
		}
	}
	run := publication.RunRef{ClusterID: c.Cluster, BindingUID: "binding-uid", RunUID: "run-uid"}
	out := filepath.Join(t.TempDir(), "package")
	if _, err := collector.Export(context.Background(), collector.ExportRequest{Root: root, Out: out, Run: run,
		Scope:                publication.Scope{Kind: publication.ScopeBinding, ClusterID: c.Cluster, BindingUID: run.BindingUID, NamespaceUIDs: nsUIDs, Revision: "scope-1"},
		BindingConfiguration: "binding-config-1", Capture: c, Evaluation: ev, Inputs: inputs}); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestReplayIsOffline: replay gives the same report and exit status under
// each entry point and sends no request, although the kubeconfig, the
// in-cluster variables and every proxy variable lead to a recording server.
// Replay has no Kubernetes flag.
func TestReplayIsOffline(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	e := buildEntryPoints(t)
	var mu sync.Mutex
	var hits []string
	rec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.Host+r.URL.String())
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
	}))
	defer rec.Close()
	kc := writeKubeconfig(t, filepath.Join(t.TempDir(), "kubeconfig"), rec, rec, "reader")
	port := rec.URL[strings.LastIndex(rec.URL, ":")+1:]
	env := []string{"KUBECONFIG=" + kc, "KUBERNETES_SERVICE_HOST=127.0.0.1", "KUBERNETES_SERVICE_PORT=" + port,
		"HTTP_PROXY=" + rec.URL, "HTTPS_PROXY=" + rec.URL, "ALL_PROXY=" + rec.URL, "http_proxy=" + rec.URL, "https_proxy=" + rec.URL, "NO_PROXY="}
	for _, tc := range []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"frozen inputs", []string{"--package", replayPackage(t, true)}, usercmd.ExitReplayRecomputed, `"status": "Recomputed"`},
		{"earlier package", []string{"--package", replayPackage(t, false)}, usercmd.ExitReplayUnavailable, `"status": "Unavailable"`},
		{"kubeconfig flag", []string{"--package", t.TempDir(), "--kubeconfig", kc}, usercmd.ExitReplayFailed, ""},
		{"context flag", []string{"--package", t.TempDir(), "--context", "reader"}, usercmd.ExitReplayFailed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first *result
			for _, inv := range e.invokers {
				res := e.run(t, inv.argv(append([]string{"replay"}, tc.args...)...), env...)
				if res.code != tc.code || !strings.Contains(res.stdout, tc.out) {
					t.Fatalf("%s: exit %d, want %d\n%s\n%s", inv.name, res.code, tc.code, res.stdout, res.stderr)
				}
				out := result{res.code, res.stdout, unify(res.stderr)}
				if first == nil {
					first = &out
				} else if out != *first {
					t.Errorf("%s differs from %s:\n%+v\n%+v", inv.name, e.invokers[0].name, out, *first)
				}
			}
		})
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 0 {
		t.Fatalf("replay sent requests: %v", hits)
	}
}
