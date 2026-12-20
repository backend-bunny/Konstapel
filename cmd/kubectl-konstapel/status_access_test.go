package main

// add-kubectl-plugin 2.1: `status` reads through both entry points and the
// real kubectl with the caller's credentials, on the recording API server of
// access_test.go. RBAC comes from the documented status reader roles
// (docs/examples/status/reader-rbac.yaml) and the shipped compliance viewer
// role (config/rbac/compliance-viewer.yaml).

import (
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// statusWorld: deny-prod references two runs (latest run-2, current basis
// run-1); audit-all references run-9 by a UID that its name no longer has.
func statusWorld(t *testing.T) map[string][]map[string]any {
	binding := func(name, uid, latest, latestUID, basis, basisUID string) map[string]any {
		return obj(t, fmt.Sprintf(`{apiVersion: compliance.erenius.io/v1alpha1, kind: ComplianceBinding,
  metadata: {name: %s, uid: %s, resourceVersion: "20", generation: 2,
    managedFields: [{manager: konstapel-assessments, operation: Update, apiVersion: compliance.erenius.io/v1alpha1, fieldsType: FieldsV1, fieldsV1: {"f:status": {}}}]},
  spec: {profileRef: {name: baseline}, namespaceSelector: {}, mode: Audit, enforcementEpoch: 1, %s},
  status: {observedGeneration: 2, assessment: {latestRun: {name: %s, uid: %s},
    current: {evidence: {completeness: Complete, expected: 1, attributable: 1, missing: 0, rejected: 0, unresolved: 0},
      outcomes: {pass: 1, fail: 0, error: 0, skip: 0, acceptedRisk: 0, notApplicable: 0, unknown: 0},
      evaluatedAt: "2026-12-18T09:00:00Z",
      basis: {source: LastAssessment, state: Expired, run: {name: %s, uid: %s}}}}}}`, name, uid, assessmentDefaults, latest, latestUID, basis, basisUID))
	}
	run := func(name, uid, binding, bindingUID string) map[string]any {
		return obj(t, fmt.Sprintf(`{apiVersion: compliance.erenius.io/v1alpha1, kind: AssessmentRun,
  metadata: {name: %s, uid: %s, resourceVersion: "30"},
  spec: {bindingRef: {name: %s}, scope: Binding},
  status: {phase: Completed, binding: {name: %s, uid: %s}}}`, name, uid, binding, binding, bindingUID))
	}
	return map[string][]map[string]any{
		pathBindings: {
			binding("audit-all", "b-audit-all", "run-9", "r-9", "run-9", "r-9"),
			binding("deny-prod", "b-deny-prod", "run-2", "r-2", "run-1", "r-1"),
		},
		pathRuns: {
			run("run-1", "r-1", "deny-prod", "b-deny-prod"),
			run("run-2", "r-2", "deny-prod", "b-deny-prod"),
			run("run-9", "r-9-replacement", "audit-all", "b-audit-all"),
		},
	}
}

func statusAuthorizer(t *testing.T) *authorizer {
	roles := loadRoles(t, "../../config/rbac/compliance-viewer.yaml", "../../docs/examples/status/reader-rbac.yaml")
	roles["impersonate-alice"] = grant{rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"users"}, ResourceNames: []string{"alice"}, Verbs: []string{"impersonate"}}}}
	roles["run-getter"] = grant{rules: []rbacv1.PolicyRule{{APIGroups: []string{group}, Resources: []string{"assessmentruns"}, Verbs: []string{"get"}}}}
	return &authorizer{roles: roles, bindings: map[string][]string{
		"status-reader": {"konstapel-status-reader"},
		"named-reader":  {"konstapel-status-binding-reader", "run-getter"},
		"viewer":        {"konstapel-compliance-viewer"},
		"operator":      {"impersonate-alice"},
		"alice":         {"konstapel-status-reader"},
		// The optional grant of docs/examples/status/reader-rbac.yaml.
		"run-lister": {"konstapel-status-reader", "konstapel-status-run-lister"},
	}}
}

// TestStatusReaderOptionalRunList: the default status reader role gives get
// only on runs. The optional role of the same file adds only list on runs.
func TestStatusReaderOptionalRunList(t *testing.T) {
	a := statusAuthorizer(t)
	can := func(user, verb, res string) bool {
		return a.allows(user, authzv1.ResourceAttributes{Group: group, Resource: res, Verb: verb})
	}
	for _, tc := range []struct {
		user, verb, res string
		want            bool
	}{
		{"status-reader", "get", "assessmentruns", true},
		{"status-reader", "list", "assessmentruns", false},
		{"run-lister", "get", "assessmentruns", true},
		{"run-lister", "list", "assessmentruns", true},
		{"run-lister", "watch", "assessmentruns", false},
		{"run-lister", "delete", "assessmentruns", false},
		{"run-lister", "list", "compliancebindings", true},
	} {
		if got := can(tc.user, tc.verb, tc.res); got != tc.want {
			t.Errorf("%s %s %s = %v, want %v", tc.user, tc.verb, tc.res, got, tc.want)
		}
	}
}

// withoutReadTime removes the read time, the only output that depends on
// when each program ran.
func withoutReadTime(s string) string {
	lines := strings.Split(s, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.HasPrefix(l, "Read at: ") }), "\n")
}

// TestStatusCallerAccess: status sends only the bounded get and list
// requests of the selected view as the selected kubeconfig identity, with
// the same output and exit status under each entry point. A named view needs
// no list permission. Denied, missing, unauthenticated and replaced reads are
// explicit errors with exit status 1, and authorized information stays in
// the report. No request uses a namespace, discovery, a write or another
// resource.
func TestStatusCallerAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	e := buildEntryPoints(t)
	lab := newAPIServer(t, statusAuthorizer(t), statusWorld(t), nil)
	other := newAPIServer(t, &authorizer{}, statusWorld(t), nil)
	kc := writeKubeconfig(t, filepath.Join(t.TempDir(), "kubeconfig"), lab.srv, other.srv, "status-reader")

	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		user     string
		requests []string // verb resource name, in order
		stdout   []string
		absent   []string
	}{
		{name: "overview", args: []string{"--context", "status-reader"}, user: "status-reader",
			requests: []string{"list compliancebindings "},
			stdout:   []string{"NAME", "audit-all  ", "deny-prod  "},
			absent:   []string{"AssessmentRun", "Error"}},
		{name: "binding", args: []string{"binding", "deny-prod", "--context", "status-reader"}, user: "status-reader",
			requests: []string{"get compliancebindings deny-prod", "get assessmentruns run-2", "get assessmentruns run-1"},
			stdout:   []string{"ComplianceBinding deny-prod", "run-2  latestRun", "run-1  currentBasis"},
			absent:   []string{"Error"}},
		{name: "run", args: []string{"run", "run-1", "--context", "status-reader"}, user: "status-reader",
			requests: []string{"get assessmentruns run-1"}, stdout: []string{"AssessmentRun run-1 (historical record"}, absent: []string{"ComplianceBinding"}},
		{name: "named binding without list permission", args: []string{"binding", "deny-prod", "--context", "named-reader"}, user: "named-reader",
			requests: []string{"get compliancebindings deny-prod", "get assessmentruns run-2", "get assessmentruns run-1"},
			stdout:   []string{"ComplianceBinding deny-prod", "run-2  latestRun", "run-1  currentBasis"}, absent: []string{"Error"}},
		{name: "overview without list permission", args: []string{"--context", "named-reader"}, code: 1, user: "named-reader",
			requests: []string{"list compliancebindings "},
			stdout:   []string{"Error: Forbidden: list ComplianceBinding: this needs list on compliancebindings", "Query: INCOMPLETE"},
			absent:   []string{"No ComplianceBindings"}},
		{name: "binding outside the named permission", args: []string{"binding", "audit-all", "--context", "named-reader"}, code: 1, user: "named-reader",
			requests: []string{"get compliancebindings audit-all"}, stdout: []string{"Error: Forbidden: get ComplianceBinding audit-all"}},
		{name: "runs forbidden keep the binding", args: []string{"binding", "deny-prod", "--context", "viewer"}, code: 1, user: "viewer",
			requests: []string{"get compliancebindings deny-prod", "get assessmentruns run-2", "get assessmentruns run-1"},
			stdout: []string{"ComplianceBinding deny-prod", "Error: Forbidden: get AssessmentRun run-2 (latestRun)",
				"Error: Forbidden: get AssessmentRun run-1 (currentBasis)", "Query: INCOMPLETE"}},
		{name: "replaced run", args: []string{"binding", "audit-all", "--context", "status-reader"}, code: 1, user: "status-reader",
			requests: []string{"get compliancebindings audit-all", "get assessmentruns run-9"},
			stdout:   []string{"ComplianceBinding audit-all", "Error: Replaced: get AssessmentRun run-9 (latestRun, currentBasis): the name resolves to UID r-9-replacement, not the recorded UID r-9"},
			absent:   []string{"AssessmentRun run-9 (uid"}},
		{name: "binding not found", args: []string{"binding", "absent", "--context", "status-reader"}, code: 1, user: "status-reader",
			requests: []string{"get compliancebindings absent"}, stdout: []string{"Error: NotFound: get ComplianceBinding absent"}},
		{name: "no roles", args: []string{"run", "run-1", "--context", "nobody"}, code: 1, user: "nobody",
			requests: []string{"get assessmentruns run-1"}, stdout: []string{"Error: Forbidden: get AssessmentRun run-1"}},
		{name: "rejected credentials", args: []string{"run", "run-1", "--context", "revoked"}, code: 1, user: "",
			requests: []string{"get assessmentruns run-1"}, stdout: []string{"Error: Unauthorized: get AssessmentRun run-1"}},
		{name: "kubeconfig impersonation", args: []string{"binding", "deny-prod", "--context", "as-alice"}, user: "alice",
			requests: []string{"get compliancebindings deny-prod", "get assessmentruns run-2", "get assessmentruns run-1"}, absent: []string{"Error"}},
		{name: "unknown context", args: []string{"--context", "absent"}, code: 1, user: "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first *result
			for _, inv := range e.invokers {
				res := e.run(t, inv.argv(append(append([]string{"status"}, tc.args...), "--kubeconfig", kc)...))
				reqs := lab.take()
				if o := other.take(); len(o) != 0 {
					t.Errorf("%s: requests reached the cluster of another context: %v", inv.name, requestSet(o))
				}
				if res.code != tc.code {
					t.Fatalf("%s: exit %d, want %d\nstdout: %s\nstderr: %s", inv.name, res.code, tc.code, res.stdout, res.stderr)
				}
				var got []string
				for _, r := range reqs {
					got = append(got, r.Verb+" "+r.Resource+" "+r.Name)
					if r.Resource != "compliancebindings" && r.Resource != "assessmentruns" {
						t.Errorf("%s: a request for another resource or discovery: %s %s", inv.name, r.Method, r.Path)
					}
					// Only the page size and the request timeout: no watch,
					// selector or dry run.
					q, _ := url.ParseQuery(r.Query)
					for k := range q {
						if k != "timeout" && !(k == "limit" && r.Verb == "list") {
							t.Errorf("%s: unexpected query %s?%s", inv.name, r.Path, r.Query)
						}
					}
					if r.Verb == "list" && q.Get("limit") != "500" {
						t.Errorf("%s: the list is not paged: %s?%s", inv.name, r.Path, r.Query)
					}
				}
				if tc.user == "-" {
					if len(reqs) != 0 || res.stdout != "" || !strings.Contains(res.stderr, "kubeconfig") {
						t.Errorf("%s: unselectable context: requests %v stdout %q stderr %q", inv.name, got, res.stdout, res.stderr)
					}
				} else if !slices.Equal(got, tc.requests) {
					t.Errorf("%s: requests %q, want %q", inv.name, got, tc.requests)
				}
				if tc.user != "-" {
					checkRequests(t, reqs, tc.user)
				}
				readOnly(t, reqs)
				for _, s := range tc.stdout {
					if !strings.Contains(res.stdout, s) {
						t.Errorf("%s: stdout lacks %q:\n%s", inv.name, s, res.stdout)
					}
				}
				for _, s := range tc.absent {
					if strings.Contains(res.stdout, s) {
						t.Errorf("%s: stdout has %q:\n%s", inv.name, s, res.stdout)
					}
				}
				if tc.code == 1 && tc.user != "-" && !strings.Contains(res.stderr, "status is incomplete") {
					t.Errorf("%s: stderr %q", inv.name, res.stderr)
				}
				norm := result{code: res.code, stdout: withoutReadTime(res.stdout), stderr: unify(res.stderr)}
				if first == nil {
					first = &norm
					continue
				}
				if norm != *first {
					t.Errorf("%s differs from %s:\n%+v\n%+v", inv.name, e.invokers[0].name, norm, *first)
				}
			}
		})
	}
}
