package usercmd

// add-kubectl-plugin 2.1: the read layer of `konstapel status` against a fake
// Kubernetes API that records every call. The entry-point and RBAC behavior
// through the built programs and the real kubectl is in
// cmd/kubectl-konstapel/status_access_test.go.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

var statusNow = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func statusBinding(name, uid string, a *v1alpha1.BindingAssessmentStatus) *v1alpha1.ComplianceBinding {
	return &v1alpha1.ComplianceBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid), Generation: 3},
		Spec:       v1alpha1.ComplianceBindingSpec{Mode: v1alpha1.ModeAudit},
		Status:     v1alpha1.ComplianceBindingStatus{ObservedGeneration: 3, Assessment: a},
	}
}

func statusRun(name, uid, binding, bindingUID string) *v1alpha1.AssessmentRun {
	r := &v1alpha1.AssessmentRun{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid)},
		Spec:       v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: binding}, Scope: v1alpha1.RunScopeBinding},
		Status:     v1alpha1.AssessmentRunStatus{Phase: v1alpha1.RunCompleted},
	}
	if bindingUID != "" {
		r.Status.Binding = &v1alpha1.ResolvedBinding{Name: binding, UID: bindingUID}
	}
	return r
}

func ref(name, uid string) *v1alpha1.RunReference {
	return &v1alpha1.RunReference{Name: name, UID: uid}
}

func assessmentOf(latest, basis *v1alpha1.RunReference, state v1alpha1.CurrentBasisState) *v1alpha1.BindingAssessmentStatus {
	a := &v1alpha1.BindingAssessmentStatus{LatestRun: latest}
	if state != "" {
		a.Current = &v1alpha1.CurrentEvidence{EvaluatedAt: metav1.NewTime(statusNow.Add(-time.Minute)),
			Basis: &v1alpha1.CurrentBasis{Source: v1alpha1.CurrentBasisLastAssessment, State: state, Run: basis}}
	}
	return a
}

// fakeAPI is a recording reader. fail maps "verb kind name" (name empty for
// a list) to the error that call returns; pages, when set, serves the
// binding list in those pages instead of the fake store.
type fakeAPI struct {
	t     *testing.T
	c     client.Client
	mu    sync.Mutex
	calls []string
	fail  map[string]error
	pages [][]v1alpha1.ComplianceBinding
}

func newFakeAPI(t *testing.T, objs ...client.Object) *fakeAPI {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	f := &fakeAPI{t: t, fail: map[string]error{}}
	write := func(verb string) error {
		t.Errorf("status sent a %s request", verb)
		return errors.New("no writes")
	}
	f.c = fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := f.record(ctx, "get", obj, key.Name); err != nil {
				return err
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := f.record(ctx, "list", list, ""); err != nil {
				return err
			}
			o := (&client.ListOptions{}).ApplyOptions(opts)
			if o.Limit != statusListChunk {
				t.Errorf("list limit %d, want %d", o.Limit, statusListChunk)
			}
			if f.pages == nil {
				return c.List(ctx, list, opts...)
			}
			i := 0
			if o.Continue != "" {
				fmt.Sscanf(o.Continue, "page-%d", &i)
			}
			if e := f.fail[fmt.Sprintf("list page %d", i)]; e != nil {
				return e
			}
			l := list.(*v1alpha1.ComplianceBindingList)
			l.Items = slices.Clone(f.pages[i])
			if i+1 < len(f.pages) {
				l.Continue = fmt.Sprintf("page-%d", i+1)
			}
			return nil
		},
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return write("create")
		},
		Update: func(context.Context, client.WithWatch, client.Object, ...client.UpdateOption) error {
			return write("update")
		},
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			return write("patch")
		},
		Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
			return write("delete")
		},
		DeleteAllOf: func(context.Context, client.WithWatch, client.Object, ...client.DeleteAllOfOption) error {
			return write("deletecollection")
		},
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return write("status update")
		},
		SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
			return write("status patch")
		},
	}).Build()
	return f
}

func (f *fakeAPI) record(ctx context.Context, verb string, obj runtime.Object, name string) error {
	if _, ok := ctx.Deadline(); !ok {
		f.t.Errorf("%s %s has no deadline", verb, name)
	}
	kind := strings.TrimSuffix(fmt.Sprintf("%T", obj), "List")
	kind = kind[strings.LastIndex(kind, ".")+1:]
	call := strings.TrimSpace(verb + " " + kind + " " + name)
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	return f.fail[call]
}

func runStatus(t *testing.T, f *fakeAPI, args ...string) (int, string, string, *StatusObservation) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := Env{Stdout: &out, Stderr: &errOut, Now: func() time.Time { return statusNow }}
	s := &statusCmd{now: env.Now, requestTimeout: 5 * time.Second}
	view, target, err := statusQuery(args)
	if err != nil {
		t.Fatal(err)
	}
	o := s.read(context.Background(), f.c, view, target)
	// The read tests check the verbose text. The layout of the compact text has its own tests.
	code := report(env, o, "text", true)
	return code, out.String(), errOut.String(), o
}

func forbidden(kind, name string) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: strings.ToLower(kind) + "s"}, name, errors.New("RBAC: denied"))
}

func notFound(kind, name string) error {
	return apierrors.NewNotFound(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: strings.ToLower(kind) + "s"}, name)
}

type wantRun struct {
	name  string
	roles []RunRole
	read  bool
}

// TestStatusReads: each view sends only the bounded reads the design names,
// verifies run identity, and records every failure as an explicit error.
func TestStatusReads(t *testing.T) {
	b := func(a *v1alpha1.BindingAssessmentStatus) *v1alpha1.ComplianceBinding {
		return statusBinding("prod", "b-prod", a)
	}
	run := func(name, uid string) *v1alpha1.AssessmentRun { return statusRun(name, uid, "prod", "b-prod") }
	timeout := fmt.Errorf("Get \"https://api/run-2\": %w", context.DeadlineExceeded)
	for _, tc := range []struct {
		name     string
		objs     []client.Object
		pages    [][]v1alpha1.ComplianceBinding
		fail     map[string]error
		args     []string
		calls    []string
		bindings []string
		runs     []wantRun
		errs     []ReadErrorReason
		stdout   []string
	}{
		{name: "overview", objs: []client.Object{statusBinding("zeta", "b-z", nil), statusBinding("alpha", "b-a", nil), run("run-1", "r-1")},
			calls: []string{"list ComplianceBinding"}, bindings: []string{"alpha", "zeta"},
			stdout: []string{"ComplianceBinding alpha (uid b-a, generation 3)\n", "ComplianceBinding zeta (uid b-z, generation 3)\n"}},
		{name: "overview empty", calls: []string{"list ComplianceBinding"}, stdout: []string{"No ComplianceBindings."}},
		{name: "overview pages", pages: [][]v1alpha1.ComplianceBinding{{*statusBinding("b", "1", nil)}, {*statusBinding("a", "2", nil)}},
			calls: []string{"list ComplianceBinding", "list ComplianceBinding"}, bindings: []string{"a", "b"}},
		{name: "overview second page fails", pages: [][]v1alpha1.ComplianceBinding{{*statusBinding("b", "1", nil)}, {*statusBinding("a", "2", nil)}},
			fail:  map[string]error{"list page 1": apierrors.NewResourceExpired("the continue token expired")},
			calls: []string{"list ComplianceBinding", "list ComplianceBinding"}, bindings: []string{"b"}, errs: []ReadErrorReason{ReadFailed},
			stdout: []string{"ComplianceBinding b", "Query: INCOMPLETE"}},
		{name: "overview forbidden", objs: []client.Object{statusBinding("alpha", "b-a", nil)},
			fail:  map[string]error{"list ComplianceBinding": forbidden("ComplianceBinding", "")},
			calls: []string{"list ComplianceBinding"}, errs: []ReadErrorReason{ReadForbidden},
			stdout: []string{"Error: Forbidden: list ComplianceBinding: this needs list on compliancebindings"}},
		{name: "overview timeout", fail: map[string]error{"list ComplianceBinding": timeout},
			calls: []string{"list ComplianceBinding"}, errs: []ReadErrorReason{ReadTimeout}},
		{name: "binding with one reference for both roles",
			objs:  []client.Object{b(assessmentOf(ref("run-1", "r-1"), ref("run-1", "r-1"), v1alpha1.BasisUsable)), run("run-1", "r-1"), run("run-0", "r-0")},
			args:  []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs:   []wantRun{{"run-1", []RunRole{RoleLatestRun, RoleCurrentBasis}, true}},
			stdout: []string{"AssessmentRun run-1 (uid r-1, latestRun, currentBasis)"}},
		{name: "binding with two referenced runs",
			objs: []client.Object{b(assessmentOf(ref("run-2", "r-2"), ref("run-1", "r-1"), v1alpha1.BasisExpired)), run("run-1", "r-1"), run("run-2", "r-2"),
				run("run-3", "r-3")},
			args:  []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-2", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-2", []RunRole{RoleLatestRun}, true}, {"run-1", []RunRole{RoleCurrentBasis}, true}}},
		{name: "binding without assessment status", objs: []client.Object{b(nil), run("run-1", "r-1")}, args: []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod"}, bindings: []string{"prod"}},
		{name: "binding without a basis run (NoAssessment)", objs: []client.Object{b(assessmentOf(nil, nil, v1alpha1.BasisNoAssessment)), run("run-1", "r-1")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod"}, bindings: []string{"prod"}},
		{name: "binding not found", objs: []client.Object{run("run-1", "r-1")}, args: []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod"}, errs: []ReadErrorReason{ReadNotFound},
			stdout: []string{"Error: NotFound: get ComplianceBinding prod: not found in this cluster"}},
		{name: "binding forbidden", objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), nil, "")), run("run-1", "r-1")},
			fail: map[string]error{"get ComplianceBinding prod": forbidden("ComplianceBinding", "prod")}, args: []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod"}, errs: []ReadErrorReason{ReadForbidden}},
		{name: "referenced run forbidden keeps the binding",
			objs: []client.Object{b(assessmentOf(ref("run-2", "r-2"), ref("run-1", "r-1"), v1alpha1.BasisChanged)), run("run-1", "r-1"), run("run-2", "r-2")},
			fail: map[string]error{"get AssessmentRun run-2": forbidden("AssessmentRun", "run-2")}, args: []string{"binding", "prod"},
			calls:    []string{"get ComplianceBinding prod", "get AssessmentRun run-2", "get AssessmentRun run-1"},
			bindings: []string{"prod"}, runs: []wantRun{{"run-2", []RunRole{RoleLatestRun}, false}, {"run-1", []RunRole{RoleCurrentBasis}, true}},
			errs:   []ReadErrorReason{ReadForbidden},
			stdout: []string{"ComplianceBinding prod", "AssessmentRun run-1", "Error: Forbidden: get AssessmentRun run-2 (latestRun): this needs get on assessmentruns", "Query: INCOMPLETE"}},
		{name: "referenced run deleted", objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), nil, ""))}, args: []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun}, false}}, errs: []ReadErrorReason{ReadNotFound}},
		{name: "referenced run timeout", objs: []client.Object{b(assessmentOf(ref("run-2", "r-2"), nil, "")), run("run-2", "r-2")},
			fail: map[string]error{"get AssessmentRun run-2": timeout}, args: []string{"binding", "prod"},
			calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-2"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-2", []RunRole{RoleLatestRun}, false}}, errs: []ReadErrorReason{ReadTimeout}},
		{name: "referenced run replaced under its name",
			objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), ref("run-1", "r-1"), v1alpha1.BasisUsable)), run("run-1", "r-new")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun, RoleCurrentBasis}, false}}, errs: []ReadErrorReason{ReadReplaced},
			stdout: []string{"Error: Replaced: get AssessmentRun run-1 (latestRun, currentBasis): the name resolves to UID r-new, not the recorded UID r-1"}},
		{name: "one name with two recorded UIDs is read once and verified twice",
			objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), ref("run-1", "r-old"), v1alpha1.BasisUsable)), run("run-1", "r-1")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun}, true}, {"run-1", []RunRole{RoleCurrentBasis}, false}}, errs: []ReadErrorReason{ReadReplaced}},
		{name: "referenced run of an earlier binding of the same name",
			objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), nil, "")), statusRun("run-1", "r-1", "prod", "b-earlier")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun}, false}}, errs: []ReadErrorReason{ReadOtherBinding}},
		{name: "referenced run of another binding",
			objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), nil, "")), statusRun("run-1", "r-1", "staging", "")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun}, false}}, errs: []ReadErrorReason{ReadOtherBinding}},
		{name: "pending referenced run without a resolved binding",
			objs: []client.Object{b(assessmentOf(ref("run-1", "r-1"), nil, "")), statusRun("run-1", "r-1", "prod", "")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod", "get AssessmentRun run-1"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun}, true}}},
		{name: "reference without a UID is not followed",
			objs: []client.Object{b(assessmentOf(ref("run-1", ""), nil, "")), run("run-1", "r-1")},
			args: []string{"binding", "prod"}, calls: []string{"get ComplianceBinding prod"}, bindings: []string{"prod"},
			runs: []wantRun{{"run-1", []RunRole{RoleLatestRun}, false}}, errs: []ReadErrorReason{ReadUnverifiable}},
		{name: "run", objs: []client.Object{b(assessmentOf(ref("run-2", "r-2"), nil, "")), run("run-1", "r-1"), run("run-2", "r-2")},
			args: []string{"run", "run-1"}, calls: []string{"get AssessmentRun run-1"}, runs: []wantRun{{"run-1", nil, true}},
			stdout: []string{"AssessmentRun run-1 (uid r-1)\n"}},
		{name: "run not found", args: []string{"run", "run-1"}, calls: []string{"get AssessmentRun run-1"},
			runs: []wantRun{{"run-1", nil, false}}, errs: []ReadErrorReason{ReadNotFound}},
		{name: "run forbidden", objs: []client.Object{run("run-1", "r-1")}, fail: map[string]error{"get AssessmentRun run-1": forbidden("AssessmentRun", "run-1")},
			args: []string{"run", "run-1"}, calls: []string{"get AssessmentRun run-1"}, runs: []wantRun{{"run-1", nil, false}}, errs: []ReadErrorReason{ReadForbidden}},
		{name: "run unauthorized", fail: map[string]error{"get AssessmentRun run-1": apierrors.NewUnauthorized("Unauthorized")},
			args: []string{"run", "run-1"}, calls: []string{"get AssessmentRun run-1"}, runs: []wantRun{{"run-1", nil, false}}, errs: []ReadErrorReason{ReadUnauthorized}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t, tc.objs...)
			f.pages = tc.pages
			for k, v := range tc.fail {
				f.fail[k] = v
			}
			code, stdout, stderr, o := runStatus(t, f, tc.args...)
			if !slices.Equal(f.calls, tc.calls) {
				t.Errorf("calls %q, want %q", f.calls, tc.calls)
			}
			var names []string
			for _, b := range o.Bindings {
				names = append(names, b.Name)
			}
			if !slices.Equal(names, tc.bindings) {
				t.Errorf("bindings %q, want %q", names, tc.bindings)
			}
			if len(o.Runs) != len(tc.runs) {
				t.Fatalf("runs %+v, want %+v", o.Runs, tc.runs)
			}
			for i, w := range tc.runs {
				r := o.Runs[i]
				if r.Ref.Name != w.name || !slices.Equal(r.Roles, w.roles) || (r.Run != nil) != w.read {
					t.Errorf("run %d: %+v, want %+v", i, r, w)
				}
				if r.Run != nil && string(r.Run.UID) != r.Ref.UID && r.Ref.UID != "" {
					t.Errorf("run %d: %s shown for reference %s", i, r.Run.UID, r.Ref.UID)
				}
			}
			var reasons []ReadErrorReason
			for _, e := range o.Errors {
				reasons = append(reasons, e.Reason)
			}
			if !slices.Equal(reasons, tc.errs) {
				t.Errorf("errors %v, want %v", o.Errors, tc.errs)
			}
			wantCode := 0
			if len(tc.errs) > 0 {
				wantCode = 1
				if !strings.Contains(stderr, "status is incomplete") {
					t.Errorf("stderr %q", stderr)
				}
			} else if stderr != "" {
				t.Errorf("stderr %q", stderr)
			}
			if code != wantCode {
				t.Errorf("exit %d, want %d\n%s%s", code, wantCode, stdout, stderr)
			}
			if !strings.HasPrefix(stdout, "Read at: 2026-12-18T10:00:00Z") {
				t.Errorf("stdout %q", stdout)
			}
			for _, s := range tc.stdout {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout lacks %q:\n%s", s, stdout)
				}
			}
			if !o.ReadAt.Equal(statusNow) {
				t.Errorf("read at %v", o.ReadAt)
			}
		})
	}
}

// TestStatusInput: help, flag and argument errors exit before any client
// is made, and help exits 0.
func TestStatusInput(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		code   int
		stderr string
	}{
		{[]string{"help"}, 0, "usage: kubectl konstapel status [binding NAME | run NAME]"},
		{[]string{"-h"}, 0, "usage: kubectl konstapel status [binding NAME | run NAME]"},
		{[]string{"binding", "prod", "--help"}, 0, "usage: kubectl konstapel status [binding NAME | run NAME]"},
		{[]string{"binding"}, 1, "status binding needs a NAME"},
		{[]string{"run", "--context", "lab"}, 1, "status run needs a NAME"},
		{[]string{"bogus"}, 1, `unexpected arguments ["bogus"]`},
		{[]string{"binding", "a", "b"}, 1, "unexpected arguments"},
		{[]string{"run", "x", "--namespace", "team-a"}, 1, "flag provided but not defined: -namespace"},
		{[]string{"-o", "json"}, 1, "flag provided but not defined: -o"},
		{[]string{"--request-timeout", "0s"}, 1, "--request-timeout must be positive"},
	} {
		var out, errOut bytes.Buffer
		code := Status(context.Background(), Env{Stdout: &out, Stderr: &errOut, Name: "kubectl konstapel"}, tc.args)
		if code != tc.code || out.Len() != 0 || !strings.Contains(errOut.String(), tc.stderr) {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), "usage:") && !strings.Contains(errOut.String(), "usage: kubectl konstapel status") {
			t.Errorf("%q: usage shows the standalone name", tc.args)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestStatusOutputError: a write failure exits 1.
func TestStatusOutputError(t *testing.T) {
	f := newFakeAPI(t, statusBinding("prod", "b-prod", nil))
	var errOut bytes.Buffer
	s := &statusCmd{requestTimeout: time.Second, newReader: func() (client.Reader, error) { return f.c, nil }}
	if code := s.run(context.Background(), Env{Stdout: failWriter{}, Stderr: &errOut}, StatusOverview, ""); code != 1 || !strings.Contains(errOut.String(), "broken pipe") {
		t.Errorf("exit %d stderr %q", code, errOut.String())
	}
}

// TestStatusHTTP: through a real kubeconfig, a named view sends exactly one
// GET of the named object (no discovery, no list), and a server that does
// not answer within --request-timeout gives a Timeout error and exit 1.
func TestStatusHTTP(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kc, fmt.Appendf(nil, `apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: %q}}]
users: [{name: u, user: {}}]
contexts: [{name: lab, context: {cluster: lab, user: u, namespace: team-a}}]
current-context: lab
`, srv.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	start := time.Now()
	code := Status(context.Background(), Env{Stdout: &out, Stderr: &errOut}, []string{"binding", "prod", "--kubeconfig", kc, "--request-timeout", "300ms"})
	if code != 1 || !strings.Contains(out.String(), "Error: Timeout: get ComplianceBinding prod") || time.Since(start) > 10*time.Second {
		t.Errorf("exit %d after %v\nstdout %q\nstderr %q", code, time.Since(start), out.String(), errOut.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"GET /apis/compliance.erenius.io/v1alpha1/compliancebindings/prod"}; !slices.Equal(paths, want) {
		t.Errorf("requests %q, want %q", paths, want)
	}
}
