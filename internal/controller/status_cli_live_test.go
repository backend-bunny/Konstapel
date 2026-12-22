//go:build live

package controller

// Live acceptance of `status` through both entry points and the real
// kubectl (add-kubectl-plugin 2.3), in the assessments acceptance group.
//
// The in-process controller records a real assessment: a scheduled run and
// a manual run of one Audit binding with one privileged workload (fail 1),
// published through the in-memory publisher. Then the workload is replaced
// by a compliant one, so the binding's current evidence (pass 1) differs
// from its historical runs (fail 1). The controller stops before any status
// invocation, so nothing else writes the tracked objects meanwhile.
//
// The binaries are built from this checkout as scripts/build.sh builds them.
// Each query runs three times with the same arguments: the standalone
// `konstapel status`, the plugin `kubectl-konstapel status` called by path,
// and `kubectl konstapel status` through a real kubectl that finds the
// plugin in PATH. The three must give the same exit status and the same
// stdout and stderr (the JSON readAt and the verbose read time aside).
//
// The identities are ServiceAccount tokens bound to the documented roles of
// docs/examples/status/reader-rbac.yaml, renamed for this test with their
// rules unchanged: the status reader, and the named binding reader alone (a
// partial grant without runs). The kubeconfig's only server is the recording
// TLS proxy of preview_cli_live_test.go: every request must be a GET of the
// documented status paths, and every ComplianceBinding, AssessmentRun,
// AssessmentRequest and ComplianceProfile keeps its resourceVersion, with no
// new object, around every invocation. The compact outputs, with the times
// replaced, must equal docs/examples/status/live.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"text/tabwriter"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/publication/fake"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const (
	scliNS      = "status-cli-prod"
	scliEnv     = "status-cli-production"
	scliCI      = "status-cli-ci"
	scliProfile = "status-cli-baseline"
	scliBinding = "status-cli-audit"
	scliManual  = "status-cli-manual"
	scliSuffix  = "-status-cli"
	scliReader  = "status-cli-reader"
	scliPartial = "status-cli-partial"
)

// scliAllowed is every request the status contract permits: the overview
// list and the named gets of bindings and runs. Status sends no discovery.
var scliAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^/apis/compliance\.erenius\.io/v1alpha1/compliancebindings$`),
	regexp.MustCompile(`^/apis/compliance\.erenius\.io/v1alpha1/compliancebindings/[a-z0-9.-]+$`),
	regexp.MustCompile(`^/apis/compliance\.erenius\.io/v1alpha1/assessmentruns/[a-z0-9.-]+$`),
}

var (
	scliTime   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z`)
	scliReadAt = regexp.MustCompile(`"readAt": *"[^"]*"`)
	scliReadTx = regexp.MustCompile(`(?m)^Read at: \S+`)
	scliCells  = regexp.MustCompile(` {2,}`)
)

// scliVersions is the resourceVersion of every object that status must not
// change or create, read as metadata only.
func (l *live) scliVersions() map[string]string {
	l.t.Helper()
	out := map[string]string{}
	for _, kind := range []string{"ComplianceBindingList", "AssessmentRunList", "AssessmentRequestList", "ComplianceProfileList"} {
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind(kind))
		if err := l.c.List(l.ctx, list); err != nil {
			l.t.Fatal(err)
		}
		for _, o := range list.Items {
			out[strings.TrimSuffix(kind, "List")+" "+o.Namespace+"/"+o.Name] = o.ResourceVersion
		}
	}
	return out
}

func scliDiff(before, after map[string]string) []string {
	var changed []string
	for k, v := range before {
		if a, ok := after[k]; !ok {
			changed = append(changed, k+" (removed)")
		} else if a != v {
			changed = append(changed, k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			changed = append(changed, k+" (new)")
		}
	}
	slices.Sort(changed)
	return changed
}

type scliResult struct {
	entry          string
	code           int
	stdout, stderr []byte
	reqs           []pcliRequest
}

type scliScenario struct {
	l       *live
	t       *testing.T
	bins    string // the directory of konstapel and kubectl-konstapel
	kubectl string
	proxy   *pcliProxy
	dir     string
	secrets []string
}

// argv gives the command line of one entry point.
func (s *scliScenario) argv(entry string, args []string) []string {
	switch entry {
	case "standalone":
		return append([]string{filepath.Join(s.bins, "konstapel"), "status"}, args...)
	case "plugin":
		return append([]string{filepath.Join(s.bins, "kubectl-konstapel"), "status"}, args...)
	case "kubectl":
		return append([]string{s.kubectl, "konstapel", "status"}, args...)
	}
	s.t.Fatalf("unknown entry point %s", entry)
	return nil
}

// invoke runs one entry point once and checks what holds for every status
// invocation: only documented GET requests, no tracked object changed or
// created, and no credential in the output.
func (s *scliScenario) invoke(step, entry string, env []string, args ...string) scliResult {
	s.t.Helper()
	name := step + "-" + entry
	before := s.l.scliVersions()
	s.proxy.begin(name)
	argv := s.argv(entry, args)
	cmd := exec.CommandContext(s.l.ctx, argv[0], argv[1:]...)
	// No ambient kubeconfig: the plugin directory first, so that kubectl
	// finds kubectl-konstapel there.
	cmd.Env = append([]string{"PATH=" + s.bins + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + s.t.TempDir()}, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	took := time.Since(start)
	res := scliResult{entry: entry, stdout: stdout.Bytes(), stderr: stderr.Bytes(), reqs: s.proxy.end(name)}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		res.code = exit.ExitCode()
	case err != nil:
		s.t.Fatalf("%s: run %s: %v", name, argv[0], err)
	}
	if len(res.reqs) == 0 {
		s.t.Fatalf("%s: no request reached the recording proxy\nstderr: %s", name, res.stderr)
	}
	for _, r := range res.reqs {
		u, err := url.ParseRequestURI(r.URI)
		if err != nil {
			s.t.Fatalf("%s: %v", name, err)
		}
		q := u.Query()
		if r.Method != http.MethodGet || q.Has("watch") || q.Has("dryRun") ||
			!slices.ContainsFunc(scliAllowed, func(re *regexp.Regexp) bool { return re.MatchString(u.Path) }) {
			s.t.Fatalf("%s: a request outside the read-only status contract: %s %s", name, r.Method, r.URI)
		}
	}
	if changed := scliDiff(before, s.l.scliVersions()); len(changed) > 0 {
		s.t.Fatalf("%s: objects changed or created around the status command: %v", name, changed)
	}
	for _, v := range s.secrets {
		if bytes.Contains(res.stdout, []byte(v)) || bytes.Contains(res.stderr, []byte(v)) {
			s.t.Fatalf("%s: a credential reached the output", name)
		}
	}
	ext := ".txt"
	if slices.Contains(args, "json") {
		ext = ".json"
	}
	for f, b := range map[string][]byte{name + ext: res.stdout, name + ".stderr.txt": res.stderr} {
		if err := os.WriteFile(filepath.Join(s.dir, f), b, 0o644); err != nil {
			s.t.Fatal(err)
		}
	}
	reqs := make([]string, len(res.reqs))
	for i, r := range res.reqs {
		reqs[i] = fmt.Sprintf("%s %s %d", r.Method, r.URI, r.Status)
	}
	s.l.record("status-cli-"+name, map[string]any{"exit": res.code, "requests": reqs, "durationMs": took.Milliseconds(), "args": pcliArgs(args)})
	return res
}

// scliStable removes what differs between two identical queries: the read
// time of the JSON report and of the verbose text.
func scliStable(b []byte) []byte {
	b = scliReadAt.ReplaceAll(b, []byte(`"readAt": "<time>"`))
	return scliReadTx.ReplaceAll(b, []byte("Read at: <time>"))
}

// run runs the query through the standalone program, the plugin and the
// real kubectl, and requires the same exit status, requests and output from
// all three. It returns the standalone result.
func (s *scliScenario) run(step, kubeconfig string, args ...string) scliResult {
	s.t.Helper()
	args = append([]string{"--kubeconfig", kubeconfig}, args...)
	var res []scliResult
	for _, entry := range []string{"standalone", "plugin", "kubectl"} {
		res = append(res, s.invoke(step, entry, nil, args...))
	}
	for _, r := range res[1:] {
		s.same(step, res[0], r)
	}
	return res[0]
}

// same requires two invocations of one query to agree.
func (s *scliScenario) same(step string, want, got scliResult) {
	s.t.Helper()
	paths := func(rs []pcliRequest) []string {
		out := make([]string, len(rs))
		for i, r := range rs {
			out[i] = fmt.Sprintf("%s %s %d", r.Method, r.URI, r.Status)
		}
		return out
	}
	switch {
	case got.code != want.code:
		s.t.Fatalf("%s: %s exit %d, %s exit %d", step, got.entry, got.code, want.entry, want.code)
	case !bytes.Equal(scliStable(got.stdout), scliStable(want.stdout)):
		s.t.Fatalf("%s: %s stdout differs from %s:\n%s\n----\n%s", step, got.entry, want.entry, got.stdout, want.stdout)
	case !bytes.Equal(got.stderr, want.stderr):
		s.t.Fatalf("%s: %s stderr differs from %s:\n%s\n----\n%s", step, got.entry, want.entry, got.stderr, want.stderr)
	case !slices.Equal(paths(got.reqs), paths(want.reqs)):
		s.t.Fatalf("%s: %s requests %v, %s requests %v", step, got.entry, paths(got.reqs), want.entry, paths(want.reqs))
	}
}

// report decodes the one JSON status report on stdout.
func (s *scliScenario) report(step string, r scliResult) *usercmd.StatusReport {
	s.t.Helper()
	dec := json.NewDecoder(bytes.NewReader(r.stdout))
	rep := &usercmd.StatusReport{}
	if err := dec.Decode(rep); err != nil {
		s.t.Fatalf("%s: stdout is not a JSON report: %v\n%s", step, err, r.stdout)
	}
	if dec.More() {
		s.t.Fatalf("%s: stdout holds more than the report", step)
	}
	if rep.Kind != usercmd.StatusReportKind || rep.SchemaVersion != usercmd.StatusReportSchemaVersion {
		s.t.Fatalf("%s: report %s v%d", step, rep.Kind, rep.SchemaVersion)
	}
	if want := map[bool]int{true: 0, false: 1}[rep.Complete]; r.code != want {
		s.t.Fatalf("%s: exit %d for complete=%v (documented: %d)", step, r.code, rep.Complete, want)
	}
	return rep
}

// scliOverviewOf keeps the rows and notes of the named bindings and aligns
// the table again as the command does, so other bindings in the cluster do
// not change the example. Cells contain no double space.
func scliOverviewOf(out []byte, names ...string) string {
	table, notes, _ := strings.Cut(string(out), "\n\nNotes:\n")
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for i, line := range strings.Split(strings.TrimRight(table, "\n"), "\n") {
		cells := scliCells.Split(line, -1)
		if i == 0 || slices.Contains(names, cells[0]) {
			fmt.Fprintln(tw, strings.Join(cells, "\t"))
		}
	}
	_ = tw.Flush()
	var kept []string
	for _, line := range strings.Split(strings.TrimRight(notes, "\n"), "\n") {
		if slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(line, "  "+n+": ") }) {
			kept = append(kept, line)
		}
	}
	text := b.String()
	if len(kept) > 0 {
		text += "\nNotes:\n" + strings.Join(kept, "\n") + "\n"
	}
	return text
}

// example compares normalized compact output with a documented example. The
// actual text is kept in the live output, also when it matches.
func (s *scliScenario) example(file, got string) {
	s.t.Helper()
	got = scliTime.ReplaceAllString(got, "<time>")
	dir := filepath.Join(s.dir, "examples")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(got), 0o644); err != nil {
		s.t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("../../docs/examples/status/live", file))
	if err != nil || string(want) != got {
		s.t.Errorf("docs/examples/status/live/%s differs from the live output (err %v). Got:\n%s", file, err, got)
	}
}

func TestLiveStatusCLI(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	root, _ := filepath.Abs("../..")
	dir := filepath.Join(l.out, "status-cli")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Fatalf("the real kubectl is required: %v", err)
	}
	pub := fake.New(time.Now)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	// The recorded assessment: one Audit binding, one privileged workload.
	l.setNamespace(scliNS, scliEnv)
	for _, n := range []string{scliCI} {
		o := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.c.Delete(context.Background(), o) })
	}
	p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: scliProfile},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: content.Name, Digest: digest(t)}, Baseline: vendoredBaseline, Policies: []v1alpha1.ProfilePolicy{{Name: pol}}}}
	b := bindingObj(scliBinding, p.Name, v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{envLabel: scliEnv})
	b.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "40s"}
	yes := true
	privileged := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "privileged", Namespace: scliNS},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.invalid/x:1", SecurityContext: &corev1.SecurityContext{Privileged: &yes}}}}}
	compliant := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "compliant", Namespace: scliNS},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "registry.invalid/x:1"}}}}
	t.Cleanup(func() {
		ctx := context.Background()
		var runs v1alpha1.AssessmentRunList
		_ = l.c.List(ctx, &runs)
		for i := range runs.Items {
			if r := &runs.Items[i]; r.Spec.BindingRef.Name == b.Name {
				r.Finalizers = nil
				_ = l.c.Update(ctx, r)
				_ = l.c.Delete(ctx, r)
			}
		}
		for _, o := range []client.Object{privileged, compliant, &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: b.Name}}, p} {
			_ = l.c.Delete(ctx, o)
		}
		l.eventually("status CLI test policies removed", func() (bool, string) {
			got := l.policiesFor(b.Name)
			return len(got) == 0, toJSON(got)
		})
	})
	for _, o := range []client.Object{p, b, privileged} {
		o.SetUID("")
		o.SetGeneration(0)
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	stopManager := l.startManager()
	var once sync.Once
	stop := func() { once.Do(stopManager) }
	t.Cleanup(stop)
	l.waitReady(b.Name, 1)
	run := func(name string) *v1alpha1.AssessmentRun {
		r := &v1alpha1.AssessmentRun{}
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: name}, r); err != nil {
			return nil
		}
		return r
	}
	published := func(r *v1alpha1.AssessmentRun) bool {
		return r != nil && r.Status.Phase == v1alpha1.RunCompleted && r.Status.Publication != nil && r.Status.Publication.Phase == "Committed"
	}
	var scheduled string
	l.eventually("scheduled run admitted", func() (bool, string) {
		a := l.binding(b.Name).Status.Assessment
		if a == nil || a.Schedule == nil || a.Schedule.ActiveRun == nil {
			return false, toJSON(a)
		}
		scheduled = a.Schedule.ActiveRun.Name
		return true, ""
	})
	l.eventually("scheduled run published", func() (bool, string) { r := run(scheduled); return published(r), toJSON(r) })
	manual := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: scliManual},
		Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: b.Name}, Scope: v1alpha1.RunScopeBinding}}
	if err := l.c.Create(l.ctx, manual); err != nil {
		t.Fatal(err)
	}
	l.eventually("manual run published and latest", func() (bool, string) {
		r := run(manual.Name)
		a := l.binding(b.Name).Status.Assessment
		ok := published(r) && a != nil && a.LatestRun != nil && a.LatestRun.Name == manual.Name && a.LatestRun.UID == string(r.UID) &&
			a.Schedule != nil && a.Schedule.ActiveRun == nil
		return ok, toJSON(a) + " run: " + toJSON(r)
	})
	manualRun := run(manual.Name)
	if s := manualRun.Status.Summary; s == nil || s.Evidence.Completeness != "Complete" || s.Evidence.Expected != 1 || s.Outcomes.Fail != 1 || s.Outcomes.Pass != 0 {
		t.Fatalf("manual run %s: %s", manual.Name, toJSON(manualRun.Status))
	}

	// The current evidence moves on: the compliant workload replaces the
	// privileged one. The runs stay historical with fail 1.
	if err := l.c.Delete(l.ctx, privileged); err != nil {
		t.Fatal(err)
	}
	if err := l.c.Create(l.ctx, compliant); err != nil {
		t.Fatal(err)
	}
	l.eventually("current evidence passes", func() (bool, string) {
		a := l.binding(b.Name).Status.Assessment
		if a == nil || a.Current == nil {
			return false, toJSON(a)
		}
		c := a.Current
		return c.Evidence.Completeness == "Complete" && c.Evidence.Expected == 1 && c.Evidence.Attributable == 1 && c.Outcomes.Pass == 1 && c.Outcomes.Fail == 0, toJSON(c)
	})
	prev := l.scliVersions()
	l.eventually("tracked objects settled", func() (bool, string) {
		time.Sleep(5 * time.Second)
		cur := l.scliVersions()
		same := maps.Equal(prev, cur)
		prev = cur
		return same, "still changing"
	})
	stop()
	bound := l.binding(b.Name)
	if c := bound.Status.Assessment.Current; c.Outcomes.Pass != 1 || c.Outcomes.Fail != 0 || bound.Status.Assessment.LatestRun.Name != manual.Name {
		t.Fatalf("binding after the controller stopped: %s", toJSON(bound.Status.Assessment))
	}
	l.record("recorded", map[string]any{"binding": bound.Name + "@" + string(bound.UID), "scheduled": scheduled, "manual": manual.Name + "@" + string(manualRun.UID),
		"current": bound.Status.Assessment.Current.Outcomes, "historical": manualRun.Status.Summary.Outcomes, "commits": pub.Commits()})

	// The documented roles, renamed for this test; their rules are
	// unchanged, except that the named binding reader names this binding.
	l.applyManifests("../../docs/examples/status/reader-rbac.yaml", func(u *unstructured.Unstructured) {
		u.SetName(u.GetName() + scliSuffix)
		switch {
		case u.GetKind() == "ClusterRoleBinding":
			if err := unstructured.SetNestedField(u.Object, "konstapel-status-run-lister"+scliSuffix, "roleRef", "name"); err != nil {
				t.Fatal(err)
			}
		case u.GetName() == "konstapel-status-binding-reader"+scliSuffix:
			rules, _, _ := unstructured.NestedSlice(u.Object, "rules")
			if len(rules) != 1 {
				t.Fatalf("the named binding reader has %d rules", len(rules))
			}
			rules[0].(map[string]any)["resourceNames"] = []any{b.Name}
			if err := unstructured.SetNestedSlice(u.Object, rules, "rules"); err != nil {
				t.Fatal(err)
			}
		}
	})
	role := func(name string) rbacv1.RoleRef {
		return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name + scliSuffix}
	}
	tokens := map[string]string{}
	for sa, r := range map[string]rbacv1.RoleRef{scliReader: role("konstapel-status-reader"), scliPartial: role("konstapel-status-binding-reader")} {
		o := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: scliCI, Name: sa}}
		if err := l.c.Create(l.ctx, o); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.c.Delete(context.Background(), o) })
		l.bindSA(sa, scliCI, sa, r, "")
		tokens[sa] = l.apiToken(scliCI, sa)
	}
	user := func(sa string) string { return "system:serviceaccount:" + scliCI + ":" + sa }
	runs := schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: "assessmentruns"}
	l.eventually("status RBAC effective", func() (bool, string) {
		ok := l.can(user(scliReader), authzv1.ResourceAttributes{Verb: "list", Group: runs.Group, Resource: "compliancebindings"}) &&
			l.can(user(scliReader), authzv1.ResourceAttributes{Verb: "get", Group: runs.Group, Resource: runs.Resource, Name: manual.Name}) &&
			l.can(user(scliPartial), authzv1.ResourceAttributes{Verb: "get", Group: runs.Group, Resource: "compliancebindings", Name: b.Name})
		return ok, "bindings not yet effective"
	})
	// Restricted: no write, no watch, no run list, no request, no Secret,
	// no download; the partial identity has no run and no list.
	for _, c := range []struct {
		sa string
		a  authzv1.ResourceAttributes
	}{
		{scliReader, authzv1.ResourceAttributes{Verb: "create", Group: runs.Group, Resource: runs.Resource}},
		{scliReader, authzv1.ResourceAttributes{Verb: "create", Group: runs.Group, Resource: "assessmentrequests", Namespace: scliNS}},
		{scliReader, authzv1.ResourceAttributes{Verb: "update", Group: runs.Group, Resource: "compliancebindings", Name: b.Name}},
		{scliReader, authzv1.ResourceAttributes{Verb: "patch", Group: runs.Group, Resource: "compliancebindings", Subresource: "status", Name: b.Name}},
		{scliReader, authzv1.ResourceAttributes{Verb: "delete", Group: runs.Group, Resource: runs.Resource, Name: manual.Name}},
		{scliReader, authzv1.ResourceAttributes{Verb: "watch", Group: runs.Group, Resource: "compliancebindings"}},
		{scliReader, authzv1.ResourceAttributes{Verb: "list", Group: runs.Group, Resource: runs.Resource}},
		{scliReader, authzv1.ResourceAttributes{Verb: "get", Group: runs.Group, Resource: runs.Resource, Subresource: "download", Name: manual.Name}},
		{scliReader, authzv1.ResourceAttributes{Verb: "get", Resource: "secrets", Namespace: scliNS}},
		{scliPartial, authzv1.ResourceAttributes{Verb: "get", Group: runs.Group, Resource: runs.Resource, Name: manual.Name}},
		{scliPartial, authzv1.ResourceAttributes{Verb: "list", Group: runs.Group, Resource: "compliancebindings"}},
		{scliPartial, authzv1.ResourceAttributes{Verb: "get", Group: runs.Group, Resource: "compliancebindings", Name: "other"}},
	} {
		if l.can(user(c.sa), c.a) {
			t.Fatalf("%s may %s %s/%s %s", c.sa, c.a.Verb, c.a.Resource, c.a.Subresource, c.a.Name)
		}
	}

	// The binaries, built as scripts/build.sh builds them, in one directory
	// that is first in PATH.
	ver, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	bins := t.TempDir()
	for _, prog := range []string{"konstapel", "kubectl-konstapel"} {
		if out, err := exec.CommandContext(l.ctx, "go", "build", "-mod=readonly", "-ldflags", "-X main.version="+strings.TrimSpace(string(ver)),
			"-o", filepath.Join(bins, prog), "../../cmd/"+prog).CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", prog, err, out)
		}
	}
	proxy := l.startPCLIProxy()
	kc := map[string]string{}
	for sa, tok := range tokens {
		kc[sa] = proxy.kubeconfig(t, sa, tok)
	}
	s := &scliScenario{l: l, t: t, bins: bins, kubectl: kubectl, proxy: proxy, dir: dir, secrets: []string{tokens[scliReader], tokens[scliPartial]}}
	versions := l.scliVersions()
	wire := func(step string, r scliResult, want ...string) {
		t.Helper()
		var got []string
		for _, q := range r.reqs {
			u, _ := url.ParseRequestURI(q.URI)
			got = append(got, fmt.Sprintf("%s %d", u.Path, q.Status))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: requests %v, want %v", step, got, want)
		}
	}
	const api = "/apis/compliance.erenius.io/v1alpha1/"

	// The overview: the binding with its current evidence and its latest
	// (historical) run.
	ovText := s.run("overview", kc[scliReader])
	ovJSON := s.run("overview-json", kc[scliReader], "--format", "json")
	ovVerbose := s.run("overview-verbose", kc[scliReader], "--verbose")
	wire("overview", ovJSON, api+"compliancebindings 200")
	rep := s.report("overview-json", ovJSON)
	i := slices.IndexFunc(rep.Bindings, func(x usercmd.BindingReport) bool { return x.Name == b.Name })
	if ovText.code != 0 || ovVerbose.code != 0 || !rep.Complete || i < 0 {
		t.Fatalf("overview: exit %d/%d\n%s", ovText.code, ovVerbose.code, ovJSON.stdout)
	}
	if x := rep.Bindings[i]; x.UID != string(bound.UID) || x.LatestRun == nil || x.LatestRun.Name != manual.Name || x.Current.Basis != nil ||
		x.Current.Outcomes.Counts == nil || x.Current.Outcomes.Counts.Pass != 1 || x.Current.Outcomes.Counts.Fail != 0 {
		t.Fatalf("overview binding: %s", toJSON(x))
	}
	if !bytes.Contains(ovVerbose.stdout, []byte("Read at: ")) || !bytes.Contains(ovVerbose.stdout, []byte(string(bound.UID))) {
		t.Fatalf("verbose overview:\n%s", ovVerbose.stdout)
	}
	s.example("overview.txt", scliOverviewOf(ovText.stdout, b.Name))

	// The binding view: the current evidence (pass 1) and, apart from it,
	// the latest run as a historical record (fail 1).
	bdText := s.run("binding", kc[scliReader], "binding", b.Name)
	bdJSON := s.run("binding-json", kc[scliReader], "binding", b.Name, "--format", "json")
	bdVerbose := s.run("binding-verbose", kc[scliReader], "binding", b.Name, "--verbose")
	bdJSONVerbose := s.run("binding-json-verbose", kc[scliReader], "binding", b.Name, "--format", "json", "--verbose")
	wire("binding", bdJSON, api+"compliancebindings/"+b.Name+" 200", api+"assessmentruns/"+manual.Name+" 200")
	if !bytes.Equal(scliStable(bdJSONVerbose.stdout), scliStable(bdJSON.stdout)) {
		t.Fatalf("--verbose changed the JSON report:\n%s\n----\n%s", bdJSONVerbose.stdout, bdJSON.stdout)
	}
	rep = s.report("binding-json", bdJSON)
	if bdText.code != 0 || bdVerbose.code != 0 || !rep.Complete || len(rep.Bindings) != 1 || len(rep.Runs) != 1 || len(rep.Errors) != 0 {
		t.Fatalf("binding view: exit %d/%d\n%s", bdText.code, bdVerbose.code, bdJSON.stdout)
	}
	cur, hist := rep.Bindings[0].Current, rep.Runs[0]
	if !cur.Recorded || cur.Basis != nil || cur.Evidence.Counts == nil || cur.Evidence.Counts.Expected != 1 || cur.Evidence.Counts.Attributable != 1 ||
		cur.Outcomes.Counts == nil || cur.Outcomes.Counts.Pass != 1 || cur.Outcomes.Counts.Fail != 0 {
		t.Fatalf("current evidence: %s", toJSON(cur))
	}
	if !hist.Resolved || !slices.Equal(hist.Roles, []string{string(usercmd.RoleLatestRun)}) || hist.Ref.UID != string(manualRun.UID) || hist.Run == nil ||
		!hist.Run.Historical || hist.Run.UID != string(manualRun.UID) || hist.Run.Binding.UID != string(bound.UID) ||
		hist.Run.Outcomes.Counts == nil || hist.Run.Outcomes.Counts.Fail != 1 || hist.Run.Outcomes.Counts.Pass != 0 ||
		hist.Run.Publication == nil || hist.Run.Publication.Phase != "Committed" {
		t.Fatalf("historical run: %s", toJSON(hist))
	}
	for _, want := range []string{"Current evidence (assessment.current", "Outcomes:  pass 1, fail 0", "Historical runs (each run at its own time, not the current evidence):",
		manual.Name + "  latestRun"} {
		if !bytes.Contains(bdText.stdout, []byte(want)) {
			t.Fatalf("binding text has no %q:\n%s", want, bdText.stdout)
		}
	}
	for _, want := range []string{"Read at: ", "uid " + string(bound.UID), "uid " + string(manualRun.UID), "Historical record", "Query: complete."} {
		if !bytes.Contains(bdVerbose.stdout, []byte(want)) {
			t.Fatalf("verbose binding text has no %q:\n%s", want, bdVerbose.stdout)
		}
	}
	// kubectl passes KUBECONFIG to the plugin: the same result without
	// --kubeconfig.
	env := s.invoke("binding-kubeconfig-env", "kubectl", []string{"KUBECONFIG=" + kc[scliReader]}, "binding", b.Name)
	s.same("binding-kubeconfig-env", bdText, env)
	s.example("binding.txt", string(bdText.stdout))

	// The run view: one historical record.
	rnText := s.run("run", kc[scliReader], "run", manual.Name)
	rnJSON := s.run("run-json", kc[scliReader], "run", manual.Name, "--format", "json")
	rnVerbose := s.run("run-verbose", kc[scliReader], "run", manual.Name, "--verbose")
	wire("run", rnJSON, api+"assessmentruns/"+manual.Name+" 200")
	rep = s.report("run-json", rnJSON)
	if rnText.code != 0 || rnVerbose.code != 0 || !rep.Complete || len(rep.Runs) != 1 || rep.Runs[0].Run == nil || !rep.Runs[0].Run.Historical ||
		rep.Runs[0].Run.UID != string(manualRun.UID) || rep.Runs[0].Run.Outcomes.Counts == nil || rep.Runs[0].Run.Outcomes.Counts.Fail != 1 {
		t.Fatalf("run view: exit %d/%d\n%s", rnText.code, rnVerbose.code, rnJSON.stdout)
	}
	if !bytes.Contains(rnText.stdout, []byte("(historical record, not the current evidence)")) || !bytes.Contains(rnVerbose.stdout, []byte("uid "+string(manualRun.UID))) {
		t.Fatalf("run text:\n%s\n%s", rnText.stdout, rnVerbose.stdout)
	}
	s.example("run.txt", string(rnText.stdout))

	// Partial authorization: the named binding reader reads the binding,
	// the referenced run is forbidden. The report is incomplete (exit 1),
	// keeps the binding and its current evidence, and never shows the run
	// as absent or healthy.
	ptText := s.run("partial-binding", kc[scliPartial], "binding", b.Name)
	ptJSON := s.run("partial-binding-json", kc[scliPartial], "binding", b.Name, "--format", "json")
	ptVerbose := s.run("partial-binding-verbose", kc[scliPartial], "binding", b.Name, "--verbose")
	wire("partial-binding", ptJSON, api+"compliancebindings/"+b.Name+" 200", api+"assessmentruns/"+manual.Name+" 403")
	rep = s.report("partial-binding-json", ptJSON)
	if ptText.code != 1 || ptVerbose.code != 1 || rep.Complete || len(rep.Bindings) != 1 || rep.Bindings[0].UID != string(bound.UID) ||
		rep.Bindings[0].Current.Outcomes.Counts == nil || rep.Bindings[0].Current.Outcomes.Counts.Pass != 1 ||
		len(rep.Runs) != 1 || rep.Runs[0].Run != nil || rep.Runs[0].Resolved || rep.Runs[0].Ref.Name != manual.Name ||
		len(rep.Errors) != 1 || rep.Errors[0].Reason != string(usercmd.ReadForbidden) || rep.Errors[0].Kind != "AssessmentRun" ||
		rep.Errors[0].Name != manual.Name || rep.Errors[0].Verb != "get" || !slices.Equal(rep.Errors[0].Roles, []string{string(usercmd.RoleLatestRun)}) {
		t.Fatalf("partial binding view: exit %d/%d\n%s", ptText.code, ptVerbose.code, ptJSON.stdout)
	}
	for _, want := range []string{"Outcomes:  pass 1, fail 0", "Error: Forbidden: get AssessmentRun " + manual.Name + " (latestRun)", "Query: INCOMPLETE."} {
		if !bytes.Contains(ptText.stdout, []byte(want)) {
			t.Fatalf("partial binding text has no %q:\n%s", want, ptText.stdout)
		}
	}
	if !bytes.Contains(ptText.stderr, []byte("status is incomplete")) {
		t.Fatalf("partial binding stderr: %s", ptText.stderr)
	}
	s.example("binding-partial.txt", string(ptText.stdout))
	// The overview needs list, and the run view needs get on runs: both are
	// incomplete for this identity, with the access error.
	ptOverview := s.run("partial-overview-json", kc[scliPartial], "--format", "json")
	wire("partial-overview", ptOverview, api+"compliancebindings 403")
	if rep = s.report("partial-overview-json", ptOverview); rep.Complete || len(rep.Bindings) != 0 || len(rep.Errors) != 1 ||
		rep.Errors[0].Reason != string(usercmd.ReadForbidden) || rep.Errors[0].Verb != "list" {
		t.Fatalf("partial overview: %s", ptOverview.stdout)
	}
	ptRun := s.run("partial-run-json", kc[scliPartial], "run", manual.Name, "--format", "json")
	wire("partial-run", ptRun, api+"assessmentruns/"+manual.Name+" 403")
	if rep = s.report("partial-run-json", ptRun); rep.Complete || len(rep.Runs) != 1 || rep.Runs[0].Run != nil || len(rep.Errors) != 1 ||
		rep.Errors[0].Reason != string(usercmd.ReadForbidden) {
		t.Fatalf("partial run view: %s", ptRun.stdout)
	}

	// Status initiated nothing: no run, request or other object was created
	// or changed by any invocation, and the binding still references the
	// same latest run.
	if changed := scliDiff(versions, l.scliVersions()); len(changed) > 0 {
		t.Fatalf("objects changed during the status invocations: %v", changed)
	}
	if a := l.binding(b.Name).Status.Assessment; a.LatestRun == nil || a.LatestRun.UID != string(manualRun.UID) {
		t.Fatalf("latest run after the status invocations: %s", toJSON(a))
	}
	proxy.mu.Lock()
	all := slices.Clone(proxy.log)
	proxy.mu.Unlock()
	if i := slices.IndexFunc(all, func(q pcliRequest) bool { return q.Step == "" }); i >= 0 {
		t.Fatalf("a request outside any status invocation: %+v", all[i])
	}
	raw, _ := json.MarshalIndent(all, "", "  ")
	for _, v := range s.secrets {
		if bytes.Contains(raw, []byte(v)) {
			t.Fatal("a credential reached the request log")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "requests.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	l.record("passed", map[string]any{"requests": len(all), "objects": len(versions), "kubectl": kubectl})
}
