package intreetest

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/conformance"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
)

// The container-shaped synthetic provider's aggregation is a function of
// the set of container uses: never of their order, never preferring a
// passing container, and never passing a workload with missing evidence.

var (
	at      = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	older   = at.Add(-40 * time.Minute)
	newer   = at.Add(-10 * time.Minute)
	digestA = "sha256:" + strings.Repeat("a", 64)
	digestI = "sha256:" + strings.Repeat("c", 64)
)

func use(label string, state conformance.State, outcome conformance.Outcome, raw string, evaluated *time.Time, na bool) useObservation {
	return useObservation{label: label, o: conformance.Observation{State: state, Outcome: outcome, Raw: raw, Evaluated: evaluated, NotApplicable: na}}
}

func TestContainerAggregation(t *testing.T) {
	pass := func(l string, e time.Time) useObservation {
		return use(l, conformance.Attributable, conformance.Pass, "Passed", &e, false)
	}
	fail := func(l string, e time.Time) useObservation {
		return use(l, conformance.Attributable, conformance.Fail, "Violated", &e, false)
	}
	na := func(l string, e time.Time) useObservation {
		return use(l, conformance.Attributable, conformance.Unknown, "NotApplicable", &e, true)
	}
	missing := func(l string) useObservation { return use(l, conformance.Missing, "", "", nil, false) }
	unresolved := func(l string) useObservation { return use(l, conformance.Unresolved, "", "", nil, false) }
	rejected := func(l string) useObservation { return use(l, conformance.Rejected, "", "", nil, false) }
	for name, tc := range map[string]struct {
		uses    []useObservation
		state   conformance.State
		outcome string
		na      bool
		time    *time.Time
		reasons []string
	}{
		"no use":                 {state: conformance.Unresolved, reasons: []string{"no included container use in the frozen container inventory"}},
		"every use passes":       {uses: []useObservation{pass("a", newer), pass("b", older)}, state: conformance.Attributable, outcome: "pass", time: &older},
		"one use fails":          {uses: []useObservation{pass("a", older), fail("b", newer)}, state: conformance.Attributable, outcome: "fail", time: &newer},
		"failure beside missing": {uses: []useObservation{missing("a"), fail("b", newer)}, state: conformance.Attributable, outcome: "fail", time: &newer},
		"pass beside missing":    {uses: []useObservation{pass("a", newer), missing("b")}, state: conformance.Missing},
		"pass beside rejected":   {uses: []useObservation{pass("a", newer), rejected("b"), missing("c")}, state: conformance.Rejected},
		"pass beside unresolved": {uses: []useObservation{pass("a", newer), rejected("b"), unresolved("c")}, state: conformance.Unresolved},
		"every use missing":      {uses: []useObservation{missing("a"), missing("b")}, state: conformance.Missing},
		"one use not applicable": {uses: []useObservation{pass("a", newer), na("b", older)}, state: conformance.Attributable, outcome: "unknown", time: &older},
		"every use not applicable": {uses: []useObservation{na("a", newer), na("b", older)}, state: conformance.Attributable, outcome: "unknown", na: true,
			time: &older},
	} {
		t.Run(name, func(t *testing.T) {
			got := aggregate(tc.uses)
			if got.State != string(tc.state) || got.Outcome != tc.outcome || got.NotApplicable != tc.na || !reflect.DeepEqual(got.Evaluated, tc.time) {
				t.Fatalf("got %+v", got)
			}
			if tc.reasons != nil && !slices.Equal(got.Reasons, tc.reasons) {
				t.Fatalf("reasons %v", got.Reasons)
			}
			// Every use that lacks evidence is named; a decided failure or
			// pass names the uses that decided it.
			for _, u := range tc.uses {
				named := slices.ContainsFunc(got.Reasons, func(r string) bool { return strings.HasPrefix(r, "container "+u.label+":") })
				decided := u.o.State == conformance.Attributable && got.Outcome == string(u.o.Outcome)
				if (u.o.State != conformance.Attributable || decided) && !named {
					t.Errorf("use %s is not named in %v", u.label, got.Reasons)
				}
			}
		})
	}
}

// containerFixture is one Deployment realized by one Pod with an init and
// an app container, frozen by the host's FreezeContainers.
func containerFixture(t *testing.T) (provider.ReportingInput, collector.ContainerInventory) {
	t.Helper()
	obj := func(o runtime.Object) map[string]any {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	spec := corev1.PodSpec{InitContainers: []corev1.Container{{Name: "setup", Image: "setup:1"}}, Containers: []corev1.Container{{Name: "app", Image: "app:1"}},
		OS: &corev1.PodOS{Name: corev1.Linux}, NodeName: "worker-1"}
	ctl := true
	dep := &appsv1.Deployment{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web", UID: "uid-dep-a"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: spec}}}
	rs := &appsv1.ReplicaSet{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"}, ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web-1", UID: "rs-a",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "uid-dep-a", Controller: &ctl}}}}
	pod := &corev1.Pod{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web-1-x", UID: "pod-a",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", UID: "rs-a", Controller: &ctl}}},
		Spec: spec, Status: corev1.PodStatus{Phase: corev1.PodRunning,
			InitContainerStatuses: []corev1.ContainerStatus{{Name: "setup", ImageID: "setup@" + digestI}},
			ContainerStatuses:     []corev1.ContainerStatus{{Name: "app", ImageID: "app@" + digestA}}}}
	node := &corev1.Node{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"}, ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "n-1",
		Labels: map[string]string{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"}},
		Status: corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "amd64"}}}
	inv, err := collector.FreezeContainers([]collector.ListedObject{{Resource: "apps/v1/deployments", NamespaceUID: "uid-team-a", Object: obj(dep)}},
		[]collector.ListedObject{{Resource: "apps/v1/replicasets", NamespaceUID: "uid-team-a", Object: obj(rs)}, {Resource: "/v1/pods", NamespaceUID: "uid-team-a", Object: obj(pod)}},
		[]map[string]any{obj(node)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	in := provider.ReportingInput{PayloadVersion: reporttest.PayloadVersion, EvaluatorVersion: 1, At: at, Containers: raw, MaxEvidenceAge: 2 * time.Hour,
		Subjects: []provider.ReportingSubject{{UID: "uid-dep-a", NamespaceUID: "uid-team-a", Resource: "apps/v1/deployments", Name: "web", Checks: []string{"posture"}}},
		Checks:   []provider.ReportingCheck{{Name: "posture", Kind: reporttest.CheckKind}}}
	return in, inv
}

func payloadOf(t *testing.T, in provider.ReportingInput, subjects []reporttest.Subject, reports []reporttest.Report) json.RawMessage {
	t.Helper()
	p, err := reporttest.Payload(reporttest.Input{MaxEvidenceAge: in.MaxEvidenceAge.String(), Checks: []string{"posture"}, Subjects: subjects, Reports: reports})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The evaluation reads the frozen container inventory: the payload's
// subjects must be exactly its included uses, in its order, and the
// result does not depend on the order the reports arrived in.
func TestContainersEvaluateTheFrozenUses(t *testing.T) {
	in, inv := containerFixture(t)
	uses := useSubjects(inv)
	if len(uses) != 2 || uses[0].Image != "image@"+digestI || uses[1].Image != "image@"+digestA {
		t.Fatalf("uses %+v", uses)
	}
	reports := []reporttest.Report{
		{ID: "r-app", Digest: digestA, EvaluatedAt: &newer, Verdicts: map[string]string{"posture": "Passed"}},
		{ID: "r-init", Digest: digestI, EvaluatedAt: &older, Verdicts: map[string]string{"posture": "Violated"}},
	}
	in.Payload = payloadOf(t, in, uses, reports)
	want, err := Containers{}.Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	if o := want.Observations; len(o) != 1 || o[0].Outcome != "fail" || !o[0].Evaluated.Equal(older) || o[0].Subject != "uid-dep-a" {
		t.Fatalf("observations %+v", o)
	}
	in.Payload = payloadOf(t, in, uses, []reporttest.Report{reports[1], reports[0]})
	if got, err := (Containers{}).Evaluate(in); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("reports in another order: %+v %v", got, err)
	}

	forged := slices.Clone(uses)
	forged[0].Image = "image@" + digestA
	for name, subjects := range map[string][]reporttest.Subject{
		"another digest": forged,
		"another order":  {uses[1], uses[0]},
		"a use left out": uses[1:],
		"an extra use":   append(slices.Clone(uses), reporttest.Subject{NamespaceUID: "uid-team-a", WorkloadUID: "uid-dep-a", Container: "x", Image: "image@" + digestA}),
	} {
		in.Payload = payloadOf(t, in, subjects, reports)
		if _, err := (Containers{}).Evaluate(in); err == nil || !strings.Contains(err.Error(), "not the frozen container inventory") {
			t.Errorf("%s: %v", name, err)
		}
	}
	in.Payload = payloadOf(t, in, uses, reports)
	in.Containers = nil
	if _, err := (Containers{}).Evaluate(in); err == nil {
		t.Error("evaluated without the frozen container inventory")
	}
}

// Collection reads only the postures of the frozen uses' digests.
func TestContainersCollectTheFrozenDigests(t *testing.T) {
	in, _ := containerFixture(t)
	src := postureSource{objects: []map[string]any{
		{"apiVersion": "reporttest.konstapel.io/v1", "kind": "Posture", "metadata": map[string]any{"name": "app"}, "digest": digestA, "verdicts": map[string]any{"posture": "Passed"}},
		{"apiVersion": "reporttest.konstapel.io/v1", "kind": "Posture", "metadata": map[string]any{"name": "other"}, "digest": "sha256:" + strings.Repeat("e", 64),
			"verdicts": map[string]any{"posture": "Passed"}},
	}}
	payload, limits, err := Containers{}.Collect(context.Background(), provider.ReportingCollection{Scope: provider.Scope{Cluster: "c",
		Namespaces: []provider.Namespace{{Name: "team-a", UID: "uid-team-a"}}}, Subjects: in.Subjects, Containers: in.Containers, Checks: in.Checks,
		MaxEvidenceAge: in.MaxEvidenceAge}, src)
	if err != nil || len(limits) != 0 {
		t.Fatal(err, limits)
	}
	var p reporttest.Input
	if err := json.Unmarshal(payload, &p); err != nil || len(p.Reports) != 1 || p.Reports[0].ID != "app" || len(p.Subjects) != 2 {
		t.Fatalf("payload %+v %v", p, err)
	}
}

type postureSource struct{ objects []map[string]any }

func (s postureSource) Source(provider.Read) (provider.SourceReader, error) { return s, nil }

func (s postureSource) List(context.Context, string) ([]map[string]any, error) { return s.objects, nil }
