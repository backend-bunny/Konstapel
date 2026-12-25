package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// Invalidation and expiry of last-assessment current status
// (add-reporting-current-status tasks 3.4 and 3.5, and the additional
// acceptance cases of tasks 2.2/3.5 and 3.3/3.4). Every trigger here is a
// direct reconciliation: the watches and the periodic recheck are task
// 3.6.

// edit reads obj by its name (and namespace), applies mutate and writes it.
func edit[T client.Object](t *testing.T, c client.Client, obj T, mutate func(T)) {
	t.Helper()
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	mutate(obj)
	if err := c.Update(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
}

func namespaceNamed(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}
func bindingRef(name string) *v1alpha1.ComplianceBinding {
	return &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: name}}
}
func profileNamed(name string) *v1alpha1.ComplianceProfile {
	return &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

// derive reconciles the binding once and returns its current evidence.
func (e *runEnv) derive(name string) (*v1alpha1.CurrentEvidence, ctrl.Result) {
	e.t.Helper()
	res := e.assess(name)
	cur, _ := e.currentOf(name)
	return cur, res
}

// presentRecord is the applicability record a full-binding run of the
// binding starting now would write (2.1's function on the present
// inputs), for a run this test creates.
func (e *runEnv) presentRecord(name string) *v1alpha1.RunApplicability {
	e.t.Helper()
	ctx := context.Background()
	b := e.bindingNamed(name)
	kind, _, err := e.ar.reportingContract(ctx, b)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := e.ar.presentInputs(ctx, b, kind)
	if err != nil || p.in == nil {
		e.t.Fatalf("present inputs: %v %s", err, p.why)
	}
	age, err := bindingMaxEvidenceAge(b)
	if err != nil {
		e.t.Fatal(err)
	}
	rec, err := p.in.record(age.String())
	if err != nil {
		e.t.Fatal(err)
	}
	return rec
}

// setRegistration edits the env's registration and records it probed for
// its revision, as the probe would.
func (e *extEnv) setRegistration(mutate func(*v1alpha1.AssessmentProvider)) {
	e.t.Helper()
	e.setRegistrationThrough(e.c, mutate)
}

// setRegistrationThrough is setRegistration through c: e.raw writes a
// registration that the CRD rejects as an edit.
func (e *extEnv) setRegistrationThrough(c client.Client, mutate func(*v1alpha1.AssessmentProvider)) {
	e.t.Helper()
	edit(e.t, c, &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: e.ap.Name}}, func(ap *v1alpha1.AssessmentProvider) {
		mutate(ap)
		ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: providersNow.Add(-time.Minute)}, nil)
	})
}

// freshExtEnvWith is freshExtEnv with setup applied before the first run
// starts.
func freshExtEnvWith(t *testing.T, setup func(e *extEnv)) (*extEnv, string) {
	t.Helper()
	var e *extEnv
	e = newExtEnv(t, func(*providerv1.CollectRequest) string {
		ev := func(id, subject string) map[string]any {
			m := extEvidence(id, [2]string{subject, "posture"})
			m["observed"] = e.now.Add(-30 * time.Minute).Format(time.RFC3339)
			return m
		}
		return extDoc(t, map[string]any{"evidence": []any{ev("e-a", extDepA), ev("e-b", extDepB)}})
	})
	if setup != nil {
		setup(e)
	}
	name := e.started()
	if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("the first run did not complete: %+v", r.Status.Conditions)
	}
	return e, name
}

// contentSources serves each of its sources' bundles.
type contentSources []*frozenReporting

func (s contentSources) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	for _, x := range s {
		if x.ref == ref {
			return x.Content(ctx, ref)
		}
	}
	return s[0].Content(ctx, ref)
}

func (s contentSources) Freeze(ctx context.Context, ref v1alpha1.BundleReference, dir string) (*bundle.Frozen, bool, error) {
	for _, x := range s {
		if x.ref == ref {
			return x.Freeze(ctx, ref, dir)
		}
	}
	return s[0].Freeze(ctx, ref, dir)
}

// wantChanged checks that the binding's basis run is Usable, applies
// change, and checks that the basis is Changed from then on, also on
// repeated reconciliation, with unavailable counts and no provider call.
func wantChanged(t *testing.T, e *runEnv, run string, calls func() int, change func()) *v1alpha1.CurrentBasis {
	t.Helper()
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, run)
	before := calls()
	change()
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, run)
	changed := cur.Basis.ChangedAt
	if changed == nil || !strings.Contains(cur.Basis.Reason, "changed after the basis run "+run) {
		t.Fatalf("basis %+v", cur.Basis)
	}
	e.now = e.now.Add(time.Minute)
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, run)
	if !cur.Basis.ChangedAt.Equal(changed) {
		t.Fatalf("changedAt moved from %v to %v", changed, cur.Basis.ChangedAt)
	}
	if n := calls(); n != before {
		t.Fatalf("the derivation reached the provider: %d calls, want %d", n, before)
	}
	return cur.Basis
}

// 3.4: each owner case of a registered provider's binding makes current
// status Changed until a newer full-binding run closes.
func TestLastAssessmentRegisteredApplicabilityChanges(t *testing.T) {
	for _, c := range []struct {
		name   string
		setup  func(e *extEnv)
		change func(e *extEnv)
	}{
		{name: "namespace selector", change: func(e *extEnv) {
			edit(t, e.c, bindingRef("rep"), func(b *v1alpha1.ComplianceBinding) {
				b.Spec.NamespaceSelector.MatchLabels = map[string]v1alpha1.LabelValue{"team": "no"}
				b.Spec.EnforcementEpoch++ // admission advances the epoch
			})
		}},
		{name: "profile selection", setup: func(e *extEnv) {
			src := newFrozenReportingFor(t, externaltest.Provider+"/v1", externaltest.CheckKindName, "posture", "images")
			e.ar.Content = src
			edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) { p.Spec.Bundle = src.ref })
		}, change: func(e *extEnv) {
			edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) {
				p.Spec.Policies = append(p.Spec.Policies, v1alpha1.ProfilePolicy{Name: "images"})
				p.Generation++
			})
		}},
		{name: "bundle digest", change: func(e *extEnv) {
			other := newFrozenReportingFor(t, externaltest.Provider+"/v1", externaltest.CheckKindName, "posture", "images")
			e.ar.Content = contentSources{e.ar.Content.(*frozenReporting), other}
			edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) { p.Spec.Bundle = other.ref; p.Generation++ })
		}},
		{name: "check revision", change: func(e *extEnv) {
			// A profile generation changes every check revision of the
			// binding (targeting.CheckRevision) and nothing else.
			edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) { p.Generation++ })
		}},
		{name: "registration replaced with another UID", change: func(e *extEnv) {
			ap := &v1alpha1.AssessmentProvider{}
			if err := e.c.Get(context.Background(), clientKey(e.ap.Name), ap); err != nil {
				t.Fatal(err)
			}
			if err := e.c.Delete(context.Background(), ap); err != nil {
				t.Fatal(err)
			}
			ap.ResourceVersion, ap.UID = "", "uid-reporting-replaced"
			ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: providersNow.Add(-time.Minute)}, nil)
			if err := e.c.Create(context.Background(), ap); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "release digest", change: func(e *extEnv) {
			// The CRD makes the release digest immutable, so the API
			// server refuses this edit. The fixture stores it without
			// validation to show that the basis follows the digest even
			// so.
			e.setRegistrationThrough(e.raw, func(ap *v1alpha1.AssessmentProvider) {
				ap.Spec.Provider.ReleaseDigest = "sha256:" + strings.Repeat("9", 64)
				ap.Generation++
			})
		}},
		{name: "workload recreated with another UID", change: func(e *extEnv) {
			d := &appsv1.Deployment{}
			if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: "team-b", Name: "web"}, d); err != nil {
				t.Fatal(err)
			}
			if err := e.c.Delete(context.Background(), d); err != nil {
				t.Fatal(err)
			}
			if err := e.c.Create(context.Background(), extDeployment("team-b", "web", "uid-dep-b-again", nil)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "workload rollout", change: func(e *extEnv) {
			edit(t, e.c, &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "team-b", Name: "web"}}, func(d *appsv1.Deployment) {
				d.Spec.Template.Spec.Containers = []corev1.Container{{Name: "app", Image: "registry.example/app:2"}}
			})
		}},
		{name: "namespace enters the scope", change: func(e *extEnv) {
			edit(t, e.c, namespaceNamed("other"), func(ns *corev1.Namespace) { ns.Labels["team"] = "yes" })
		}},
		{name: "namespace leaves the scope", change: func(e *extEnv) { moveOut(t, e.c) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, name := freshExtEnvWith(t, c.setup)
			wantChanged(t, e.runEnv, name, e.providerCalls, func() { c.change(e) })
		})
	}
}

// 3.4: the in-tree owner cases: an evaluator version bump, check
// parameters (registered checks accept none), and for the Containers
// shape on the test registry a new image digest of a running container
// (the workload object itself is unchanged).
func TestLastAssessmentInTreeApplicabilityChanges(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(e *inTreeEnv)
	}{
		{"evaluator version", func(e *inTreeEnv) {
			e.ar.InTree = intreetest.RegistryWith(t, func(d *provider.Descriptor) {
				d.Inventory = provider.InventoryContainers
				d.EvaluatorVersion++
			}, intreetest.Containers{})
		}},
		{"image digest", func(e *inTreeEnv) {
			// The kubelet reports another resolved digest (Pod status).
			pod := &corev1.Pod{}
			if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: "team-b", Name: "web-1-x"}, pod); err != nil {
				t.Fatal(err)
			}
			pod.Status.ContainerStatuses[0].ImageID = "registry.example/app@sha256:" + strings.Repeat("d", 64)
			if err := e.c.Status().Update(context.Background(), pod); err != nil {
				t.Fatal(err)
			}
		}},
		{"check parameters", func(e *inTreeEnv) {
			edit(t, e.c, profileNamed("rep"), func(p *v1alpha1.ComplianceProfile) {
				p.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"maxEvidenceAge":"90m"}`)}
				p.Generation++
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newInTreeEnv(t, intreetest.ContainerRegistry(t), inTreeOptions{parameters: `{"maxEvidenceAge":"1h"}`})
			name := e.started()
			if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted {
				t.Fatalf("run: %+v", r.Status.Conditions)
			}
			rec := recordCalls(e.assessEnv)
			reads := func() int {
				rec.mu.Lock()
				defer rec.mu.Unlock()
				n := 0
				for _, l := range rec.lists {
					if strings.HasPrefix(l, postureGVK.Kind) {
						n++
					}
				}
				return n
			}
			wantChanged(t, e.runEnv, name, reads, func() { c.change(e) })
		})
	}
}

// 3.4: the schedule interval, collection timeout, retention and
// destination are not applicability inputs: each keeps the basis Usable
// with the run's counts.
func TestLastAssessmentNonApplicabilityEditsKeepUsable(t *testing.T) {
	e, name := freshExtEnv(t)
	sum := e.run(name).Status.Summary
	for _, mutate := range []func(a *v1alpha1.BindingAssessment){
		func(a *v1alpha1.BindingAssessment) { a.Interval = "12h" },
		func(a *v1alpha1.BindingAssessment) { a.CollectionTimeout = "10m" },
		func(a *v1alpha1.BindingAssessment) { a.Retention = "48h" },
		func(a *v1alpha1.BindingAssessment) {
			a.DestinationRef = &v1alpha1.DestinationReference{Name: "elsewhere", UID: "uid-elsewhere"}
		},
	} {
		edit(t, e.c, bindingRef("rep"), func(b *v1alpha1.ComplianceBinding) { mutate(b.Spec.Assessment); b.Generation++ })
		cur, _ := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, name)
		if cur.Outcomes != sum.Outcomes || cur.Basis.ChangedAt != nil {
			t.Fatalf("after %+v: %+v %+v", e.binding("rep").Spec.Assessment, cur.Outcomes, cur.Basis)
		}
	}
}

// Owner decision D (2026-12-17): labels and annotations of the binding,
// its profile and the registration are not applicability inputs. They
// never change a generation (both CRDs have a status subresource), and
// the digest does not read them: each edit keeps the basis Usable.
func TestLastAssessmentMetadataEditsKeepUsable(t *testing.T) {
	e, name := freshExtEnv(t)
	sum := e.run(name).Status.Summary
	for _, obj := range []client.Object{bindingRef("rep"), profileNamed("rep"), &v1alpha1.AssessmentProvider{ObjectMeta: metav1.ObjectMeta{Name: e.ap.Name}}} {
		edit(t, e.c, obj, func(o client.Object) {
			o.SetLabels(map[string]string{"team": "audit", "edited": "yes"})
			o.SetAnnotations(map[string]string{"example.com/note": "a descriptive edit"})
		})
		cur, _ := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, name)
		if cur.Outcomes != sum.Outcomes || cur.Basis.ChangedAt != nil {
			t.Fatalf("after editing the metadata of %T: %+v %+v", obj, cur.Outcomes, cur.Basis)
		}
	}
}

// 3.4: reverting an observed change stays Changed, also through a
// temporary Unknown state (the contract resolves nothing) and a restart,
// with the first changedAt kept; a newer full-binding run that closes
// after the change gives Usable again from that run.
func TestLastAssessmentRevertStaysChanged(t *testing.T) {
	e, name := freshExtEnv(t)
	calls := e.providerCalls()
	changed := wantChanged(t, e.runEnv, name, e.providerCalls, func() { moveOut(t, e.c) }).ChangedAt

	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), clientKey(e.ap.Name), ap); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Delete(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, name)
	if cur.Basis.ChangedAt == nil || !cur.Basis.ChangedAt.Equal(changed) {
		t.Fatalf("the Unknown state dropped changedAt: %+v", cur.Basis)
	}

	// The registration returns with its UID and the namespace returns to
	// the scope: the present inputs equal the frozen ones again.
	ap.ResourceVersion = ""
	if err := e.c.Create(context.Background(), ap); err != nil {
		t.Fatal(err)
	}
	edit(t, e.c, namespaceNamed("team-b"), func(ns *corev1.Namespace) { ns.Labels["team"] = "yes" })
	if rec := e.presentRecord("rep"); rec.SHA256 != e.run(name).Status.Applicability.SHA256 {
		t.Fatal("the fixture did not revert the inputs")
	}
	for _, restart := range []bool{false, true} {
		if restart {
			e.newProcess()
		}
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisChanged, name)
		if !cur.Basis.ChangedAt.Equal(changed) {
			t.Fatalf("restart %v: changedAt %v, want %v", restart, cur.Basis.ChangedAt, changed)
		}
	}

	// A newer full-binding run that this process started after the
	// registration returned closes (a run that started before then never
	// restores usability: owner decision B).
	base := e.run(name)
	after := e.now.Sub(base.Status.Window.Started.Time) + time.Minute
	newer := e.concluded(base, "newer", after, true, func(r *v1alpha1.AssessmentRun) { r.Status.Applicability = e.presentRecord("rep") })
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, newer.Name)
	if cur.Basis.ChangedAt != nil || cur.Outcomes != newer.Status.Summary.Outcomes {
		t.Fatalf("newer basis %+v %+v", cur.Basis, cur.Outcomes)
	}
	if n := e.providerCalls(); n != calls {
		t.Fatalf("the derivation reached the provider: %d calls, want %d", n, calls)
	}
}

// Acceptance (3.3/3.4): lost observation continuity. A new process with
// equal present inputs is Unknown, never Usable, also when a change was
// made and reverted while no process observed it; a change that persists
// across the restart is Changed.
func TestLastAssessmentLostContinuity(t *testing.T) {
	e, name := freshExtEnv(t)
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)

	// While no controller observes: a change, then its revert.
	e.newProcess()
	moveOut(t, e.c)
	edit(t, e.c, namespaceNamed("team-b"), func(ns *corev1.Namespace) { ns.Labels["team"] = "yes" })
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUnknown, name)
	if !strings.Contains(cur.Basis.Reason, "continuously") || cur.Basis.ChangedAt != nil {
		t.Fatalf("basis %+v", cur.Basis)
	}

	// A change that persists while no controller observes.
	e.newProcess()
	moveOut(t, e.c)
	cur, _ = e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisChanged, name)
}

// Acceptance (3.3/3.4): the scan authorization is an applicability input.
// Its revocation, a narrower scan scope, and a namespace that returns to
// the binding's scope without its scan authorization each make current
// status Changed: matching the older digest again needs the authorization
// back, and the observed change stays sticky even then, also after a
// restart.
func TestLastAssessmentScanAuthorizationChanges(t *testing.T) {
	start := func(t *testing.T) (*scanEnv, string) {
		t.Helper()
		// Scheduled runs are not authorized to scan, so the run collects
		// existing evidence under a recorded scan authorization.
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerManual}
			s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
		}))
		for _, ns := range []string{"team-a", "team-b"} {
			e.setNamespace(ns, func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
		}
		e.st.doc = func(*providerv1.CollectRequest) string {
			ev := func(id, subject string) map[string]any {
				m := extEvidence(id, [2]string{subject, "posture"})
				m["observed"] = e.now.Add(-30 * time.Minute).Format(time.RFC3339)
				return m
			}
			return extDoc(t, map[string]any{"evidence": []any{ev("e-a", extDepA), ev("e-b", extDepB)}})
		}
		name := e.started()
		if r, _ := e.published(name); r.Status.Phase != v1alpha1.RunCompleted || len(e.sc.sent()) != 0 {
			t.Fatalf("run %s %+v, %d scans", r.Status.Phase, r.Status.Conditions, len(e.sc.sent()))
		}
		return e, name
	}
	t.Run("revoked", func(t *testing.T) {
		e, name := start(t)
		wantChanged(t, e.runEnv, name, e.providerCalls, func() {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled })
		})
	})
	t.Run("removed", func(t *testing.T) {
		e, name := start(t)
		wantChanged(t, e.runEnv, name, e.providerCalls, func() {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan = nil })
		})
	})
	t.Run("narrowed", func(t *testing.T) {
		e, name := start(t)
		wantChanged(t, e.runEnv, name, e.providerCalls, func() {
			e.setNamespace("team-b", func(n *corev1.Namespace) { delete(n.Labels, "scan") })
		})
	})
	t.Run("scope restored without the authorization", func(t *testing.T) {
		e, name := start(t)
		frozen := e.run(name).Status.Applicability.SHA256
		changed := wantChanged(t, e.runEnv, name, e.providerCalls, func() {
			e.setNamespace("team-b", func(n *corev1.Namespace) { n.Labels["team"] = "no"; delete(n.Labels, "scan") })
		}).ChangedAt
		e.setNamespace("team-b", func(n *corev1.Namespace) { n.Labels["team"] = "yes" })
		if e.presentRecord("rep").SHA256 == frozen {
			t.Fatal("a restored scope without its scan authorization matches the frozen inputs")
		}
		for _, restart := range []bool{false, true} {
			if restart {
				e.newProcess()
			}
			cur, _ := e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisChanged, name)
		}
		// The authorization returns too: the digest matches again, and the
		// observed change still keeps the basis Changed.
		e.setNamespace("team-b", func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
		if e.presentRecord("rep").SHA256 != frozen {
			t.Fatal("the fixture did not restore the inputs")
		}
		e.newProcess()
		cur, _ := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisChanged, name)
		if !cur.Basis.ChangedAt.Equal(changed) {
			t.Fatalf("changedAt %v, want %v", cur.Basis.ChangedAt, changed)
		}
	})
}

// wantRequeueAt checks the requeue delay of the binding with uid: the
// expiry within one second when it comes before the binding's periodic
// recheck (recheckAfter, task 3.6), and the recheck otherwise.
func wantRequeueAt(t *testing.T, res ctrl.Result, uid types.UID, now, expiry time.Time) {
	t.Helper()
	if recheck := recheckAfter(string(uid)); expiry.Sub(now) >= recheck {
		if res.RequeueAfter != recheck {
			t.Fatalf("requeue after %v at %v, want the recheck %v before the expiry %v", res.RequeueAfter, now, recheck, expiry)
		}
		return
	}
	wantRequeueAtExpiry(t, res, uid, now, expiry)
}

// wantRequeueAtExpiry checks that an expiry earlier than the binding's
// periodic recheck is the requeue delay within one second.
func wantRequeueAtExpiry(t *testing.T, res ctrl.Result, uid types.UID, now, expiry time.Time) {
	t.Helper()
	if expiry.Sub(now) >= recheckAfter(string(uid)) {
		t.Fatalf("fixture: the expiry %v is not earlier than the recheck at %v", expiry, now)
	}
	if d := res.RequeueAfter - expiry.Sub(now); d < 0 || d > time.Second {
		t.Fatalf("requeue after %v at %v, want the expiry %v within one second", res.RequeueAfter, now, expiry)
	}
}

// wantRecheckOnly checks that the requeue delay is the binding's periodic
// recheck: no expiry, and never a requeue at a passed expiry.
func wantRecheckOnly(t *testing.T, res ctrl.Result, uid types.UID) {
	t.Helper()
	if want := recheckAfter(string(uid)); res.RequeueAfter != want {
		t.Fatalf("requeue after %v, want only the recheck %v", res.RequeueAfter, want)
	}
}

// 3.5: with a fake clock and no further run or event, current status moves
// from Usable to Expired at the oldest source evaluation plus
// maxEvidenceAge; the expiry is kept queryable, counts become unavailable,
// and the requeue delay equals the expiry within one second before it and
// never fires at the passed expiry again.
func TestLastAssessmentExpiresWithoutAnEvent(t *testing.T) {
	e, name := freshExtEnv(t)
	sum := e.run(name).Status.Summary
	expiry := sum.OldestEvaluation.Add(2 * time.Hour)
	runs, calls := len(e.runs()), e.providerCalls()
	rec := recordCalls(e.assessEnv)

	uid := e.bindingNamed("rep").UID
	cur, res := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)
	wantRequeueAt(t, res, uid, e.now, expiry)
	if !cur.NextExpiry.Time.Equal(expiry) || !cur.OldestEvaluation.Equal(sum.OldestEvaluation) {
		t.Fatalf("expiry %v oldest %v", cur.NextExpiry, cur.OldestEvaluation)
	}

	// Once the expiry comes before the periodic recheck, the requeue
	// delay is the expiry within one second.
	for _, before := range []time.Duration{2 * time.Minute, time.Second} {
		e.now = expiry.Add(-before)
		cur, res = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, name)
		wantRequeueAtExpiry(t, res, uid, e.now, expiry)
	}
	for _, at := range []time.Time{expiry, expiry.Add(time.Second), expiry.Add(3 * time.Hour)} {
		e.now = at
		cur, res = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisExpired, name)
		switch {
		case cur.NextExpiry == nil || !cur.NextExpiry.Time.Equal(expiry) || !cur.Basis.EarliestExpiry.Time.Equal(expiry):
			t.Fatalf("at %v: expiry %v / %v, want %v kept", at, cur.NextExpiry, cur.Basis.EarliestExpiry, expiry)
		case !strings.Contains(cur.Basis.Reason, "evidence-age limit"):
			t.Fatalf("reason %q", cur.Basis.Reason)
		}
		wantRecheckOnly(t, res, uid)
	}
	if len(e.runs()) != runs || e.providerCalls() != calls {
		t.Fatalf("the expiry started work: %d runs (was %d), %d provider calls (was %d)", len(e.runs()), runs, e.providerCalls(), calls)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, w := range rec.writes {
		if strings.HasPrefix(w, "create") {
			t.Fatalf("the derivation created %s", w)
		}
	}
}

// 3.5: publishing the basis package later, re-applying the status and
// repeated reconciliation before the expiry never change nextExpiry.
func TestLastAssessmentExpiryIsNeverRefreshed(t *testing.T) {
	e, first := freshExtEnv(t)
	run := e.concluded(e.run(first), "publishing", time.Minute, true, func(r *v1alpha1.AssessmentRun) {
		r.Status.Phase = v1alpha1.RunPublishing
		r.Status.Publication = &v1alpha1.PublicationStatus{Phase: "Pending", PublicationID: "p-1"}
	})
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, run.Name)
	expiry := cur.NextExpiry.DeepCopy()
	check := func(step string) {
		t.Helper()
		cur, res := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, run.Name)
		if !cur.NextExpiry.Equal(expiry) || !cur.Basis.EarliestExpiry.Equal(expiry) {
			t.Fatalf("%s: expiry %v / %v, want %v", step, cur.NextExpiry, cur.Basis.EarliestExpiry, expiry)
		}
		wantRequeueAt(t, res, e.bindingNamed("rep").UID, e.now, expiry.Time)
	}

	// The package is published later.
	e.now = e.now.Add(10 * time.Minute)
	r := e.run(run.Name)
	r.Status.Phase = v1alpha1.RunCompleted
	r.Status.Publication.Phase = "Published"
	e.seedStatus(r)
	check("published")

	// The status is applied again as it is, by another writer.
	b := e.binding("rep")
	if err := e.c.Status().Update(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	check("re-applied")

	// Repeated reconciliation writes nothing and keeps the expiry.
	rv := e.binding("rep").ResourceVersion
	for range 3 {
		e.now = e.now.Add(5 * time.Minute)
		check("reconciled")
	}
	if e.binding("rep").ResourceVersion != rv {
		t.Fatal("reconciliation rewrote an unchanged basis")
	}
}

// 3.5: a shorter maxEvidenceAge moves the expiry earlier at once (to
// Expired when it already passed); a longer one never extends it, also
// after a temporary reduction and a restart; a newer basis starts a new
// earliest expiry.
func TestLastAssessmentEvidenceAgeChanges(t *testing.T) {
	setAge := func(e *extEnv, age string) {
		t.Helper()
		edit(t, e.c, bindingRef("rep"), func(b *v1alpha1.ComplianceBinding) {
			b.Spec.Assessment.MaxEvidenceAge = v1alpha1.Duration(age)
			b.Generation++
		})
	}
	t.Run("already passed", func(t *testing.T) {
		e, name := freshExtEnv(t)
		oldest := e.run(name).Status.Summary.OldestEvaluation.Time
		setAge(e, "15m")
		cur, _ := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisExpired, name)
		if want := oldest.Add(15 * time.Minute); !cur.NextExpiry.Time.Equal(want) {
			t.Fatalf("expiry %v, want %v", cur.NextExpiry, want)
		}
		setAge(e, "2h")
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisExpired, name)
	})
	t.Run("reduced, restored and restarted", func(t *testing.T) {
		e, name := freshExtEnv(t)
		oldest := e.run(name).Status.Summary.OldestEvaluation.Time
		reduced := oldest.Add(time.Hour)
		setAge(e, "1h")
		cur, res := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, name)
		if !cur.NextExpiry.Time.Equal(reduced) {
			t.Fatalf("expiry %v, want %v at once", cur.NextExpiry, reduced)
		}
		wantRequeueAt(t, res, e.bindingNamed("rep").UID, e.now, reduced)
		for _, age := range []string{"3h", "2h"} {
			setAge(e, age)
			cur, res = e.derive("rep")
			if !cur.NextExpiry.Time.Equal(reduced) {
				t.Fatalf("maxEvidenceAge %s extended the expiry to %v", age, cur.NextExpiry)
			}
			wantRequeueAt(t, res, e.bindingNamed("rep").UID, e.now, reduced)
		}
		// A restart reconstructs the earliest expiry from the binding's
		// status; the basis is Unknown until applicability is established,
		// and Expired once the kept expiry passed.
		e.newProcess()
		cur, res = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUnknown, name)
		if cur.Basis.EarliestExpiry == nil || !cur.Basis.EarliestExpiry.Time.Equal(reduced) {
			t.Fatalf("after a restart the earliest expiry is %v, want %v", cur.Basis.EarliestExpiry, reduced)
		}
		// The kept expiry is still requeued while the basis is Unknown.
		wantRequeueAt(t, res, e.bindingNamed("rep").UID, e.now, reduced)
		e.now = reduced.Add(-time.Minute)
		_, res = e.derive("rep")
		wantRequeueAtExpiry(t, res, e.bindingNamed("rep").UID, e.now, reduced)
		e.now = reduced
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisExpired, name)
		if !cur.NextExpiry.Time.Equal(reduced) {
			t.Fatalf("expiry %v, want %v", cur.NextExpiry, reduced)
		}

		// A newer basis has its own earliest expiry.
		newer := e.concluded(e.run(name), "newer", time.Minute, true, func(r *v1alpha1.AssessmentRun) {
			r.Status.Applicability = e.presentRecord("rep")
			r.Status.Window.Started, r.Status.Window.Closed = metav1.NewTime(reduced.Add(-5*time.Minute)), &metav1.Time{Time: reduced}
			r.Status.Summary.OldestEvaluation = &metav1.Time{Time: reduced.Add(-10 * time.Minute)}
		})
		cur, _ = e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, newer.Name)
		if want := reduced.Add(110 * time.Minute); !cur.NextExpiry.Time.Equal(want) {
			t.Fatalf("newer basis expiry %v, want %v", cur.NextExpiry, want)
		}
	})
}

// 3.5: a basis without an attributable observation has no expiry and
// never a pass: its incomplete counts stay as the run recorded them.
func TestLastAssessmentWithoutAttributableEvidenceHasNoExpiry(t *testing.T) {
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return `{"evidence":[]}` })
	name := e.started()
	r, _ := e.published(name)
	if s := r.Status.Summary; s == nil || s.Evidence.Attributable != 0 || s.OldestEvaluation != nil || s.Export != "Assessment" {
		t.Fatalf("fixture %s %+v", r.Status.Phase, r.Status.Summary)
	}
	for _, later := range []time.Duration{0, 5 * time.Hour, 20 * time.Hour} {
		e.now = r.Status.Window.Closed.Add(later)
		cur, res := e.derive("rep")
		wantBasis(t, cur, v1alpha1.BasisUsable, name)
		switch {
		case cur.NextExpiry != nil || cur.Basis.EarliestExpiry != nil || cur.OldestEvaluation != nil:
			t.Fatalf("an expiry without attributable evidence: %+v", cur)
		case cur.Outcomes != (v1alpha1.OutcomeCounts{}) || cur.Evidence != r.Status.Summary.Evidence || cur.Evidence.Completeness == "Complete":
			t.Fatalf("counts %+v %+v", cur.Evidence, cur.Outcomes)
		}
		wantRecheckOnly(t, res, e.bindingNamed("rep").UID)
	}
}

// Acceptance (2.2/3.5): summaries that do not prove the source evaluation
// times of their counts never give a fresh pass or fail: attributable
// evidence without a source evaluation time, a time without attributable
// evidence, a time after the closure, outcome counts that are not the
// attributable observations, and an invalid recorded maxEvidenceAge are
// Unknown; nothing is reconstructed from present state.
func TestLastAssessmentUnprovenEvaluationTimesAreUnknown(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		mutate       func(r *v1alpha1.AssessmentRun)
	}{
		{"attributable without a time", "without a source evaluation time", func(r *v1alpha1.AssessmentRun) { r.Status.Summary.OldestEvaluation = nil }},
		{"a time without attributable evidence", "without attributable evidence", func(r *v1alpha1.AssessmentRun) {
			r.Status.Summary.Evidence = v1alpha1.EvidenceSummary{Completeness: "Incomplete", Expected: 2, Missing: 2}
			r.Status.Summary.Outcomes = v1alpha1.OutcomeCounts{}
		}},
		{"a time after the closure", "after its closure", func(r *v1alpha1.AssessmentRun) {
			r.Status.Summary.OldestEvaluation = &metav1.Time{Time: r.Status.Window.Closed.Add(time.Second)}
		}},
		{"outcomes that are not the attributable evidence", "do not equal", func(r *v1alpha1.AssessmentRun) { r.Status.Summary.Outcomes.Pass = 3 }},
		{"invalid recorded maxEvidenceAge", "maxEvidenceAge", func(r *v1alpha1.AssessmentRun) { r.Status.Applicability.MaxEvidenceAge = "forever" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, first := freshExtEnv(t)
			r := e.concluded(e.run(first), "unproven", time.Minute, true, c.mutate)
			cur, res := e.derive("rep")
			wantBasis(t, cur, v1alpha1.BasisUnknown, r.Name)
			if !strings.Contains(cur.Basis.Reason, c.reason) {
				t.Fatalf("reason %q", cur.Basis.Reason)
			}
			wantRecheckOnly(t, res, e.bindingNamed("rep").UID)
		})
	}
}

// Acceptance (2.2/3.5): a registered provider's evaluator does not apply
// the binding's evidence-age limit. Attributable evidence it evaluated
// earlier than the recorded maxEvidenceAge before the closure is Expired at
// once and never shown as a fresh pass.
func TestLastAssessmentRegisteredEvidenceOlderThanItsAgeIsExpired(t *testing.T) {
	var e *extEnv
	e = newExtEnv(t, func(*providerv1.CollectRequest) string {
		ev := func(id, subject string) map[string]any {
			m := extEvidence(id, [2]string{subject, "posture"})
			m["observed"] = e.now.Add(-3 * time.Hour).Format(time.RFC3339)
			return m
		}
		return extDoc(t, map[string]any{"evidence": []any{ev("e-a", extDepA), ev("e-b", extDepB)}})
	})
	name := e.started()
	r, _ := e.published(name)
	if s := r.Status.Summary; r.Status.Phase != v1alpha1.RunCompleted || s.Outcomes.Pass != 2 {
		t.Fatalf("fixture %s %+v", r.Status.Phase, s)
	}
	cur, _ := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisExpired, name)
}

// Acceptance (2.2/3.5): Trivy's processedAt is only an upper bound of the
// scan time, never a proven source evaluation time. A Trivy run on the
// test registry whose reports carry processedAt, including a finding at
// the threshold, gives current status without a pass or a fail, without a
// source evaluation time and without an expiry, and leaves the run's
// historical summary as it is.
func TestLastAssessmentTrivyProcessedAtIsNeverFresh(t *testing.T) {
	e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{})
	name := e.started()
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	if r.Status.Applicability == nil {
		t.Fatal("the Trivy run recorded no applicability basis")
	}
	before := *r.Status.Summary
	cur, res := e.derive("rep")
	wantBasis(t, cur, v1alpha1.BasisUsable, name)
	switch {
	case cur.Outcomes.Pass != 0 || cur.Outcomes.Fail != 0 || cur.Evidence.Attributable != 0:
		t.Fatalf("a processedAt report gave a verdict: %+v %+v", cur.Evidence, cur.Outcomes)
	case cur.OldestEvaluation != nil || cur.NextExpiry != nil || cur.Basis.EarliestExpiry != nil:
		t.Fatalf("processedAt became a source evaluation time: %v %v", cur.OldestEvaluation, cur.NextExpiry)
	}
	wantRecheckOnly(t, res, e.bindingNamed("rep").UID)
	if after := *e.run(name).Status.Summary; !equalJSON(after, before) {
		t.Fatalf("the derivation changed the run's summary: %+v", after)
	}
}
