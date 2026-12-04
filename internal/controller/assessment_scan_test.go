package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Scan freeze and dispatch (add-external-assessment-providers 4.1.2): the
// binding authorizes, the run freezes the exact registration, contract,
// checks, limits and scope as scan input version 1, and dispatch re-checks
// authorization, takes the binding's minInterval reservation and sends
// Start before collection under one ScanKey. The provider is served by the
// public kit over mutual TLS, so every Start also passes the kit's scan
// input enforcement.

// extScanner is a registered provider's Scanner, keyed like the reference
// worker: one operation per run UID, a repeated key returns it, another
// input digest under the same run is OPERATION_CONFLICT.
type extScanner struct {
	mu     sync.Mutex
	starts []*providerv1.StartRequest
	ops    map[string]*providerv1.Operation
	// answer, when set, may fail a Start after its operation is recorded
	// (a lost response); n counts Starts from 1.
	answer func(n int) error
	// shape adjusts an operation when it is created.
	shape func(*providerv1.Operation)
	// log records the call order shared with the collector.
	log func(string)
}

func (s *extScanner) Start(_ context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts = append(s.starts, proto.CloneOf(req))
	if s.log != nil {
		s.log("start")
	}
	in, err := providerkit.ParseScanInput(req.GetInput(), 0)
	if err != nil {
		return nil, err
	}
	run := req.GetKey().GetRunUid()
	op, ok := s.ops[run]
	switch {
	case ok && op.GetKey().GetInputDigest() != req.GetKey().GetInputDigest():
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT, "run %s is recorded with input %s", run, op.GetKey().GetInputDigest())
	case !ok:
		op = &providerv1.Operation{OperationId: "scan-" + run, Key: proto.CloneOf(req.GetKey()), State: providerv1.OperationState_OPERATION_STATE_PENDING,
			Attempt: 1, MaxAttempts: in.Limits.MaxAttempts}
		if s.shape != nil {
			s.shape(op)
		}
		if s.ops == nil {
			s.ops = map[string]*providerv1.Operation{}
		}
		s.ops[run] = op
	}
	if s.answer != nil {
		if err := s.answer(len(s.starts)); err != nil {
			return nil, err
		}
	}
	return proto.CloneOf(op), nil
}

func (s *extScanner) find(id string) (*providerv1.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, op := range s.ops {
		if op.GetOperationId() == id {
			return proto.CloneOf(op), nil
		}
	}
	return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "no operation %s", id)
}

func (s *extScanner) Get(_ context.Context, id string) (*providerv1.Operation, error) {
	return s.find(id)
}
func (s *extScanner) Cancel(_ context.Context, id string) (*providerv1.Operation, error) {
	return s.find(id)
}

func (s *extScanner) sent() []*providerv1.StartRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.starts)
}

// scanEnv is an extEnv whose registration allows Scan, whose endpoint
// describes it and serves sc, and whose binding carries a scan block.
type scanEnv struct {
	*extEnv
	sc    *extScanner
	order []string
	mu    sync.Mutex
}

type scanOptions struct {
	description  func(*providerv1.DescribeResponse)
	registration func(*v1alpha1.AssessmentProvider)
}

func scanAuth(mutate ...func(*v1alpha1.ScanAuthorization)) *v1alpha1.ScanAuthorization {
	s := &v1alpha1.ScanAuthorization{Mode: v1alpha1.ScanModeEnabled, Contract: v1alpha1.ScanContract(externaltest.Provider + "/v1"),
		Targets: &v1alpha1.ScanTargets{NamespaceSelector: &v1alpha1.NamespaceSelector{}}, Limits: &v1alpha1.ScanLimits{}}
	for _, m := range mutate {
		m(s)
	}
	return s
}

func newScanEnv(t *testing.T, block *v1alpha1.ScanAuthorization, opts ...func(*scanOptions)) *scanEnv {
	t.Helper()
	var o scanOptions
	for _, f := range opts {
		f(&o)
	}
	se := &scanEnv{sc: &extScanner{}}
	se.sc.log = se.record
	var doc string
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc }, func(so *externaltest.ServerOptions) {
		d := externaltest.Description()
		d.Capabilities = append(d.Capabilities, providerv1.Capability_CAPABILITY_SCAN)
		if o.description != nil {
			o.description(d)
		}
		so.Description = d
		so.Handlers.Scanner = se.sc
	})
	doc = extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"}), extEvidence("e-b", [2]string{extDepB, "posture"})}})
	e.st.collect = func(context.Context) error { se.record("collect"); return nil }
	se.extEnv = e
	se.setRegistration(func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityScan, v1alpha1.ProviderCapabilityEvaluate}
		if o.registration != nil {
			o.registration(ap)
		}
	})
	se.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan = block })
	return se
}

func (e *scanEnv) record(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.order = append(e.order, s)
}

func (e *scanEnv) calls() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.order)
}

// setRegistration edits the registration and records it probed Ready for
// its revision, as the probe would.
func (e *scanEnv) setRegistration(mutate func(*v1alpha1.AssessmentProvider)) {
	e.t.Helper()
	ap := &v1alpha1.AssessmentProvider{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap); err != nil {
		e.t.Fatal(err)
	}
	mutate(ap)
	ap.Status = external.Status(ap, external.Observation{Generation: ap.Generation, At: providersNow.Add(-time.Minute)}, nil)
	if err := e.c.Update(context.Background(), ap); err != nil {
		e.t.Fatal(err)
	}
}

func (e *scanEnv) setBinding(mutate func(*v1alpha1.ComplianceBinding)) {
	e.t.Helper()
	b := e.binding("rep")
	mutate(b)
	if err := e.c.Update(context.Background(), b); err != nil {
		e.t.Fatal(err)
	}
}

func (e *scanEnv) setNamespace(name string, mutate func(*corev1.Namespace)) {
	e.t.Helper()
	ns := &corev1.Namespace{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, ns); err != nil {
		e.t.Fatal(err)
	}
	mutate(ns)
	if err := e.c.Update(context.Background(), ns); err != nil {
		e.t.Fatal(err)
	}
}

func (e *scanEnv) reservation() *v1alpha1.ScanReservation {
	b := e.binding("rep")
	if b.Status.Assessment == nil {
		return nil
	}
	return b.Status.Assessment.ScanReservation
}

// finish steps a run until it is Completed or Failed.
func (e *scanEnv) finish(name string) *v1alpha1.AssessmentRun {
	e.t.Helper()
	for range 5 {
		if r := e.run(name); runDone(r) {
			return r
		}
		e.step(name)
	}
	r := e.run(name)
	if !runDone(r) {
		e.t.Fatalf("run %s did not finish: %s %+v", name, r.Status.Phase, r.Status.Conditions)
	}
	return r
}

// next plans the binding at e.now and starts the run it admits.
func (e *scanEnv) next() string {
	e.t.Helper()
	e.assess("rep")
	s := e.schedule("rep")
	if s.ActiveRun == nil {
		e.t.Fatalf("no run admitted at %s: %+v", e.now, s)
	}
	e.step(s.ActiveRun.Name)
	return s.ActiveRun.Name
}

func condOf(r *v1alpha1.AssessmentRun, typ string) *metav1.Condition {
	return meta.FindStatusCondition(r.Status.Conditions, typ)
}

func nsRevision(t *testing.T, e *scanEnv, name string) string {
	t.Helper()
	ns := &corev1.Namespace{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, ns); err != nil {
		t.Fatal(err)
	}
	o, err := runtime.DefaultUnstructuredConverter.ToUnstructured(ns)
	if err != nil {
		t.Fatal(err)
	}
	return collector.WorkloadState(o)
}

// expectedInput is the scan input the default env freezes: both target
// namespaces as namespace subjects without checks and both Deployments
// expecting posture, sorted by UID.
func expectedInput(t *testing.T, e *scanEnv, timeout uint64, attempts uint32) []byte {
	t.Helper()
	p := e.staged(e.schedule("rep").ActiveRun.Name)
	in := &providerkit.ScanInput{Version: 1, Provider: providerkit.ScanContract{Name: externaltest.Provider, Version: 1}, Content: []string{p.Bundle.Digest},
		Checks: []string{"posture"}, Cluster: "kube-system:test", Limits: providerkit.ScanLimits{MaxAttempts: attempts, TimeoutSeconds: timeout},
		Subjects: []providerkit.ScanSubject{
			{UID: extDepA, NamespaceUID: "uid-team-a", Resource: "apps/v1/deployments", Name: "web", Revision: p.Inventory.Subjects[0].Revision, Checks: []string{"posture"}},
			{UID: extDepB, NamespaceUID: "uid-team-b", Resource: "apps/v1/deployments", Name: "web", Revision: p.Inventory.Subjects[1].Revision, Checks: []string{"posture"}},
			{UID: "uid-team-a", NamespaceUID: "uid-team-a", Resource: providerkit.NamespaceResource, Name: "team-a", Revision: nsRevision(t, e, "team-a"), Checks: []string{}},
			{UID: "uid-team-b", NamespaceUID: "uid-team-b", Resource: providerkit.NamespaceResource, Name: "team-b", Revision: nsRevision(t, e, "team-b"), Checks: []string{}},
		}}
	b, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An authorized scheduled run freezes its scan once, in the same step as
// its inventory, then dispatches exactly one Start before collecting:
// the exact registration and contract, the checks, the default limits and
// the effective scope (every binding target for {}) as scan input
// version 1, whose bytes are staged and whose digest is the key's; the
// binding's reservation is taken first and the operation recorded when
// Start returns. Nothing in the input is an image, command, credential,
// cloud account or region.
func TestScanIsFrozenAndDispatchedBeforeCollection(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	name := e.started()
	r := e.run(name)
	st := r.Status.Scan
	switch {
	case st == nil || st.Authorization != v1alpha1.RunScanAuthorized || st.Reason != "" || st.State != v1alpha1.RunScanPending:
		t.Fatalf("status.scan %+v", st)
	case st.Trigger != v1alpha1.TriggerScheduled || st.BindingGeneration != e.binding("rep").Generation:
		t.Fatalf("trigger/generation %+v", st)
	case *st.Contract != (v1alpha1.FrozenScanContract{Name: externaltest.Provider, Version: 1}):
		t.Fatalf("contract %+v", st.Contract)
	case *st.Registration != (v1alpha1.FrozenScanRegistration{Name: "reporting", UID: "uid-reporting", Revision: 1, ReleaseDigest: externaltest.Release, ProtocolRevision: int32(providerkit.ProtocolVersion)}):
		t.Fatalf("registration %+v", st.Registration)
	case !slices.Equal(st.Checks, []string{"posture"}):
		t.Fatalf("checks %v", st.Checks)
	case *st.Limits != (v1alpha1.FrozenScanLimits{Timeout: "2h0m0s", MinInterval: "24h0m0s", MaxAttempts: 3}):
		t.Fatalf("limits %+v", st.Limits)
	case st.Scope == nil || st.Scope.Namespaces != 2 || st.Scope.Workloads != 2 || st.Dispatch != nil || st.Operation != nil:
		t.Fatalf("scope %+v dispatch %+v", st.Scope, st.Dispatch)
	case condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionTrue || condOf(r, v1alpha1.ConditionScanDispatched).Status != metav1.ConditionUnknown:
		t.Fatalf("conditions %+v", r.Status.Conditions)
	case len(e.sc.sent()) != 0 || len(e.st.sent()) != 0 || e.reservation() != nil:
		t.Fatal("the freeze dispatched something")
	}
	staged, err := os.ReadFile(filepath.Join(e.rr.staging(r), scanInputStaged))
	if err != nil {
		t.Fatal(err)
	}
	want := expectedInput(t, e, 7200, 3)
	if string(staged) != string(want) || st.InputDigest != providerkit.Digest(want) {
		t.Fatalf("staged input\n got %s\nwant %s", staged, want)
	}
	in, _ := providerkit.ParseScanInput(staged, 0)
	if st.Scope.SHA256 != strings.TrimPrefix(in.SubjectsDigest(), "sha256:") {
		t.Fatalf("scope digest %s", st.Scope.SHA256)
	}
	// Exactly the members of version 1: no parameter, image, command,
	// credential, cloud account or region can reach a provider.
	var generic map[string]any
	if err := json.Unmarshal(staged, &generic); err != nil {
		t.Fatal(err)
	}
	var members []string
	for k := range generic {
		members = append(members, k)
	}
	slices.Sort(members)
	if strings.Join(members, ",") != "checks,cluster,content,limits,provider,subjects,version" {
		t.Fatalf("input members %v", members)
	}
	for _, s := range generic["subjects"].([]any) {
		if len(s.(map[string]any)) != 6 {
			t.Fatalf("subject members %v", s)
		}
	}
	for _, leak := range []string{"image", "command", "credential", "secret", "region", "account", "arn:", "alice", "owner"} {
		if strings.Contains(strings.ToLower(string(staged)), leak) {
			t.Fatalf("input carries %q: %s", leak, staged)
		}
	}

	dispatchAt := e.now.Add(20 * time.Second)
	e.now = dispatchAt
	e.step(name)
	r = e.run(name)
	starts := e.sc.sent()
	if len(starts) != 1 {
		t.Fatalf("%d starts", len(starts))
	}
	s0 := starts[0]
	key := &providerv1.ScanKey{RunUid: string(r.UID), RegistrationUid: "uid-reporting", RegistrationRevision: 1, InputDigest: st.InputDigest}
	switch {
	case !proto.Equal(s0.GetKey(), key):
		t.Fatalf("key %v, want %v", s0.GetKey(), key)
	case string(s0.GetInput()) != string(staged):
		t.Fatal("Start did not carry the staged input")
	case !proto.Equal(s0.GetScope(), in.Scope()) || len(s0.GetScope().GetNamespaces()) != 2:
		t.Fatalf("scope %v, want the input's namespace subjects", s0.GetScope())
	case !s0.GetDeadline().AsTime().Equal(dispatchAt.Add(2 * time.Hour)):
		t.Fatalf("deadline %v, want reservedAt + timeout", s0.GetDeadline().AsTime())
	case s0.GetPayloadVersion() != 1:
		t.Fatalf("payload version %d", s0.GetPayloadVersion())
	}
	if got := e.calls(); len(got) < 2 || got[0] != "start" || got[1] != "collect" {
		t.Fatalf("call order %v: Start precedes collection", got)
	}
	res := e.reservation()
	st = r.Status.Scan
	switch {
	case res == nil || res.RunUID != string(r.UID) || !res.ReservedAt.Time.Equal(dispatchAt):
		t.Fatalf("binding reservation %+v", res)
	case st.Dispatch == nil || !st.Dispatch.ReservedAt.Time.Equal(dispatchAt) || !st.Dispatch.Deadline.Time.Equal(dispatchAt.Add(2*time.Hour)):
		t.Fatalf("dispatch %+v", st.Dispatch)
	case st.Operation == nil || st.Operation.ID != "scan-"+string(r.UID) || st.State != v1alpha1.RunScanDispatched || st.NextEligibleAt != nil:
		t.Fatalf("operation %+v state %s", st.Operation, st.State)
	case condOf(r, v1alpha1.ConditionScanDispatched).Status != metav1.ConditionTrue:
		t.Fatalf("ScanDispatched %+v", condOf(r, v1alpha1.ConditionScanDispatched))
	}
	r = e.finish(name)
	if r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Evidence.Completeness != "Complete" {
		t.Fatalf("closure %s %+v", r.Status.Phase, r.Status.Summary)
	}
	if len(e.sc.sent()) != 1 {
		t.Fatal("collection or evaluation sent another Start")
	}
	// The planner's status apply never writes or removes the reservation.
	before := e.binding("rep").ResourceVersion
	e.assess("rep")
	e.assess("rep")
	if b := e.binding("rep"); b.Status.Assessment.ScanReservation == nil || b.Status.Assessment.ScanReservation.RunUID != string(r.UID) {
		t.Fatalf("reservation lost: %+v", b.Status.Assessment)
	} else if b.ResourceVersion != before && e.binding("rep").ResourceVersion != b.ResourceVersion {
		t.Fatal("the planner rewrites an unchanged status")
	}
	rv := e.binding("rep").ResourceVersion
	e.assess("rep")
	if e.binding("rep").ResourceVersion != rv {
		t.Fatal("the planner rewrites an unchanged status because of the reservation")
	}
}

// Authorizations that cannot be honored are Refused with their reason and
// a limitation; those that do not apply are NotAuthorized without one.
// Either way no Start is sent, existing evidence is collected and
// enforcement does not change.
func TestScanRefusalsCollectExistingEvidence(t *testing.T) {
	for name, c := range map[string]struct {
		block  *v1alpha1.ScanAuthorization
		opts   []func(*scanOptions)
		auth   v1alpha1.RunScanAuthorization
		reason v1alpha1.RunScanReason
		// incompatible: the endpoint cannot serve the frozen collection
		// either, so the collection is explicitly incomplete before its
		// Collect is sent (a Diagnostic package, as without a scan).
		incompatible bool
	}{
		"mode Disabled": {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Mode = v1alpha1.ScanModeDisabled }), nil,
			v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedDisabled, false},
		"trigger not listed": {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerManual} }), nil,
			v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedTrigger, false},
		"contract mismatch": {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Contract = externaltest.Provider + "/v2" }), nil,
			v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedContractMismatch), false},
		"registration without Scan": {scanAuth(), []func(*scanOptions){func(o *scanOptions) {
			o.registration = func(ap *v1alpha1.AssessmentProvider) {
				ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityEvaluate}
			}
		}}, v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedNotAvailable), false},
		"endpoint unavailable for the scan": {scanAuth(), []func(*scanOptions){func(o *scanOptions) {
			// The endpoint stopped describing Scan since it was probed.
			o.description = func(d *providerv1.DescribeResponse) {
				d.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_EVALUATE}
			}
		}}, v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedProviderUnavailable), true},
		"unknown check": {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Checks = []v1alpha1.ScanCheckName{"posture", "not-selected"} }), nil,
			v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedUnknownCheck), false},
		"check kind not described": {scanAuth(), []func(*scanOptions){func(o *scanOptions) {
			o.description = func(d *providerv1.DescribeResponse) {
				d.Checks = []*providerv1.CheckKind{{Kind: "other.example.io/v1/Other"}}
			}
		}}, v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedNoTargets), true},
		"empty scope": {scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "never"}}
		}), nil, v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedNoTargets), false},
		"over the subject bound": {scanAuth(), []func(*scanOptions){func(o *scanOptions) {
			o.description = func(d *providerv1.DescribeResponse) { d.Limits = &providerv1.Limits{MaxSubjects: 3} }
		}}, v1alpha1.RunScanRefused, v1alpha1.RunScanReason(v1alpha1.ScanRefusedLimitExceeded), false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, c.block, c.opts...)
			epoch := e.binding("rep").Spec.EnforcementEpoch
			run := e.started()
			r := e.run(run)
			st := r.Status.Scan
			ac := condOf(r, v1alpha1.ConditionScanAuthorized)
			switch {
			case st == nil || st.Authorization != c.auth || st.Reason != c.reason || st.State != "" || st.InputDigest != "" || st.Dispatch != nil:
				t.Fatalf("status.scan %+v", st)
			case ac == nil || ac.Status != metav1.ConditionFalse || ac.Reason != string(c.reason) || condOf(r, v1alpha1.ConditionScanDispatched) != nil:
				t.Fatalf("conditions %+v", r.Status.Conditions)
			}
			if _, err := os.Stat(filepath.Join(e.rr.staging(r), scanInputStaged)); !os.IsNotExist(err) {
				t.Fatal("a scan input was staged")
			}
			r = e.finish(run)
			ev := condOf(r, v1alpha1.ConditionEvidenceComplete)
			collections := 1
			if c.incompatible {
				collections = 0
				if r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Export != "Diagnostic" {
					t.Fatalf("an incompatible endpoint's collection: %s %+v", r.Status.Phase, r.Status.Summary)
				}
			}
			if len(e.sc.sent()) != 0 || len(e.st.sent()) != collections || e.reservation() != nil {
				t.Fatalf("%d starts, %d collections, reservation %+v", len(e.sc.sent()), len(e.st.sent()), e.reservation())
			}
			limited := strings.Contains(ev.Message, "scan that was refused ("+string(c.reason)+")")
			if c.auth == v1alpha1.RunScanRefused {
				if !limited || r.Status.Summary.Evidence.Completeness != "Incomplete" {
					t.Fatalf("refusal limitation: %+v %+v", ev, r.Status.Summary)
				}
			} else if limited || strings.Contains(ev.Message, "scan") {
				t.Fatalf("a not authorized scan is not a limitation: %+v", ev)
			}
			if b := e.binding("rep"); b.Spec.EnforcementEpoch != epoch {
				t.Fatal("enforcement changed")
			}
			if r.Status.Phase != v1alpha1.RunCompleted {
				t.Fatalf("phase %s", r.Status.Phase)
			}
		})
	}
}

// A binding without a block writes no status.scan: its runs never scan.
func TestRunsWithoutAScanBlockRecordNoScan(t *testing.T) {
	e := newScanEnv(t, nil)
	name := e.started()
	r := e.finish(name)
	if r.Status.Scan != nil || condOf(r, v1alpha1.ConditionScanAuthorized) != nil || len(e.sc.sent()) != 0 || r.Status.Phase != v1alpha1.RunCompleted {
		t.Fatalf("scan %+v, %d starts, %s", r.Status.Scan, len(e.sc.sent()), r.Status.Phase)
	}
}

// A request run's scope is its namespace: outside the scan selector it is
// NotAuthorized; inside, only that namespace is frozen. A request never
// enables a scan the binding does not list.
func TestRequestRunScanScope(t *testing.T) {
	sel := &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
	for name, c := range map[string]struct {
		triggers []v1alpha1.TriggerType
		ns       string
		auth     v1alpha1.RunScanAuthorization
		reason   v1alpha1.RunScanReason
	}{
		"Request not listed":    {[]v1alpha1.TriggerType{v1alpha1.TriggerScheduled}, "team-a", v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedTrigger},
		"outside the selector":  {[]v1alpha1.TriggerType{v1alpha1.TriggerRequest}, "team-b", v1alpha1.RunScanNotAuthorized, v1alpha1.ScanNotAuthorizedNamespace},
		"selected and listed":   {[]v1alpha1.TriggerType{v1alpha1.TriggerRequest}, "team-a", v1alpha1.RunScanAuthorized, ""},
		"selected, both listed": {[]v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerRequest}, "team-a", v1alpha1.RunScanAuthorized, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
				s.Triggers, s.Targets.NamespaceSelector, s.Limits.MinInterval = c.triggers, sel, "1h"
			}))
			e.setNamespace("team-a", func(ns *corev1.Namespace) { ns.Labels["scan"] = "yes" })
			// The scheduled run first; then the request's.
			first := e.started()
			e.finish(first)
			e.now = e.now.Add(2 * time.Hour)
			q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: c.ns, Name: "check", CreationTimestamp: metav1.NewTime(e.now)},
				Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
			if err := e.c.Create(context.Background(), q); err != nil {
				t.Fatal(err)
			}
			starts := len(e.sc.sent())
			e.assess("rep")
			name := e.schedule("rep").ActiveRun.Name
			if e.run(name).Spec.Scope != v1alpha1.RunScopeNamespace {
				t.Fatalf("admitted %s, not the request's run", name)
			}
			e.step(name)
			st := e.run(name).Status.Scan
			if st == nil || st.Authorization != c.auth || st.Reason != c.reason || st.Trigger != v1alpha1.TriggerRequest {
				t.Fatalf("status.scan %+v", st)
			}
			e.finish(name)
			sent := e.sc.sent()[starts:]
			if c.auth != v1alpha1.RunScanAuthorized {
				if len(sent) != 0 {
					t.Fatal("a request run scanned")
				}
				return
			}
			if len(sent) != 1 || len(sent[0].GetScope().GetNamespaces()) != 1 || sent[0].GetScope().GetNamespaces()[0].GetUid() != "uid-team-a" ||
				st.Scope.Namespaces != 1 || st.Scope.Workloads != 1 {
				t.Fatalf("request scan %v, scope %+v", sent, st.Scope)
			}
		})
	}
}

// A frozen scan keeps its settings and scope: widening the selector or the
// targets, changing limits and unrelated edits change neither status.scan
// nor the input Start carries, and never revoke it; only a later run uses
// the new settings.
func TestFrozenScanIgnoresLaterWideningAndUnrelatedEdits(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
	}))
	e.setNamespace("team-a", func(ns *corev1.Namespace) { ns.Labels["scan"] = "yes" })
	name := e.started()
	frozen := e.run(name).Status.Scan.DeepCopy()
	staged, _ := os.ReadFile(filepath.Join(e.rr.staging(e.run(name)), scanInputStaged))
	// Widen: team-b selected, a new target namespace, a selector rewrite
	// that keeps team-a, longer limits, another retention.
	e.setNamespace("team-b", func(ns *corev1.Namespace) { ns.Labels["scan"] = "yes" })
	if err := e.c.Create(context.Background(), nsObj("team-c", "team", "yes", "scan", "yes")); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Create(context.Background(), extDeployment("team-c", "web", "uid-dep-c", nil)); err != nil {
		t.Fatal(err)
	}
	e.setBinding(func(b *v1alpha1.ComplianceBinding) {
		b.Generation++
		s := b.Spec.Assessment.Scan
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchExpressions: []v1alpha1.NamespaceSelectorRequirement{{Key: "scan", Operator: metav1.LabelSelectorOpExists}}}
		s.Limits = &v1alpha1.ScanLimits{Timeout: "3h", MinInterval: "2h", MaxAttempts: ptr(int32(5))}
		b.Spec.Assessment.Retention = "720h"
	})
	e.step(name)
	r := e.run(name)
	starts := e.sc.sent()
	if len(starts) != 1 || string(starts[0].GetInput()) != string(staged) || len(starts[0].GetScope().GetNamespaces()) != 1 {
		t.Fatalf("starts %v: the frozen scope must be sent unchanged", starts)
	}
	got := r.Status.Scan
	if got.State != v1alpha1.RunScanDispatched || got.InputDigest != frozen.InputDigest || *got.Limits != *frozen.Limits || got.BindingGeneration != frozen.BindingGeneration ||
		*got.Scope != *frozen.Scope || !starts[0].GetDeadline().AsTime().Equal(got.Dispatch.ReservedAt.Add(2*time.Hour)) {
		t.Fatalf("frozen settings changed: %+v vs %+v", got, frozen)
	}
	e.finish(name)
	// The next run, past the new minInterval, freezes the new settings.
	e.now = e.now.Add(24*time.Hour + time.Minute)
	next := e.next()
	st := e.run(next).Status.Scan
	if st.Scope.Namespaces != 3 || *st.Limits != (v1alpha1.FrozenScanLimits{Timeout: "3h", MinInterval: "2h", MaxAttempts: 5}) {
		t.Fatalf("later run %+v %+v", st.Scope, st.Limits)
	}
}

// Freezing never bypasses revocation or provider disablement: each change
// between the freeze and Start ends the scan Revoked, with no Start, and
// the run still collects existing evidence. Expansion, a selector rewrite
// that keeps every frozen namespace, limit and unrelated edits and a
// deleted namespace do not revoke.
func TestScanRevokedBetweenFreezeAndStart(t *testing.T) {
	scanSel := func(s *v1alpha1.ScanAuthorization) {
		s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}
	}
	for name, c := range map[string]struct {
		change  func(*scanEnv)
		revoked string
	}{
		"mode Disabled": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled })
		}, "scan mode is Disabled"},
		"block removed": {func(e *scanEnv) { e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan = nil }) }, "authorization was removed"},
		"contract pin": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) { b.Spec.Assessment.Scan.Contract = "other-scan/v1" })
		}, "contract pin changed"},
		"trigger removed": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerManual}
			})
		}, "Scheduled runs"},
		"binding deleted": {func(e *scanEnv) { _ = e.c.Delete(context.Background(), e.binding("rep")) }, ""},
		"namespace label narrowed": {func(e *scanEnv) { e.setNamespace("team-b", func(ns *corev1.Namespace) { delete(ns.Labels, "scan") }) },
			"namespace team-b is no longer in the binding's effective scan scope"},
		"namespace leaves the targets": {func(e *scanEnv) { e.setNamespace("team-b", func(ns *corev1.Namespace) { ns.Labels["team"] = "no" }) },
			"namespace team-b is no longer"},
		"check list narrowed": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Checks = []v1alpha1.ScanCheckName{"another-check"}
			})
		}, "frozen check posture is no longer authorized"},
		"provider newRequests Disabled": {func(e *scanEnv) {
			e.setRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled })
		}, "ProviderDisabled"},
		"Scan removed": {func(e *scanEnv) {
			e.setRegistration(func(ap *v1alpha1.AssessmentProvider) {
				ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityEvaluate}
			})
		}, "ScanNotAllowed"},
		"registration revised": {func(e *scanEnv) { e.setRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.Generation = 2 }) }, "RegistrationChanged"},
		"registration deleted": {func(e *scanEnv) {
			ap := &v1alpha1.AssessmentProvider{}
			_ = e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap)
			_ = e.c.Delete(context.Background(), ap)
		}, "RegistrationRemoved"},
		"registration not Ready": {func(e *scanEnv) {
			ap := &v1alpha1.AssessmentProvider{}
			_ = e.c.Get(context.Background(), client.ObjectKey{Name: "reporting"}, ap)
			meta.SetStatusCondition(&ap.Status.Conditions, metav1.Condition{Type: v1alpha1.ProviderConditionReady, Status: metav1.ConditionFalse, Reason: "Unavailable", ObservedGeneration: 1})
			_ = e.c.Update(context.Background(), ap)
		}, "NotReady"},
		// Not revoking:
		"selector rewritten, same namespaces": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchExpressions: []v1alpha1.NamespaceSelectorRequirement{
					{Key: "scan", Operator: metav1.LabelSelectorOpIn, Values: []string{"yes", "maybe"}}}}
			})
		}, ""},
		"expanded": {func(e *scanEnv) {
			_ = e.c.Create(context.Background(), nsObj("team-c", "team", "yes", "scan", "yes"))
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{}
			})
		}, ""},
		"limits and unrelated edits": {func(e *scanEnv) {
			e.setBinding(func(b *v1alpha1.ComplianceBinding) {
				b.Spec.Assessment.Scan.Limits = &v1alpha1.ScanLimits{Timeout: "1h"}
				b.Spec.Assessment.Retention = "720h"
				b.Spec.Assessment.Scan.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled}
			})
		}, ""},
		"namespace deleted": {func(e *scanEnv) {
			ns := &corev1.Namespace{}
			_ = e.c.Get(context.Background(), client.ObjectKey{Name: "team-b"}, ns)
			_ = e.c.Delete(context.Background(), ns)
		}, ""},
		"another registration enabled": {func(e *scanEnv) {
			other := readyRegistration(func(ap *v1alpha1.AssessmentProvider) { ap.Name, ap.UID = "reporting-2", "uid-reporting-2" })
			_ = e.c.Create(context.Background(), other)
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth(scanSel))
			for _, ns := range []string{"team-a", "team-b"} {
				e.setNamespace(ns, func(n *corev1.Namespace) { n.Labels["scan"] = "yes" })
			}
			run := e.started()
			if st := e.run(run).Status.Scan; st.Authorization != v1alpha1.RunScanAuthorized || st.Scope.Namespaces != 2 {
				t.Fatalf("freeze %+v", st)
			}
			c.change(e)
			if name == "binding deleted" {
				// The run reconciler fails a run whose binding is gone; the
				// scan records that it was never dispatched.
				e.step(run)
				r := e.run(run)
				if len(e.sc.sent()) != 0 || r.Status.Scan.State != v1alpha1.RunScanNotPerformed {
					t.Fatalf("%d starts, scan %+v", len(e.sc.sent()), r.Status.Scan)
				}
				return
			}
			e.step(run)
			r := e.run(run)
			st := r.Status.Scan
			if c.revoked == "" {
				if len(e.sc.sent()) != 1 || st.State != v1alpha1.RunScanDispatched {
					t.Fatalf("not a revocation, yet %d starts and state %s: %+v", len(e.sc.sent()), st.State, condOf(r, v1alpha1.ConditionScanDispatched))
				}
				if !st.Dispatch.Deadline.Equal(&metav1.Time{Time: st.Dispatch.ReservedAt.Add(2 * time.Hour)}) {
					t.Fatalf("deadline %v ignores the frozen timeout", st.Dispatch)
				}
				return
			}
			dc := condOf(r, v1alpha1.ConditionScanDispatched)
			switch {
			case len(e.sc.sent()) != 0:
				t.Fatal("a revoked scan was started")
			case st.State != v1alpha1.RunScanRevoked || st.Dispatch != nil || st.Operation != nil:
				t.Fatalf("state %+v", st)
			case dc.Status != metav1.ConditionFalse || dc.Reason != v1alpha1.ReasonScanRevoked || !strings.Contains(dc.Message, c.revoked):
				t.Fatalf("ScanDispatched %+v, want %q", dc, c.revoked)
			case condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionTrue:
				t.Fatal("the frozen authorization was rewritten")
			case e.reservation() != nil:
				t.Fatal("a revoked scan took the reservation")
			case len(e.st.sent()) != 1 && !strings.Contains(name, "registration"):
				t.Fatal("the run did not collect existing evidence")
			}
			// Re-enabling never resumes it.
			e.step(run)
			if len(e.sc.sent()) != 0 {
				t.Fatal("a revoked scan was started later")
			}
		})
	}
}

// The minInterval reservation is measured on the controller's clock
// between persisted reservations, for every trigger (owner decision
// 2026-12-04): daily scheduling jitter waits within the run's collection
// deadline instead of refusing; a run whose deadline comes first records
// the scan NotPerformed and assesses existing evidence normally; a long
// delay coalesces into one run with one scan, never a burst; manual and
// request runs cannot scan more often; a reservation counts after a failed
// Start. Rate limiting never sets ScanAuthorized False.
func TestScanMinIntervalAcrossRunsAndTriggers(t *testing.T) {
	all := func(s *v1alpha1.ScanAuthorization) {
		s.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual, v1alpha1.TriggerRequest}
	}
	dispatch := func(e *scanEnv, name string, delay time.Duration) *v1alpha1.AssessmentRun {
		e.t.Helper()
		e.now = e.now.Add(delay)
		e.step(name)
		return e.run(name)
	}

	t.Run("daily jitter waits", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(all))
		t0 := e.now
		first := e.started()
		r := dispatch(e, first, 30*time.Second)
		if r.Status.Scan.State != v1alpha1.RunScanDispatched || !e.reservation().ReservedAt.Time.Equal(t0.Add(30*time.Second)) {
			t.Fatalf("first %+v %+v", r.Status.Scan, e.reservation())
		}
		e.finish(first)
		// The next scheduled run starts 5s after its due time: 25s earlier
		// than minInterval allows.
		e.now = t0.Add(24*time.Hour + 5*time.Second)
		second := e.next()
		e.step(second)
		r = e.run(second)
		st := r.Status.Scan
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		switch {
		case len(e.sc.sent()) != 1:
			t.Fatal("a scan started before minInterval elapsed")
		case st.State != v1alpha1.RunScanPending || st.NextEligibleAt == nil || !st.NextEligibleAt.Time.Equal(t0.Add(24*time.Hour+30*time.Second)):
			t.Fatalf("pending %+v", st)
		case dc.Status != metav1.ConditionUnknown || dc.Reason != v1alpha1.ReasonMinIntervalNotElapsed:
			t.Fatalf("ScanDispatched %+v", dc)
		case condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionTrue:
			t.Fatal("rate limiting changed the authorization")
		case len(e.st.sent()) != 1 || r.Status.Phase != v1alpha1.RunCollecting:
			t.Fatal("the waiting run collected")
		}
		// Reconciled again before it is eligible, it keeps waiting.
		r = dispatch(e, second, 10*time.Second)
		if len(e.sc.sent()) != 1 || r.Status.Scan.State != v1alpha1.RunScanPending {
			t.Fatal("dispatched early")
		}
		r = dispatch(e, second, 16*time.Second)
		if len(e.sc.sent()) != 2 || r.Status.Scan.State != v1alpha1.RunScanDispatched || r.Status.Scan.NextEligibleAt != nil ||
			!r.Status.Scan.Dispatch.ReservedAt.Time.Equal(t0.Add(24*time.Hour+31*time.Second)) {
			t.Fatalf("after the wait %+v", r.Status.Scan)
		}
		if r = e.finish(second); r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Evidence.Completeness != "Complete" {
			t.Fatalf("closure %s %+v", r.Status.Phase, r.Status.Summary)
		}
	})

	t.Run("long delay skips one scan, never a burst", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(all))
		t0 := e.now
		first := e.started()
		dispatch(e, first, time.Second)
		e.finish(first)
		// The controller is away for three days: the missed times coalesce
		// into one run, which scans once.
		e.now = t0.Add(72*time.Hour + 10*time.Minute)
		second := e.next()
		if r := dispatch(e, second, 0); r.Status.Scan.State != v1alpha1.RunScanDispatched {
			t.Fatalf("delayed run %+v", r.Status.Scan)
		}
		e.finish(second)
		if len(e.sc.sent()) != 2 {
			t.Fatalf("%d starts for the gap", len(e.sc.sent()))
		}
		// The next due run is 23h50m after that reservation: the scan
		// would be eligible after this run's collection deadline, so it is
		// not performed and the run assesses existing evidence.
		e.now = t0.Add(96*time.Hour + 5*time.Second)
		third := e.next()
		r := dispatch(e, third, 0)
		st := r.Status.Scan
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		switch {
		case len(e.sc.sent()) != 2:
			t.Fatal("a catch-up scan started")
		case st.State != v1alpha1.RunScanNotPerformed || dc.Status != metav1.ConditionFalse || dc.Reason != v1alpha1.ReasonMinIntervalNotElapsed ||
			!strings.Contains(dc.Message, "scan not performed") || !strings.Contains(dc.Message, "normal freshness rules"):
			t.Fatalf("not performed %+v %+v", st, dc)
		case condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionTrue:
			t.Fatal("rate limiting changed the authorization")
		}
		r = e.finish(third)
		if r.Status.Phase != v1alpha1.RunCompleted || r.Status.Summary.Evidence.Completeness != "Complete" ||
			strings.Contains(condOf(r, v1alpha1.ConditionEvidenceComplete).Message, "limitation") {
			t.Fatalf("existing evidence is assessed under the normal rules: %s %+v %+v", r.Status.Phase, r.Status.Summary, condOf(r, v1alpha1.ConditionEvidenceComplete))
		}
		// A day later the scan is eligible again.
		e.now = t0.Add(120*time.Hour + 5*time.Second)
		fourth := e.next()
		if r := dispatch(e, fourth, 0); r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 3 {
			t.Fatalf("next day %+v", r.Status.Scan)
		}
	})

	t.Run("manual and request runs cannot scan more often", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(all))
		t0 := e.now
		first := e.started()
		dispatch(e, first, time.Second)
		e.finish(first)
		// An operator's manual run an hour later.
		e.now = t0.Add(time.Hour)
		manual := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "manual-1", Labels: map[string]string{LabelRunBinding: "uid-rep"}},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}, Scope: v1alpha1.RunScopeBinding}}
		if err := e.c.Create(context.Background(), manual); err != nil {
			t.Fatal(err)
		}
		if got := e.next(); got != "manual-1" {
			t.Fatalf("admitted %s", got)
		}
		r := dispatch(e, "manual-1", 0)
		if r.Status.Scan.Trigger != v1alpha1.TriggerManual || r.Status.Scan.State != v1alpha1.RunScanNotPerformed {
			t.Fatalf("manual %+v", r.Status.Scan)
		}
		e.finish("manual-1")
		// A namespace request two hours later.
		e.now = t0.Add(2 * time.Hour)
		q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "now", CreationTimestamp: metav1.NewTime(e.now)},
			Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
		if err := e.c.Create(context.Background(), q); err != nil {
			t.Fatal(err)
		}
		req := e.next()
		r = dispatch(e, req, 0)
		if r.Status.Scan.Trigger != v1alpha1.TriggerRequest || r.Status.Scan.State != v1alpha1.RunScanNotPerformed {
			t.Fatalf("request %+v", r.Status.Scan)
		}
		e.finish(req)
		if len(e.sc.sent()) != 1 || e.reservation().RunUID != string(e.run(first).UID) {
			t.Fatalf("%d starts, reservation %+v", len(e.sc.sent()), e.reservation())
		}
		// The scheduled run a day after the first scan scans again.
		e.now = t0.Add(24*time.Hour + 5*time.Second)
		sched := e.next()
		if r := dispatch(e, sched, 0); r.Status.Scan.State != v1alpha1.RunScanDispatched || len(e.sc.sent()) != 2 {
			t.Fatalf("scheduled %+v", r.Status.Scan)
		}
	})

	t.Run("a failed scan keeps its reservation", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(all))
		e.sc.answer = func(int) error {
			return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "this provider refuses the scan")
		}
		t0 := e.now
		first := e.started()
		r := dispatch(e, first, time.Second)
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		if r.Status.Scan.State != v1alpha1.RunScanFailed || dc.Reason != v1alpha1.ReasonScanStartFailed || r.Status.Scan.Operation != nil {
			t.Fatalf("failed %+v %+v", r.Status.Scan, dc)
		}
		if e.step(first); len(e.sc.sent()) != 1 {
			t.Fatal("a refused Start was sent again")
		}
		e.finish(first)
		e.sc.answer = nil
		e.now = t0.Add(3 * time.Hour)
		manual := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: "manual-1", Labels: map[string]string{LabelRunBinding: "uid-rep"}},
			Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}, Scope: v1alpha1.RunScopeBinding}}
		if err := e.c.Create(context.Background(), manual); err != nil {
			t.Fatal(err)
		}
		e.next()
		if r := dispatch(e, "manual-1", 0); r.Status.Scan.State != v1alpha1.RunScanNotPerformed || len(e.sc.sent()) != 1 {
			t.Fatalf("after a failed scan %+v", r.Status.Scan)
		}
	})
}

// Two controller replicas race for one binding's reservation: the write
// carries the resourceVersion it read, so the replica that loses reads
// the winner's reservation and its run records MinIntervalNotElapsed,
// never a second scan.
func TestScanReservationRaceBetweenReplicas(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	name := e.started()
	var once sync.Once
	other := metav1.NewTime(e.now)
	// The other replica's run reserves first, between this replica's read
	// and its write, whichever way the write is sent.
	compete := func(ctx context.Context, c client.Client, obj client.Object) {
		b, ok := obj.(*v1alpha1.ComplianceBinding)
		if !ok {
			return
		}
		once.Do(func() {
			fresh := &v1alpha1.ComplianceBinding{}
			_ = c.Get(ctx, client.ObjectKeyFromObject(b), fresh)
			fresh.Status.Assessment.ScanReservation = &v1alpha1.ScanReservation{RunUID: "uid-other-replicas-run", ReservedAt: other}
			if err := c.Status().Update(ctx, fresh); err != nil {
				t.Errorf("other replica: %v", err)
			}
		})
	}
	raced := interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			compete(ctx, c, obj)
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			compete(ctx, c, obj)
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	e.rr.Client = raced
	res, err := e.rr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
	if err != nil || res.RequeueAfter <= 0 {
		t.Fatalf("the losing write: %v %+v", err, res)
	}
	if got := e.reservation(); got.RunUID != "uid-other-replicas-run" {
		t.Fatalf("reservation %+v: the losing write overwrote the winner", got)
	}
	e.step(name)
	r := e.run(name)
	if len(e.sc.sent()) != 0 || r.Status.Scan.State != v1alpha1.RunScanNotPerformed ||
		condOf(r, v1alpha1.ConditionScanDispatched).Reason != v1alpha1.ReasonMinIntervalNotElapsed {
		t.Fatalf("%d starts, scan %+v", len(e.sc.sent()), r.Status.Scan)
	}
}

// Two replicas dispatching the same run at once (a leadership overlap)
// take one reservation and start one logical scan: every Start carries the
// same key, input and deadline.
func TestConcurrentReplicasDispatchOneScan(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	name := e.started()
	e.now = e.now.Add(time.Second)
	p := e.staged(name)
	other := &AssessmentRunReconciler{Client: e.c, Assess: e.ar, Runtime: e.rr.Runtime, Now: func() time.Time { return e.now }, Instance: "replica-2"}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, r := range []*AssessmentRunReconciler{e.rr, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				run := &v1alpha1.AssessmentRun{}
				if err := e.c.Get(context.Background(), client.ObjectKey{Name: name}, run); err != nil {
					errs <- err
					return
				}
				_, wait, err := r.dispatchScan(context.Background(), run, e.ar.External, &p, run.Status.Window.Started.Add(5*time.Minute))
				if err == nil && !wait {
					return
				}
				if err != nil && !apierrors.IsConflict(err) {
					errs <- err
					return
				}
			}
			errs <- errors.New("no dispatch after 10 attempts")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	r := e.run(name)
	starts := e.sc.sent()
	if len(e.sc.ops) != 1 || len(starts) == 0 || r.Status.Scan.Operation == nil || r.Status.Scan.State != v1alpha1.RunScanDispatched ||
		e.reservation().RunUID != string(r.UID) || !e.reservation().ReservedAt.Equal(&r.Status.Scan.Dispatch.ReservedAt) {
		t.Fatalf("%d operations, %d starts, scan %+v, reservation %+v", len(e.sc.ops), len(starts), r.Status.Scan, e.reservation())
	}
	for _, s := range starts[1:] {
		if !proto.Equal(s, starts[0]) {
			t.Fatal("replicas sent different Starts")
		}
	}
}

// A lost Start response is retried with the same key, input and deadline
// and returns the original operation; a crash between the reservation and
// its record in the run reuses the reservation; nothing takes a second
// reservation or key.
func TestScanStartRetriesReuseTheKeyAndReservation(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	e.sc.answer = func(n int) error {
		if n == 1 {
			return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "the response was lost")
		}
		return nil
	}
	name := e.started()
	// The run's own status write after the reservation fails once: the
	// controller crashed between the binding and the run.
	failed := false
	e.rr.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if r, ok := obj.(*v1alpha1.AssessmentRun); ok && !failed && r.Status.Scan != nil && r.Status.Scan.Dispatch != nil {
				failed = true
				return errors.New("the controller crashed")
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})
	reservedAt := e.now.Add(time.Second)
	e.now = reservedAt
	if _, err := e.rr.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err == nil {
		t.Fatal("the crash was not reported")
	}
	if e.run(name).Status.Scan.Dispatch != nil || len(e.sc.sent()) != 0 || e.reservation() == nil {
		t.Fatal("unexpected state after the crash")
	}
	rv := e.binding("rep").ResourceVersion
	e.now = reservedAt.Add(10 * time.Second)
	res := e.step(name)
	r := e.run(name)
	if st := r.Status.Scan; st.Dispatch == nil || !st.Dispatch.ReservedAt.Time.Equal(reservedAt) || e.binding("rep").ResourceVersion != rv {
		t.Fatalf("the reservation was taken again: %+v", st.Dispatch)
	}
	if len(e.sc.sent()) != 1 || r.Status.Scan.State != v1alpha1.RunScanPending || res.RequeueAfter <= 0 ||
		!strings.Contains(condOf(r, v1alpha1.ConditionScanDispatched).Message, "not answered") {
		t.Fatalf("lost response: %d starts, %+v", len(e.sc.sent()), r.Status.Scan)
	}
	e.now = e.now.Add(5 * time.Second)
	e.step(name)
	r = e.run(name)
	starts := e.sc.sent()
	switch {
	case len(starts) != 2 || len(e.sc.ops) != 1:
		t.Fatalf("%d starts, %d operations", len(starts), len(e.sc.ops))
	case !proto.Equal(starts[0], starts[1]):
		t.Fatal("the retry changed the key, input, scope or deadline")
	case !starts[1].GetDeadline().AsTime().Equal(reservedAt.Add(2 * time.Hour)):
		t.Fatalf("deadline %v", starts[1].GetDeadline().AsTime())
	case r.Status.Scan.State != v1alpha1.RunScanDispatched || r.Status.Scan.Operation.ID != "scan-"+string(r.UID):
		t.Fatalf("scan %+v", r.Status.Scan)
	}
}

// The provider answers another digest under the run's key with
// OPERATION_CONFLICT, and an operation outside the frozen maxAttempts is a
// protocol violation: neither is sent again.
func TestScanStartConflictsAndAttemptBounds(t *testing.T) {
	t.Run("conflict", func(t *testing.T) {
		e := newScanEnv(t, scanAuth())
		name := e.started()
		r := e.run(name)
		e.sc.ops = map[string]*providerv1.Operation{string(r.UID): {OperationId: "scan-" + string(r.UID),
			Key: &providerv1.ScanKey{RunUid: string(r.UID), RegistrationUid: "uid-reporting", RegistrationRevision: 1, InputDigest: providerkit.Digest([]byte("other"))}}}
		e.step(name)
		r = e.run(name)
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		if r.Status.Scan.State != v1alpha1.RunScanFailed || dc.Reason != v1alpha1.ReasonScanStartFailed || !strings.Contains(dc.Message, "OPERATION_CONFLICT") {
			t.Fatalf("conflict %+v %+v", r.Status.Scan, dc)
		}
		e.finish(name)
		if len(e.sc.sent()) != 1 {
			t.Fatal("a conflicting Start was retried")
		}
	})
	t.Run("attempts above maxAttempts", func(t *testing.T) {
		e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.MaxAttempts = ptr(int32(2)) }))
		e.sc.shape = func(op *providerv1.Operation) { op.Attempt, op.MaxAttempts = 3, 3 }
		name := e.started()
		e.step(name)
		r := e.run(name)
		dc := condOf(r, v1alpha1.ConditionScanDispatched)
		if r.Status.Scan.State != v1alpha1.RunScanFailed || dc.Reason != v1alpha1.ReasonScanProtocolViolation || r.Status.Scan.Operation == nil {
			t.Fatalf("attempts %+v %+v", r.Status.Scan, dc)
		}
		e.finish(name)
		if len(e.sc.sent()) != 1 {
			t.Fatal("Start was sent again")
		}
	})
}

// A successor without the staged input, or with an input that is not the
// frozen one, never sends Start: the scan is Lost. A successor without any
// staging ends the run CaptureLost with the scan Lost too.
func TestScanSuccessorWithoutStagingSendsNoStart(t *testing.T) {
	for name, damage := range map[string]func(e *scanEnv, run *v1alpha1.AssessmentRun){
		"input gone": func(e *scanEnv, run *v1alpha1.AssessmentRun) {
			_ = os.Remove(filepath.Join(e.rr.staging(run), scanInputStaged))
		},
		"input changed": func(e *scanEnv, run *v1alpha1.AssessmentRun) {
			// A valid version 1 input that is not the frozen one.
			path := filepath.Join(e.rr.staging(run), scanInputStaged)
			data, _ := os.ReadFile(path)
			in, err := providerkit.ParseScanInput(data, 0)
			if err != nil {
				e.t.Fatal(err)
			}
			in.Limits.TimeoutSeconds++
			other, err := in.Marshal()
			if err != nil {
				e.t.Fatal(err)
			}
			_ = os.WriteFile(path, other, 0o600)
		},
		"staging gone": func(e *scanEnv, run *v1alpha1.AssessmentRun) { _ = os.RemoveAll(e.rr.staging(run)) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newScanEnv(t, scanAuth())
			run := e.started()
			damage(e, e.run(run))
			e.step(run)
			r := e.run(run)
			if len(e.sc.sent()) != 0 || r.Status.Scan.State != v1alpha1.RunScanLost || condOf(r, v1alpha1.ConditionScanDispatched).Reason != v1alpha1.ReasonScanLost {
				t.Fatalf("%d starts, scan %+v %+v", len(e.sc.sent()), r.Status.Scan, condOf(r, v1alpha1.ConditionScanDispatched))
			}
			if name == "staging gone" && (r.Status.Phase != v1alpha1.RunFailed || r.Status.Summary.Export != "CaptureLost") {
				t.Fatalf("run %s %+v", r.Status.Phase, r.Status.Summary)
			}
		})
	}
}

// The canonical input is deterministic: two runs over the same frozen
// state have equal bytes and digests, and a changed workload revision
// changes them.
func TestScanInputIsDeterministicAndRevisionBound(t *testing.T) {
	e := newScanEnv(t, scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Limits.MinInterval = "1h" }))
	t0 := e.now
	first := e.started()
	e.step(first)
	e.finish(first)
	digest := e.run(first).Status.Scan.InputDigest
	e.now = t0.Add(24*time.Hour + time.Second)
	second := e.next()
	if got := e.run(second).Status.Scan.InputDigest; got != digest {
		t.Fatalf("equal frozen state, digests %s and %s", digest, got)
	}
	e.step(second)
	e.finish(second)
	if a, b := e.sc.sent()[0].GetInput(), e.sc.sent()[1].GetInput(); string(a) != string(b) {
		t.Fatal("equal frozen state, different bytes")
	}
	dep := &appsv1.Deployment{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: "team-a", Name: "web"}, dep); err != nil {
		t.Fatal(err)
	}
	dep.Spec.Template.Labels["version"] = "2"
	if err := e.c.Update(context.Background(), dep); err != nil {
		t.Fatal(err)
	}
	e.now = t0.Add(48*time.Hour + time.Second)
	third := e.next()
	if got := e.run(third).Status.Scan.InputDigest; got == digest {
		t.Fatal("a changed workload revision kept the digest")
	}
	if got := e.run(third).Status.Scan.Scope.SHA256; got == e.run(first).Status.Scan.Scope.SHA256 {
		t.Fatal("a changed workload revision kept the scope digest")
	}
}

// A built-in (Kyverno) binding that carries a scan block cannot honor it:
// the run records the refusal in status only, and never scans.
func TestBuiltInRunsRefuseScans(t *testing.T) {
	b := shortTimeout(bindingObj("prod", "baseline", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"environment": "production"}))
	b.Spec.EnforcementEpoch = 1
	b.Spec.Assessment.Scan = scanAuth()
	e := newRunEnv(t, b)
	e.deliver("prod")
	e.assess("prod")
	name := e.schedule("prod").ActiveRun.Name
	e.step(name)
	r := e.run(name)
	st := r.Status.Scan
	if st == nil || st.Authorization != v1alpha1.RunScanRefused || st.Reason != v1alpha1.RunScanReason(v1alpha1.ScanRefusedContractMismatch) ||
		condOf(r, v1alpha1.ConditionScanAuthorized).Status != metav1.ConditionFalse {
		t.Fatalf("status.scan %+v", st)
	}
	if !strings.Contains(condOf(r, v1alpha1.ConditionScanAuthorized).Message, "not the pinned "+externaltest.Provider+"/v1") {
		t.Fatalf("message %s", condOf(r, v1alpha1.ConditionScanAuthorized).Message)
	}
}

// ScanReady reports whether an enabled authorization can currently be
// honored, with the refusal reasons; it is absent while scans are not
// enabled.
func TestBindingScanReady(t *testing.T) {
	ref := v1alpha1.BundleReference{Name: "reporting-checks", Digest: "sha256:" + strings.Repeat("3", 64)}
	scanReg := func(mutate ...func(*v1alpha1.AssessmentProvider)) *v1alpha1.AssessmentProvider {
		return readyRegistration(append([]func(*v1alpha1.AssessmentProvider){func(ap *v1alpha1.AssessmentProvider) {
			ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityScan}
		}}, mutate...)...)
	}
	for name, c := range map[string]struct {
		block  *v1alpha1.ScanAuthorization
		reg    *v1alpha1.AssessmentProvider
		status metav1.ConditionStatus
		reason string
	}{
		"ready":         {scanAuth(), scanReg(), metav1.ConditionTrue, v1alpha1.ReasonScanReady},
		"no block":      {nil, scanReg(), "", ""},
		"disabled":      {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Mode = v1alpha1.ScanModeDisabled }), scanReg(), "", ""},
		"contract":      {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Contract = "other-scan/v1" }), scanReg(), metav1.ConditionFalse, string(v1alpha1.ScanRefusedContractMismatch)},
		"provider off":  {scanAuth(), scanReg(func(ap *v1alpha1.AssessmentProvider) { ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled }), metav1.ConditionFalse, string(v1alpha1.ScanRefusedProviderUnavailable)},
		"no Scan":       {scanAuth(), readyRegistration(), metav1.ConditionFalse, string(v1alpha1.ScanRefusedNotAvailable)},
		"unknown check": {scanAuth(func(s *v1alpha1.ScanAuthorization) { s.Checks = []v1alpha1.ScanCheckName{"nope"} }), scanReg(), metav1.ConditionFalse, string(v1alpha1.ScanRefusedUnknownCheck)},
		"no targets": {scanAuth(func(s *v1alpha1.ScanAuthorization) {
			s.Targets.NamespaceSelector = &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"x": "y"}}
		}), scanReg(), metav1.ConditionFalse, string(v1alpha1.ScanRefusedNoTargets)},
	} {
		t.Run(name, func(t *testing.T) {
			p := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 1},
				Spec: v1alpha1.ComplianceProfileSpec{Bundle: ref, Policies: []v1alpha1.ProfilePolicy{{Name: "posture"}}}}
			b := bindingObj("rep", "rep", v1alpha1.ModeAudit, nil)
			b.Spec.Assessment = &v1alpha1.BindingAssessment{Scan: c.block}
			e := newEnv(t, nsObj("team", "t", "x"), p, b, c.reg)
			e.r.Content = &reportingSource{ref: ref}
			e.r.Providers = &ProviderCatalog{Reader: e.c, BuiltIn: installed.Registry(), External: true, Now: func() time.Time { return providersNow }}
			e.reconcile("rep")
			got := meta.FindStatusCondition(e.binding("rep").Status.Conditions, v1alpha1.ConditionScanReady)
			if c.status == "" {
				if got != nil {
					t.Fatalf("ScanReady %+v while scans are not enabled", got)
				}
				return
			}
			if got == nil || got.Status != c.status || got.Reason != c.reason {
				t.Fatalf("ScanReady %+v, want %s %s", got, c.status, c.reason)
			}
		})
	}
}

// Start whose responses keep getting lost is retried, with the same key,
// only while the run's collection deadline is ahead; then the scan ends
// TimedOut, no further Start is sent, and the run still collects.
func TestScanStartRetriesEndAtTheRunDeadline(t *testing.T) {
	e := newScanEnv(t, scanAuth())
	e.sc.answer = func(int) error {
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "the response was lost")
	}
	name := e.started()
	deadline := e.run(name).Status.Window.Started.Add(5 * time.Minute)
	e.now = e.now.Add(time.Second)
	e.step(name)
	e.now = e.now.Add(2 * time.Minute)
	e.step(name)
	if n := len(e.sc.sent()); n != 2 || e.run(name).Status.Scan.State != v1alpha1.RunScanPending {
		t.Fatalf("%d starts, scan %+v", n, e.run(name).Status.Scan)
	}
	e.now = deadline
	e.step(name)
	r := e.run(name)
	dc := condOf(r, v1alpha1.ConditionScanDispatched)
	if r.Status.Scan.State != v1alpha1.RunScanTimedOut || dc.Reason != v1alpha1.ReasonScanTimedOut || len(e.sc.sent()) != 2 || r.Status.Scan.Operation != nil {
		t.Fatalf("at the deadline: %d starts, scan %+v %+v", len(e.sc.sent()), r.Status.Scan, dc)
	}
	for _, s := range e.sc.sent()[1:] {
		if !proto.Equal(s, e.sc.sent()[0]) {
			t.Fatal("a retry changed the Start")
		}
	}
	if r = e.finish(name); !runDone(r) || len(e.st.sent()) != 1 || len(e.sc.sent()) != 2 {
		t.Fatalf("closure %s: %d collections, %d starts", r.Status.Phase, len(e.st.sent()), len(e.sc.sent()))
	}
}
