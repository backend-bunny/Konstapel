package conformance_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
	"github.com/backend-bunny/Konstapel/pkg/providerkit/conformance"
)

// A minimal kit scan provider, independent of the reference example's
// Job worker: each logical scan is one in-memory operation whose work the
// fixture's Work plays. A successful attempt reads the same source as the
// reporting fixture for the input's expected subject-check pairs.

type scanWork struct {
	op       *providerv1.Operation
	input    *providerkit.ScanInput
	running  bool
	stopping bool
	bound    time.Time
	failed   uint32
	data     []byte
	released bool
}

type scanFixture struct {
	mu    sync.Mutex
	ops   map[string]*scanWork
	scans int
}

func newScanFixture() *scanFixture { return &scanFixture{ops: map[string]*scanWork{}} }

func operationID(k *providerv1.ScanKey) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\n%s\n%d", k.GetRunUid(), k.GetRegistrationUid(), k.GetRegistrationRevision()))
	return "op-" + hex.EncodeToString(sum[:])[:20]
}

func (f *scanFixture) Start(_ context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	in, err := providerkit.ParseScanInput(req.GetInput(), 0)
	if err != nil {
		return nil, err
	}
	id := operationID(req.GetKey())
	f.mu.Lock()
	defer f.mu.Unlock()
	if w, ok := f.ops[id]; ok {
		if w.op.GetKey().GetInputDigest() != req.GetKey().GetInputDigest() {
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT, "operation %s records another input", id)
		}
		return proto.CloneOf(w.op), nil
	}
	now := time.Now()
	w := &scanWork{input: in, running: true,
		bound: slices.MinFunc([]time.Time{req.GetDeadline().AsTime(), now.Add(time.Duration(in.Limits.TimeoutSeconds) * time.Second)}, time.Time.Compare),
		op: &providerv1.Operation{OperationId: id, Key: proto.CloneOf(req.GetKey()), State: providerv1.OperationState_OPERATION_STATE_RUNNING,
			Attempt: 1, MaxAttempts: in.Limits.MaxAttempts, CreatedAt: timestamppb.New(now)}}
	f.ops[id] = w
	f.scans++
	return proto.CloneOf(w.op), nil
}

func (f *scanFixture) work(id string) (*scanWork, error) {
	w, ok := f.ops[id]
	if !ok {
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "operation %s is unknown", id)
	}
	return w, nil
}

func (f *scanFixture) Get(_ context.Context, id string) (*providerv1.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return nil, err
	}
	return proto.CloneOf(w.op), nil
}

// Cancel moves running work to CANCELING; it is CANCELED once Stop ends
// the work. A terminal operation is returned as it is.
func (f *scanFixture) Cancel(_ context.Context, id string) (*providerv1.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return nil, err
	}
	switch w.op.GetState() {
	case providerv1.OperationState_OPERATION_STATE_PENDING, providerv1.OperationState_OPERATION_STATE_RUNNING:
		w.stopping = true
		w.op.State = providerv1.OperationState_OPERATION_STATE_CANCELING
		if !w.running {
			w.op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
		}
	}
	return proto.CloneOf(w.op), nil
}

func (f *scanFixture) result(id string) (*scanWork, bool) {
	for _, w := range f.ops {
		if w.op.GetResult().GetResultId() == id && !w.released {
			return w, true
		}
	}
	return nil, false
}

func (f *scanFixture) Result(_ context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := f.result(id)
	if !ok {
		return nil, nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "result %s is unknown", id)
	}
	return proto.CloneOf(w.op.GetResult()), w.data, nil
}

func (f *scanFixture) Release(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if w, ok := f.result(id); ok {
		w.released = true
	}
	return nil
}

// Work.

func (f *scanFixture) Scans(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scans, nil
}

func (f *scanFixture) Running(_ context.Context, id string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return false, err
	}
	return w.running, nil
}

func (f *scanFixture) Bound(_ context.Context, id string) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return time.Time{}, err
	}
	return w.bound, nil
}

func (f *scanFixture) Succeed(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return err
	}
	if !w.running {
		return fmt.Errorf("operation %s runs no attempt", id)
	}
	data, err := scanOutput(w.input)
	if err != nil {
		return err
	}
	w.running, w.data = false, data
	w.op.State = providerv1.OperationState_OPERATION_STATE_SUCCEEDED
	w.op.Result = &providerv1.ResultReference{ResultId: id + "-result", Provider: &providerv1.ProviderContract{Name: name, Version: 1},
		PayloadVersion: 1, SizeBytes: uint64(len(data)), Sha256: providerkit.Digest(data), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}
	return nil
}

func (f *scanFixture) FailAttempt(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return err
	}
	if !w.running {
		return fmt.Errorf("operation %s runs no attempt", id)
	}
	w.failed++
	if w.failed >= w.op.GetMaxAttempts() {
		w.running = false
		w.op.State, w.op.Attempt = providerv1.OperationState_OPERATION_STATE_FAILED, w.op.GetMaxAttempts()
		return nil
	}
	w.op.Attempt = w.failed + 1
	return nil
}

func (f *scanFixture) Stop(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, err := f.work(id)
	if err != nil {
		return err
	}
	if !w.stopping {
		return fmt.Errorf("operation %s was not asked to stop", id)
	}
	w.running = false
	if w.op.GetState() == providerv1.OperationState_OPERATION_STATE_CANCELING {
		w.op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
	}
	return nil
}

// scanOutput is what a successful attempt writes: the source's labels of
// each subject that expects a check, a limitation for one it lacks.
func scanOutput(in *providerkit.ScanInput) ([]byte, error) {
	observed := timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	out := &providerv1.CollectionResult{}
	for _, s := range in.Inventory().GetSubjects() {
		labels, ok := source[s.GetName()]
		if !ok {
			out.Limitations = append(out.Limitations, &providerv1.SubjectLimitation{Subject: s.GetUid(), Message: "not in the source"})
			continue
		}
		d, err := structpb.NewStruct(map[string]any{"name": s.GetName(), "labels": len(labels)})
		if err != nil {
			return nil, err
		}
		e := &providerv1.Evidence{Id: "ns/" + s.GetName(), Observed: observed, Details: d}
		for _, c := range s.GetChecks() {
			e.Attributions = append(e.Attributions, &providerv1.Attribution{Subject: s.GetUid(), Check: c})
		}
		out.Evidence = append(out.Evidence, e)
	}
	return protojson.Marshal(out)
}

func scanDescription() *providerv1.DescribeResponse {
	d := description()
	d.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_SCAN}
	return d
}

func scanCase() conformance.Scan {
	in := &providerkit.ScanInput{Version: providerkit.ScanInputVersion, Provider: providerkit.ScanContract{Name: name, Version: 1},
		Content: []string{providerkit.Digest([]byte("fixture-bundle"))}, Checks: []string{check}, Cluster: "fixture",
		Limits: providerkit.ScanLimits{MaxAttempts: 3, TimeoutSeconds: 3600}}
	// alpha and beta have evidence; delta is missing from the source;
	// gamma is in the source but outside the input.
	for _, ns := range []string{"alpha", "beta", "delta"} {
		in.Subjects = append(in.Subjects, providerkit.ScanSubject{UID: uid(ns), NamespaceUID: uid(ns), Resource: providerkit.NamespaceResource,
			Name: ns, Revision: "r1", Checks: []string{check}})
	}
	slices.SortFunc(in.Subjects, func(a, b providerkit.ScanSubject) int { return compareStrings(a.UID, b.UID) })
	return conformance.Scan{
		Expect: providerkit.Compatibility{Provider: name, ContractVersion: 1, PayloadVersion: 1, EvaluatorVersion: 1,
			Capabilities: []providerv1.Capability{providerv1.Capability_CAPABILITY_SCAN}},
		Target: conformance.KitScan(scanDescription(), func() (providerkit.Handlers, conformance.Work) {
			f := newScanFixture()
			return providerkit.Handlers{Scanner: f, Results: f}, f
		}),
		Input:   in,
		Outside: []*providerv1.InventorySubject{namespaceSubject("gamma")},
		Timeout: 5 * time.Second,
	}
}

// compareStrings orders the fixture's ASCII UIDs as RFC 8785 does.
func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func TestScanFixtureConforms(t *testing.T) {
	conformance.RunScan(t, scanCase())
}

func TestScanSuiteCatchesEveryMutation(t *testing.T) {
	conformance.RunScanMutations(t, scanCase())
}

// TestEveryScanKindHasAMutation keeps the scan catalogue honest: each
// rule the scan suite checks, other than setup, is broken by at least one
// mutation, and no mutation names a rule the scan suite does not check.
func TestEveryScanKindHasAMutation(t *testing.T) {
	covered := map[conformance.Kind]bool{}
	for m, k := range conformance.ScanMutations() {
		if !slices.Contains(conformance.ScanKinds, k) {
			t.Errorf("mutation %s names %s, which the scan suite does not check", m, k)
		}
		covered[k] = true
	}
	for _, k := range conformance.ScanKinds {
		if k != conformance.KindSetup && !covered[k] {
			t.Errorf("no scan mutation breaks %s", k)
		}
	}
}

// TestVacuousScanCasesAreRefused checks that a scan case which would pass
// without exercising its checks, or that no mutation could break, is a
// setup violation.
func TestVacuousScanCasesAreRefused(t *testing.T) {
	for what, mutate := range map[string]func(*conformance.Scan){
		"no outside subject":    func(c *conformance.Scan) { c.Outside = nil },
		"outside name in input": func(c *conformance.Scan) { c.Outside[0].Name = "alpha" },
		"no scan capability": func(c *conformance.Scan) {
			c.Expect.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT}
		},
		"one attempt":            func(c *conformance.Scan) { c.Input.Limits.MaxAttempts = 1 },
		"most attempts":          func(c *conformance.Scan) { c.Input.Limits.MaxAttempts = providerkit.MaxScanAttempts },
		"longest timeout":        func(c *conformance.Scan) { c.Input.Limits.TimeoutSeconds = providerkit.MaxScanTimeoutSeconds },
		"input for another name": func(c *conformance.Scan) { c.Input.Provider.Name = "other" },
		"no work": func(c *conformance.Scan) {
			c.Target = func(ctx context.Context, cfg conformance.ServeConfig) (string, conformance.Work, error) {
				addr, _, err := scanCase().Target(ctx, cfg)
				return addr, nil, err
			}
		},
		"no evidence": func(c *conformance.Scan) {
			c.Input.Subjects = slices.DeleteFunc(c.Input.Subjects, func(s providerkit.ScanSubject) bool { return s.Name != "delta" })
		},
	} {
		t.Run(what, func(t *testing.T) {
			c := scanCase()
			mutate(&c)
			errs := conformance.CheckScan(t.Context(), c)
			if !slices.ContainsFunc(errs, func(err error) bool { return conformance.KindOf(err) == conformance.KindSetup }) {
				t.Errorf("want a setup violation, got %v", errs)
			}
		})
	}
}
