package scan_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"example.com/konstapel-reporting/provider"
	"example.com/konstapel-reporting/scan"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

const (
	release   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	scanImage = "registry.test/example-reporting@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	nsUID     = "6f1c7a52-0000-4000-8000-00000000000a"
	wlUID     = "7a000000-0000-4000-8000-0000000000a1"
)

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// replica is one provider process: a kit server over the scan worker
// service, sharing nothing with other replicas but the cluster.
func replica(t *testing.T, f *fakeCluster, c *clock) *providerkit.Server {
	t.Helper()
	cfg := provider.ScanConfig(f, scan.PodTemplate{Image: scanImage, ServiceAccount: "ref-scan", Labels: map[string]string{"app.kubernetes.io/component": "scan"}})
	cfg.Now = c.Now
	sc, err := scan.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	svc := provider.ScanWorkerService(release, provider.New(provider.Source()), sc)
	srv, err := providerkit.NewServer(svc.Description, svc.Handlers)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func header() *providerv1.RequestHeader {
	return &providerv1.RequestHeader{ProtocolVersion: providerkit.ProtocolVersion, Provider: &providerv1.ProviderContract{Name: provider.Name, Version: provider.ContractVersion}}
}

func input(t *testing.T, mutate ...func(*providerkit.ScanInput)) *providerkit.ScanInput {
	t.Helper()
	in := &providerkit.ScanInput{
		Version: 1, Provider: providerkit.ScanContract{Name: provider.Name, Version: provider.ContractVersion},
		Content: []string{providerkit.Digest([]byte("bundle"))}, Checks: []string{"owner"}, Cluster: "cluster-1",
		Subjects: []providerkit.ScanSubject{
			{UID: nsUID, NamespaceUID: nsUID, Resource: providerkit.NamespaceResource, Name: "team-a", Revision: "r1", Checks: []string{}},
			{UID: wlUID, NamespaceUID: nsUID, Resource: "apps/v1/deployments", Name: "web", Revision: "sha256:spec", Checks: []string{"owner"}},
		},
		Limits: providerkit.ScanLimits{MaxAttempts: 3, TimeoutSeconds: 7200},
	}
	for _, m := range mutate {
		m(in)
	}
	return in
}

// startRequest is the host's Start for run under in, due at deadline.
func startRequest(t *testing.T, run string, in *providerkit.ScanInput, deadline time.Time) *providerv1.StartRequest {
	t.Helper()
	b, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &providerv1.StartRequest{Header: header(), Key: &providerv1.ScanKey{RunUid: run, RegistrationUid: "registration-uid",
		RegistrationRevision: 4, InputDigest: providerkit.Digest(b)}, Scope: in.Scope(), Input: b,
		PayloadVersion: provider.PayloadVersion, Deadline: timestamppb.New(deadline)}
}

func reason(err error) providerv1.ErrorReason {
	st, ok := status.FromError(err)
	if !ok {
		return providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED
	}
	for _, d := range st.Details() {
		if e, ok := d.(*providerv1.ErrorDetail); ok {
			return e.GetReason()
		}
	}
	return providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED
}

func start(t *testing.T, s *providerkit.Server, req *providerv1.StartRequest) *providerv1.Operation {
	t.Helper()
	resp, err := s.Start(context.Background(), req)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return resp.GetOperation()
}

func get(t *testing.T, s *providerkit.Server, id string) *providerv1.Operation {
	t.Helper()
	resp, err := s.Get(context.Background(), &providerv1.GetRequest{Header: header(), OperationId: id})
	if err != nil {
		t.Fatalf("get %s: %v", id, err)
	}
	return resp.GetOperation()
}

func cancel(t *testing.T, s *providerkit.Server, id string) *providerv1.Operation {
	t.Helper()
	resp, err := s.Cancel(context.Background(), &providerv1.CancelRequest{Header: header(), OperationId: id})
	if err != nil {
		t.Fatalf("cancel %s: %v", id, err)
	}
	return resp.GetOperation()
}

func wantState(t *testing.T, op *providerv1.Operation, state providerv1.OperationState) {
	t.Helper()
	if op.GetState() != state {
		t.Fatalf("operation %s is %s (%s), want %s", op.GetOperationId(), op.GetState(), op.GetMessage(), state)
	}
}

// output is a valid scan Pod output for the test input.
const output = `{"evidence":[{"id":"workload/` + wlUID + `","attributions":[{"subject":"` + wlUID + `","check":"owner"}],` +
	`"observed":"2026-12-03T10:00:00Z","details":{"name":"web","labels":{"owner":"alice"}}}]}` + "\n"

func TestLostStartResponseReturnsTheOriginalOperation(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	first := start(t, s, req)
	wantState(t, first, providerv1.OperationState_OPERATION_STATE_RUNNING)
	if first.GetOperationId() != scan.OperationID(req.GetKey()) || !proto.Equal(first.GetKey(), req.GetKey()) || first.GetMaxAttempts() != 3 {
		t.Fatalf("operation %v", first)
	}
	job := f.job(first.GetOperationId())
	if job == nil || job.Suspend || job.BackoffLimit != 2 || job.ActiveDeadlineSeconds != 7200 {
		t.Fatalf("job %+v", job)
	}
	// The host's Start timed out and it retries, on this replica and on a
	// fresh one, later, with the same key, input and deadline.
	c.add(time.Minute)
	for _, r := range []*providerkit.Server{s, replica(t, f, c)} {
		again := start(t, r, req)
		if again.GetOperationId() != first.GetOperationId() || !again.GetCreatedAt().AsTime().Equal(first.GetCreatedAt().AsTime()) {
			t.Fatalf("retry returned %v, not the original %v", again, first)
		}
	}
	// A retry carrying another deadline still gets the original operation;
	// the recorded deadline is never extended.
	later := startRequest(t, "run-1", input(t), t0.Add(20*time.Hour))
	if again := start(t, s, later); again.GetOperationId() != first.GetOperationId() {
		t.Fatal("another deadline started another operation")
	}
	if got := f.job(first.GetOperationId()); got.ActiveDeadlineSeconds != 7200 {
		t.Fatalf("the Job's deadline moved to %d", got.ActiveDeadlineSeconds)
	}
	if f.totalCreated() != 1 || f.records() != 1 || f.resumed[first.GetOperationId()] != 1 {
		t.Fatalf("%d Jobs, %d records, %d resumes: retries must not duplicate the logical scan", f.totalCreated(), f.records(), f.resumed[first.GetOperationId()])
	}
}

func TestConflictingInputIsRejected(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	deadline := t0.Add(2 * time.Hour)
	first := start(t, s, startRequest(t, "run-1", input(t), deadline))
	for name, in := range map[string]*providerkit.ScanInput{
		"workload revision": input(t, func(in *providerkit.ScanInput) { in.Subjects[1].Revision = "sha256:other" }),
		"attempt bound":     input(t, func(in *providerkit.ScanInput) { in.Limits.MaxAttempts = 5 }),
	} {
		_, err := s.Start(context.Background(), startRequest(t, "run-1", in, deadline))
		if reason(err) != providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT {
			t.Fatalf("%s: got %v, want OPERATION_CONFLICT", name, err)
		}
	}
	if op := get(t, s, first.GetOperationId()); !proto.Equal(op.GetKey(), first.GetKey()) || op.GetMaxAttempts() != 3 {
		t.Fatalf("a conflicting start changed the operation: %v", op)
	}
	// Another run is another logical scan.
	other := start(t, s, startRequest(t, "run-2", input(t), deadline))
	if other.GetOperationId() == first.GetOperationId() || f.totalCreated() != 2 {
		t.Fatalf("run-2 got %s, %d Jobs", other.GetOperationId(), f.totalCreated())
	}
}

func TestConcurrentStartsOnSeveralReplicasStartOneScan(t *testing.T) {
	for round := range 20 {
		f, c := newFakeCluster(), &clock{now: t0}
		replicas := []*providerkit.Server{replica(t, f, c), replica(t, f, c), replica(t, f, c)}
		a := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
		// The same logical scan with another input: whichever is recorded
		// first wins, and the other is a conflict, never a second scan.
		b := startRequest(t, "run-1", input(t, func(in *providerkit.ScanInput) { in.Cluster = "cluster-2" }), t0.Add(2*time.Hour))
		id := scan.OperationID(a.GetKey())
		type result struct {
			digest string
			err    error
		}
		results := make(chan result, 64)
		var wg sync.WaitGroup
		for i := range 48 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := replicas[i%len(replicas)]
				req := a
				switch i % 8 {
				case 7:
					if round%2 == 0 {
						return
					}
					// A cancel racing the starts, allowed to win.
					_, _ = r.Cancel(context.Background(), &providerv1.CancelRequest{Header: header(), OperationId: id})
					return
				case 6:
					req = b
				}
				resp, err := r.Start(context.Background(), req)
				results <- result{req.GetKey().GetInputDigest(), err}
				if err == nil && resp.GetOperation().GetOperationId() != id {
					t.Errorf("operation %s", resp.GetOperation().GetOperationId())
				}
			}()
		}
		wg.Wait()
		close(results)
		var won string
		for r := range results {
			if r.err != nil && (reason(r.err) != providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT || r.digest == won) {
				t.Errorf("round %d: start failed: %v", round, r.err)
			}
			if r.err == nil {
				if won != "" && won != r.digest {
					t.Fatalf("round %d: both inputs were accepted for one logical scan", round)
				}
				won = r.digest
			}
		}
		if won == "" {
			t.Fatalf("round %d: no start succeeded", round)
		}
		// Without a cancel exactly one Job is ever created. A cancel may
		// remove the suspended Job before a slower replica creates it
		// again; that one is never resumed and is removed as well. At most
		// one Job ever runs.
		if f.records() != 1 || f.resumed[id] > 1 || (round%2 == 0 && f.totalCreated() != 1) {
			t.Fatalf("round %d: %d Jobs created, %d records, %d resumes", round, f.totalCreated(), f.records(), f.resumed[id])
		}
		if j := f.job(id); j != nil && f.resumed[id] == 0 && !j.Suspend {
			t.Fatalf("round %d: a Job runs that nobody resumed", round)
		}
	}
}

// A provider replica stops between creating the suspended Job and recording
// Running, and another between recording Running and resuming: the next
// replica that sees the operation adopts the Job, never creating another.
func TestProviderReplicaChangeAdoptsTheJob(t *testing.T) {
	for _, stopAt := range []string{"UpdateConfigMap", "ResumeJob"} {
		t.Run(stopAt, func(t *testing.T) {
			f, c := newFakeCluster(), &clock{now: t0}
			req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
			id := scan.OperationID(req.GetKey())
			crashed := false
			f.setHook(func(call, name string) error {
				if call == stopAt && name == id && !crashed {
					crashed = true
					return errors.New("replica stopped")
				}
				return nil
			})
			if _, err := replica(t, f, c).Start(context.Background(), req); reason(err) != providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE {
				t.Fatalf("the stopped replica's start: %v", err)
			}
			if j := f.job(id); j == nil || (stopAt == "UpdateConfigMap" && !j.Suspend) {
				t.Fatalf("job before adoption %+v", j)
			}
			// The host's next call reaches another replica.
			op := get(t, replica(t, f, c), id)
			wantState(t, op, providerv1.OperationState_OPERATION_STATE_RUNNING)
			if j := f.job(id); j.Suspend || f.totalCreated() != 1 || f.resumed[id] != 1 {
				t.Fatalf("job %+v, %d created, %d resumes", j, f.totalCreated(), f.resumed[id])
			}
		})
	}
}

// The host's leader changes: the successor holds only the recorded
// operation ID, or the staged input. Either way it reaches the same
// operation on any provider replica, and the scan completes once.
func TestControllerLeaderChangeResumesTheOperation(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	id := start(t, replica(t, f, c), req).GetOperationId()

	successor := replica(t, f, c)
	wantState(t, get(t, successor, id), providerv1.OperationState_OPERATION_STATE_RUNNING)
	f.failAttempt(id)
	op := start(t, successor, req)
	if op.GetOperationId() != id || op.GetAttempt() != 2 {
		t.Fatalf("successor start %v", op)
	}
	f.succeed(id, []byte(output))
	op = get(t, replica(t, f, c), id)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_SUCCEEDED)
	if op.GetAttempt() != 2 || op.GetResult().GetResultId() != scan.ResultID(id) {
		t.Fatalf("operation %v", op)
	}
	if f.totalCreated() != 1 {
		t.Fatalf("%d Jobs", f.totalCreated())
	}
}

func TestCompletedScanStagesItsResultUntilAcknowledged(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	id := start(t, s, req).GetOperationId()
	f.succeed(id, []byte(output))
	op := get(t, s, id)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_SUCCEEDED)
	ref := op.GetResult()
	want := strings.TrimSuffix(output, "\n")
	if ref.GetSizeBytes() != uint64(len(want)) || ref.GetSha256() != providerkit.Digest([]byte(want)) || !ref.GetExpiresAt().AsTime().Equal(t0.Add(provider.Handoff)) {
		t.Fatalf("result %v", ref)
	}
	// Another replica serves the same staged bytes; Start after success
	// returns the succeeded operation and starts nothing.
	other := replica(t, f, c)
	if again := start(t, other, req); again.GetState() != providerv1.OperationState_OPERATION_STATE_SUCCEEDED || !proto.Equal(again.GetResult(), ref) {
		t.Fatalf("start after success %v", again)
	}
	got := readResult(t, other, ref.GetResultId())
	if got != want {
		t.Fatalf("read %q", got)
	}
	if f.job(id) == nil {
		t.Fatal("the Job was deleted before the result was acknowledged")
	}
	ack := &providerv1.AcknowledgeRequest{Header: header(), ResultId: ref.GetResultId(), SizeBytes: ref.GetSizeBytes(), Sha256: ref.GetSha256()}
	if _, err := s.Acknowledge(context.Background(), ack); err != nil {
		t.Fatal(err)
	}
	if f.job(id) != nil {
		t.Fatal("the Job outlived the acknowledgement")
	}
	if _, err := s.Acknowledge(context.Background(), ack); reason(err) != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND {
		t.Fatalf("second acknowledgement: %v", err)
	}
	wantState(t, get(t, other, id), providerv1.OperationState_OPERATION_STATE_SUCCEEDED)
	if f.totalCreated() != 1 {
		t.Fatalf("%d Jobs", f.totalCreated())
	}
}

func readResult(t *testing.T, s *providerkit.Server, id string) string {
	t.Helper()
	st := &stream{ctx: context.Background()}
	if err := s.ReadResult(&providerv1.ReadResultRequest{Header: header(), ResultId: id}, st); err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	return st.data.String()
}

func TestUnacknowledgedResultExpires(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	id := start(t, s, startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))).GetOperationId()
	f.succeed(id, []byte(output))
	ref := get(t, s, id).GetResult()
	c.add(provider.Handoff)
	st := &stream{ctx: context.Background()}
	if err := s.ReadResult(&providerv1.ReadResultRequest{Header: header(), ResultId: ref.GetResultId()}, st); reason(err) != providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED {
		t.Fatalf("read after the handoff window: %v", err)
	}
	// The next Start of any scan drops it with its Job; after retention
	// the record goes too.
	start(t, s, startRequest(t, "run-2", input(t), t0.Add(4*time.Hour)))
	if f.job(id) != nil {
		t.Fatal("the expired result's Job is kept")
	}
	c.add(provider.ScanRetention + 2*time.Hour)
	f.succeed(scan.OperationID(startRequest(t, "run-2", input(t), t0).GetKey()), []byte(output))
	_, _ = s.Start(context.Background(), startRequest(t, "run-3", input(t), c.Now().Add(time.Hour)))
	if _, err := s.Get(context.Background(), &providerv1.GetRequest{Header: header(), OperationId: id}); reason(err) != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND {
		t.Fatalf("record after retention: %v", err)
	}
}

func TestAttemptsAreBoundedAndAttributable(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	id := start(t, s, startRequest(t, "run-1", input(t, func(in *providerkit.ScanInput) { in.Limits.MaxAttempts = 2 }), t0.Add(2*time.Hour))).GetOperationId()
	if op := get(t, s, id); op.GetAttempt() != 1 || op.GetMaxAttempts() != 2 {
		t.Fatalf("operation %v", op)
	}
	f.failAttempt(id)
	if op := get(t, s, id); op.GetAttempt() != 2 || op.GetState() != providerv1.OperationState_OPERATION_STATE_RUNNING {
		t.Fatalf("after one failure %v", op)
	}
	f.failAttempt(id)
	op := get(t, s, id)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_FAILED)
	if op.GetAttempt() != 2 || !strings.Contains(op.GetMessage(), "every attempt failed") {
		t.Fatalf("after the last failure %v", op)
	}
	if f.totalCreated() != 1 {
		t.Fatal("a retry created another Job")
	}
}

func TestDeadlineIsTheTotalBudget(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	// The deadline, not the input's timeout, bounds the Job when nearer.
	id := start(t, s, startRequest(t, "run-1", input(t), t0.Add(30*time.Minute))).GetOperationId()
	if j := f.job(id); j.ActiveDeadlineSeconds != 1800 {
		t.Fatalf("activeDeadlineSeconds %d", j.ActiveDeadlineSeconds)
	}
	f.deadlineExceeded(id)
	op := get(t, s, id)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_FAILED)
	if !strings.Contains(op.GetMessage(), "deadline") {
		t.Fatalf("message %q", op.GetMessage())
	}
	// A Start whose deadline passed records nothing.
	_, err := s.Start(context.Background(), startRequest(t, "run-2", input(t), t0.Add(-time.Second)))
	if reason(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST || f.records() != 1 {
		t.Fatalf("start after its deadline: %v, %d records", err, f.records())
	}
}

func TestCancelIsIdempotentAndNeverOverstated(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	id := start(t, s, req).GetOperationId()
	// The Pod still runs: cancellation is requested, not confirmed.
	op := cancel(t, s, id)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_CANCELING)
	if j := f.job(id); j == nil || !j.Deleting {
		t.Fatalf("job %+v", j)
	}
	other := replica(t, f, c)
	wantState(t, cancel(t, other, id), providerv1.OperationState_OPERATION_STATE_CANCELING)
	wantState(t, get(t, other, id), providerv1.OperationState_OPERATION_STATE_CANCELING)
	f.podsGone(id)
	wantState(t, get(t, other, id), providerv1.OperationState_OPERATION_STATE_CANCELED)
	wantState(t, cancel(t, s, id), providerv1.OperationState_OPERATION_STATE_CANCELED)
	// A retried Start never restarts a canceled scan.
	wantState(t, start(t, s, req), providerv1.OperationState_OPERATION_STATE_CANCELED)
	if f.totalCreated() != 1 || f.job(id) != nil {
		t.Fatalf("%d Jobs", f.totalCreated())
	}
	// A finished operation stays as it finished.
	id2 := start(t, s, startRequest(t, "run-2", input(t), t0.Add(2*time.Hour))).GetOperationId()
	f.succeed(id2, []byte(output))
	op = cancel(t, s, id2)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_SUCCEEDED)
	if _, err := s.Cancel(context.Background(), &providerv1.CancelRequest{Header: header(), OperationId: "scan-unknown"}); reason(err) != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND {
		t.Fatalf("cancel of an unknown operation: %v", err)
	}
}

// A Cancel served by another replica while a Start is between creating the
// suspended Job and recording Running: the Job never runs a Pod, and the
// operation is canceled.
func TestCancelRacingStartNeverRuns(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	starter, canceler := replica(t, f, c), replica(t, f, c)
	req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	id := scan.OperationID(req.GetKey())
	var canceled *providerv1.Operation
	f.setHook(func(call, name string) error {
		if call == "UpdateConfigMap" && name == id && canceled == nil {
			f.setHook(nil)
			canceled = cancel(t, canceler, id)
		}
		return nil
	})
	op := start(t, starter, req)
	wantState(t, op, providerv1.OperationState_OPERATION_STATE_CANCELED)
	wantState(t, canceled, providerv1.OperationState_OPERATION_STATE_CANCELED)
	if f.resumed[id] != 0 || f.job(id) != nil {
		t.Fatalf("the canceled scan's Job was resumed %d times or kept: %+v", f.resumed[id], f.job(id))
	}
}

func TestJobRemovedOutsideTheProviderIsUncertain(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	req := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	id := start(t, s, req).GetOperationId()
	f.removeJob(id)
	wantState(t, get(t, s, id), providerv1.OperationState_OPERATION_STATE_UNCERTAIN)
	wantState(t, cancel(t, s, id), providerv1.OperationState_OPERATION_STATE_UNCERTAIN)
	wantState(t, start(t, s, req), providerv1.OperationState_OPERATION_STATE_UNCERTAIN)
	if f.totalCreated() != 1 || f.job(id) != nil {
		t.Fatal("an untracked replacement Job was created")
	}
}

func TestBadOutputFailsTheScan(t *testing.T) {
	for name, out := range map[string]string{
		"not a result":  `{"evidence":"nope"}`,
		"unknown field": `{"findings":[]}`,
		"text":          "scanner says hi\n",
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newFakeCluster(), &clock{now: t0}
			s := replica(t, f, c)
			id := start(t, s, startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))).GetOperationId()
			f.succeed(id, []byte(out))
			wantState(t, get(t, s, id), providerv1.OperationState_OPERATION_STATE_FAILED)
		})
	}
}

// Nothing of the Pod comes from the input: an input with an image,
// command or credential member is rejected before anything is recorded,
// and every Job runs the configured image, arguments and identity.
func TestScanPodComesFromConfigurationOnly(t *testing.T) {
	f, c := newFakeCluster(), &clock{now: t0}
	s := replica(t, f, c)
	good := startRequest(t, "run-1", input(t), t0.Add(2*time.Hour))
	for _, member := range []string{`"image":"evil:latest"`, `"command":["sh"]`, `"serviceAccount":"admin"`, `"region":"eu-north-1"`} {
		b := []byte(strings.TrimSuffix(string(good.GetInput()), "}") + "," + member + "}")
		req := proto.CloneOf(good)
		req.Input, req.Key.InputDigest = b, providerkit.Digest(b)
		if _, err := s.Start(context.Background(), req); reason(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
			t.Fatalf("input with %s: %v", member, err)
		}
	}
	if f.records() != 0 || f.totalCreated() != 0 {
		t.Fatal("a rejected input was recorded")
	}
	// A scope that differs from the input's namespace subjects.
	bad := proto.CloneOf(good)
	bad.Scope.Namespaces = append(bad.Scope.Namespaces, &providerv1.Namespace{Name: "team-b", Uid: "other"})
	if _, err := s.Start(context.Background(), bad); reason(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
		t.Fatalf("scope beyond the input: %v", err)
	}
	id := start(t, s, good).GetOperationId()
	j := f.job(id)
	if j.Pod.Image != scanImage || j.Pod.ServiceAccount != "ref-scan" || strings.Join(j.Pod.Args, " ") != strings.Join(scan.JobArgs, " ") ||
		j.Pod.InputConfigMap != id || j.Pod.Labels["app.kubernetes.io/component"] != "scan" {
		t.Fatalf("scan Pod %+v", j.Pod)
	}
}

// stream is a ReadResult server stream collecting the chunks.
type stream struct {
	ctx  context.Context
	data strings.Builder
}

func (s *stream) Send(m *providerv1.ReadResultResponse) error {
	if int(m.GetOffset()) != s.data.Len() {
		return errors.New("chunks are not contiguous")
	}
	s.data.Write(m.GetData())
	return nil
}
func (s *stream) SetHeader(metadata.MD) error  { return nil }
func (s *stream) SendHeader(metadata.MD) error { return nil }
func (s *stream) SetTrailer(metadata.MD)       {}
func (s *stream) Context() context.Context     { return s.ctx }
func (s *stream) SendMsg(any) error            { return nil }
func (s *stream) RecvMsg(any) error            { return nil }

// slowResume is a cluster whose resume takes a while: the clock moves
// before the Job controller sees the patch, which counts the Job's
// activeDeadlineSeconds from there.
type slowResume struct {
	*fakeCluster
	c       *clock
	latency time.Duration

	resumedAt time.Time
	bound     time.Time
}

func (s *slowResume) ResumeJob(ctx context.Context, name, rv string, deadline int64) (*scan.Job, error) {
	s.c.add(s.latency)
	j, err := s.fakeCluster.ResumeJob(ctx, name, rv, deadline)
	if err == nil {
		s.resumedAt = s.c.Now()
		s.bound = s.resumedAt.Add(time.Duration(deadline) * time.Second)
	}
	return j, err
}

func (s *slowResume) ShortenJobDeadline(ctx context.Context, name, rv string, deadline int64) (*scan.Job, error) {
	j, err := s.fakeCluster.ShortenJobDeadline(ctx, name, rv, deadline)
	if err == nil {
		s.bound = s.resumedAt.Add(time.Duration(deadline) * time.Second)
	}
	return j, err
}

func TestResumeLatencyNeverExtendsTheBound(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deadline time.Duration
		latency  time.Duration
		failed   bool
	}{
		{"deadline nearer than the timeout", 30 * time.Minute, 5 * time.Second, false},
		{"timeout nearer than the deadline", 5 * time.Hour, 5 * time.Second, false},
		{"fractional latency", 30 * time.Minute, 1500 * time.Millisecond, false},
		{"deadline passes during the resume", 30 * time.Second, time.Minute, true},
		{"under a second left after the resume", 30 * time.Second, 29*time.Second + 500*time.Millisecond, true},
		{"exactly one second left after the resume", 30 * time.Second, 29 * time.Second, false},
		{"one second less a millisecond left", 30 * time.Second, 29*time.Second + 999*time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFakeCluster(), &clock{now: t0}
			sr := &slowResume{fakeCluster: f, c: c}
			cfg := provider.ScanConfig(sr, scan.PodTemplate{Image: scanImage, ServiceAccount: "ref-scan"})
			cfg.Now = c.Now
			sc, err := scan.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			svc := provider.ScanWorkerService(release, provider.New(provider.Source()), sc)
			srv, err := providerkit.NewServer(svc.Description, svc.Handlers)
			if err != nil {
				t.Fatal(err)
			}
			deadline := t0.Add(tc.deadline)
			sr.latency = tc.latency
			id := start(t, srv, startRequest(t, "run-1", input(t), deadline)).GetOperationId()
			op := get(t, srv, id)
			// The timeout is counted from Start; the input's is two hours.
			limit := t0.Add(2 * time.Hour)
			if deadline.Before(limit) {
				limit = deadline
			}
			if tc.failed {
				wantState(t, op, providerv1.OperationState_OPERATION_STATE_FAILED)
			}
			if !tc.failed && sr.bound.IsZero() {
				t.Fatalf("the Job was not resumed: %v", op.GetState())
			}
			if j := f.job(id); tc.failed && j != nil && !j.Deleting {
				t.Fatal("the Job of an operation whose deadline passed is not being deleted")
			}
			if !tc.failed && sr.bound.After(limit) {
				t.Fatalf("the Job may run until %s, past %s", sr.bound, limit)
			}
		})
	}
}
