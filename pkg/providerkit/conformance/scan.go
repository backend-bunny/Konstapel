package conformance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Work is a scan case's view of the provider's execution: what the
// protocol neither shows nor causes. The suite uses it to make attempts
// succeed or fail, to let cancelled work stop, and to see whether work
// still runs and until when its runtime lets it run. For a provider that
// runs each logical scan as a Kubernetes Job, it reads and plays the Job
// controller and kubelet of a test cluster.
type Work interface {
	// Scans is the number of logical scans whose work the provider has
	// started since it was served, such as the Jobs it created.
	Scans(ctx context.Context) (int, error)
	// Running reports whether work of the operation may still run, such
	// as a Pod of its Job. Work that is stopping still runs.
	Running(ctx context.Context, operationID string) (bool, error)
	// Bound is the latest time the provider's runtime lets work of the
	// operation run, as the runtime enforces it (for a Job, when it was
	// started plus its activeDeadlineSeconds), or zero before work started.
	Bound(ctx context.Context, operationID string) (time.Time, error)
	// Succeed makes the running attempt complete successfully with the
	// output the provider's own work writes for the operation's input.
	Succeed(ctx context.Context, operationID string) error
	// FailAttempt makes the running attempt fail. The runtime then starts
	// another attempt, or not, as the provider configured it.
	FailAttempt(ctx context.Context, operationID string) error
	// Stop lets work whose cancellation the provider requested finish
	// stopping, such as Pods that terminate.
	Stop(ctx context.Context, operationID string) error
}

// ScanTarget serves the scan provider under test with c until ctx ends
// and returns the address it listens on and its Work. It serves Start,
// Get, Cancel, ReadResult and Acknowledge on that one endpoint. Each call
// is a fresh provider: no operation or staging is shared between calls.
type ScanTarget func(ctx context.Context, c ServeConfig) (addr string, w Work, err error)

// KitScan is a ScanTarget for a provider built on the kit: each run serves
// a providerkit.Server for desc over the handlers and Work that provider
// returns, as Kit does.
func KitScan(desc *providerv1.DescribeResponse, provider func() (providerkit.Handlers, Work)) ScanTarget {
	return func(ctx context.Context, c ServeConfig) (string, Work, error) {
		h, w := provider()
		addr, err := serveKit(ctx, desc, h, c)
		return addr, w, err
	}
}

// Scan is one conformance case of a scan provider: the registration the
// host expects, how to serve the provider and its Work, and the frozen
// scan input of one run. The provider's source must not change during a
// run.
type Scan struct {
	// Expect is the registration's compatibility. It must allow
	// CAPABILITY_SCAN.
	Expect providerkit.Compatibility
	// Target serves the provider.
	Target ScanTarget
	// Input is the frozen scan: scan input version 1 for Expect's
	// contract. Its maxAttempts must be 2 to 4 and its timeoutSeconds 60
	// to 43200, so that a mutation can exceed each. A successful scan of
	// it must have evidence for at least one subject-check pair.
	Input *providerkit.ScanInput
	// Outside are subjects the provider's source holds that the input
	// omits. At least one is required; neither its UID nor its name may
	// occur in the input. A scan result must not mention either.
	Outside []*providerv1.InventorySubject
	// Timeout is each call's deadline and how long the suite waits for an
	// operation or its work to change (DefaultTimeout when zero).
	Timeout time.Duration
}

func (c Scan) validate() ([]byte, error) {
	switch {
	case c.Target == nil:
		return nil, errors.New("the case has no Target")
	case !slices.Contains(c.Expect.Capabilities, providerv1.Capability_CAPABILITY_SCAN):
		return nil, errors.New("the case's Expect must allow CAPABILITY_SCAN")
	case c.Input == nil:
		return nil, errors.New("the case has no scan Input")
	case c.Input.Provider.Name != c.Expect.Provider || c.Input.Provider.Version != c.Expect.ContractVersion:
		return nil, errors.New("the case's Input must be for the contract Expect names")
	case c.Input.Limits.MaxAttempts < 2 || c.Input.Limits.MaxAttempts >= providerkit.MaxScanAttempts:
		return nil, fmt.Errorf("the case's Input maxAttempts must be 2 to %d, so that retries happen and a mutation can exceed them", providerkit.MaxScanAttempts-1)
	case c.Input.Limits.TimeoutSeconds < 60 || c.Input.Limits.TimeoutSeconds > providerkit.MaxScanTimeoutSeconds/2:
		return nil, fmt.Errorf("the case's Input timeoutSeconds must be 60 to %d, so that a mutation can exceed it", providerkit.MaxScanTimeoutSeconds/2)
	case len(c.Outside) == 0:
		return nil, errors.New("the case needs at least one subject Outside the input, or negative scope passes vacuously")
	case c.Timeout < 0:
		return nil, errors.New("the case's Timeout is negative")
	}
	if err := c.Expect.Validate(); err != nil {
		return nil, err
	}
	b, err := c.Input.Marshal()
	if err != nil {
		return nil, fmt.Errorf("the case input: %w", err)
	}
	for i, o := range c.Outside {
		for _, v := range []string{o.GetUid(), o.GetName()} {
			if v == "" || bytes.Contains(b, []byte(v)) {
				return nil, fmt.Errorf("outside subject %d needs a uid and a name that occur nowhere in the input", i)
			}
		}
	}
	return b, nil
}

// RunScan runs the scan suite for c and reports each violation as a test
// error.
func RunScan(t *testing.T, c Scan) {
	t.Helper()
	for _, err := range CheckScan(t.Context(), c) {
		t.Error(err)
	}
}

// CheckScan runs the scan suite for c and returns its violations, each a
// *Violation.
func CheckScan(ctx context.Context, c Scan) []error {
	return checkScan(ctx, c, nil)
}

func checkScan(ctx context.Context, c Scan, mut *scanMutation) []error {
	input, err := c.validate()
	if err != nil {
		return []error{violation(KindSetup, "%v", err)}
	}
	dir, err := os.MkdirTemp("", "konstapel-conformance-")
	if err != nil {
		return []error{violation(KindSetup, "%v", err)}
	}
	defer func() { _ = os.RemoveAll(dir) }()
	m, err := newMaterial(dir)
	if err != nil {
		return []error{violation(KindSetup, "generate TLS material: %v", err)}
	}
	cfg := ServeConfig{TLS: m.server, AuthorizedHosts: []string{HostName}}
	if mut != nil {
		if err := mut.apply(c, m, &cfg); err != nil {
			return []error{violation(KindSetup, "apply mutation %s: %v", mut.name, err)}
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	addr, w, err := c.Target(ctx, cfg)
	if err != nil {
		return []error{violation(KindSetup, "serve the provider: %v", err)}
	}
	if w == nil {
		return []error{violation(KindSetup, "the Target returned no Work")}
	}
	nonce := make([]byte, 6)
	if _, err := rand.Read(nonce); err != nil {
		return []error{violation(KindSetup, "%v", err)}
	}
	s := &scanSession{session: newSession(c.Expect, m, addr, c.Timeout), c: c, w: w, input: input,
		nonce: hex.EncodeToString(nonce), ops: map[string]*tracked{}}
	defer s.close()
	s.credentials(ctx)
	cl, err := s.host()
	if err != nil {
		s.fail(KindSetup, "dial the provider: %v", err)
		return s.errs
	}
	cctx, done := s.call(ctx)
	_, err = cl.Describe(cctx)
	done()
	if err != nil {
		s.fail(KindSetup, "describe as the authorized host: %v", err)
		return s.errs
	}
	s.inputs(ctx)
	s.unknown(ctx)
	known := s.success(ctx, cl)
	s.cancellation(ctx, cl)
	s.attempts(ctx, cl)
	s.timeoutBound(ctx, cl)
	s.requests(ctx, known)
	return s.errs
}

// BoundTolerance is how far Work.Bound may pass the frozen deadline or the
// input's timeout. Runtimes such as Kubernetes Jobs bound work in whole
// seconds from when they start it, a moment after the provider computed
// the bound, so a provider that rounds the remaining time down can still
// overshoot by that latency. Anything a second or more beyond is a
// violation.
const BoundTolerance = time.Second

// pollInterval is how often the suite asks again while it waits.
const pollInterval = 20 * time.Millisecond

// registration are the registration members of the suite's scan keys.
const (
	registrationUID      = "conformance-registration"
	registrationRevision = 1
)

// scanSession is one scan run against one served provider.
type scanSession struct {
	*session
	c     Scan
	w     Work
	input []byte
	nonce string
	ops   map[string]*tracked
}

// tracked is what the suite saw of one operation.
type tracked struct {
	key    *providerv1.ScanKey
	frozen uint32 // the input's maxAttempts
	first  *providerv1.Operation
	last   *providerv1.Operation
}

func (s *scanSession) key(run string, input []byte) *providerv1.ScanKey {
	return &providerv1.ScanKey{RunUid: "conformance-" + s.nonce + "-" + run, RegistrationUid: registrationUID,
		RegistrationRevision: registrationRevision, InputDigest: providerkit.Digest(input)}
}

// startRequest is a well-formed Start of the case's input for run.
func (s *scanSession) startRequest(run string, deadline time.Time) *providerv1.StartRequest {
	return &providerv1.StartRequest{Header: s.expect.Header(), Key: s.key(run, s.input), Scope: s.c.Input.Scope(),
		Input: bytes.Clone(s.input), PayloadVersion: s.expect.PayloadVersion, Deadline: timestamppb.New(deadline)}
}

// budget is the input's timeout.
func (s *scanSession) budget() time.Duration {
	return time.Duration(s.c.Input.Limits.TimeoutSeconds) * time.Second
}

func terminal(st providerv1.OperationState) bool {
	switch st {
	case providerv1.OperationState_OPERATION_STATE_SUCCEEDED, providerv1.OperationState_OPERATION_STATE_FAILED,
		providerv1.OperationState_OPERATION_STATE_CANCELED, providerv1.OperationState_OPERATION_STATE_UNCERTAIN:
		return true
	}
	return false
}

// follows reports whether an operation may report next after prev: never
// back to pending once work started, never back from cancelling to work,
// and never out of a terminal state.
func follows(prev, next providerv1.OperationState) bool {
	if prev == next {
		return true
	}
	switch prev {
	case providerv1.OperationState_OPERATION_STATE_PENDING:
		return true
	case providerv1.OperationState_OPERATION_STATE_RUNNING:
		return next != providerv1.OperationState_OPERATION_STATE_PENDING
	case providerv1.OperationState_OPERATION_STATE_CANCELING:
		return terminal(next)
	}
	return false
}

// observe checks one report of an operation against what the suite saw
// of it before. k is the Kind a change out of order is reported as.
func (s *scanSession) observe(ctx context.Context, k Kind, via string, op *providerv1.Operation) {
	id := op.GetOperationId()
	t := s.ops[id]
	if t == nil {
		s.fail(KindSetup, "%s returned operation %s, which no Start returned", via, id)
		return
	}
	if !proto.Equal(op.GetKey(), t.key) {
		s.fail(k, "%s of operation %s carries another scan key than the Start that recorded it", via, id)
	}
	if op.GetMaxAttempts() > t.frozen || op.GetAttempt() > t.frozen {
		s.fail(KindBudget, "%s of operation %s reports attempt %d of %d, beyond the input's maxAttempts %d", via, id, op.GetAttempt(), op.GetMaxAttempts(), t.frozen)
	}
	if p := t.last; p != nil {
		if op.GetMaxAttempts() != t.first.GetMaxAttempts() {
			s.fail(KindBudget, "%s of operation %s changes its attempt bound from %d to %d", via, id, t.first.GetMaxAttempts(), op.GetMaxAttempts())
		}
		if op.GetAttempt() < p.GetAttempt() {
			s.fail(KindOperation, "%s of operation %s reports attempt %d after attempt %d", via, id, op.GetAttempt(), p.GetAttempt())
		}
		if a, b := t.first.GetCreatedAt(), op.GetCreatedAt(); a != nil && b != nil && !a.AsTime().Equal(b.AsTime()) {
			s.fail(k, "%s of operation %s changes its creation time", via, id)
		}
		switch {
		case !follows(p.GetState(), op.GetState()):
			s.fail(k, "%s of operation %s reports %s after %s", via, id, op.GetState(), p.GetState())
		case terminal(p.GetState()) && !proto.Equal(p.GetResult(), op.GetResult()):
			s.fail(k, "%s of %s operation %s changes its result", via, op.GetState(), id)
		}
	}
	if op.GetState() == providerv1.OperationState_OPERATION_STATE_CANCELED {
		if running, err := s.w.Running(ctx, id); err != nil {
			s.fail(KindSetup, "work of operation %s: %v", id, err)
		} else if running {
			s.fail(KindCancel, "%s reports operation %s CANCELED while its work still runs", via, id)
		}
	}
	if t.first == nil {
		t.first = op
	}
	t.last = op
}

// start sends a well-formed Start through the kit client and tracks the
// operation it returns.
func (s *scanSession) start(ctx context.Context, cl *providerkit.Client, k Kind, via string, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	cctx, done := s.call(ctx)
	defer done()
	op, err := cl.Start(cctx, req.GetKey(), req.GetScope(), req.GetInput(), req.GetDeadline().AsTime())
	if err != nil {
		return nil, err
	}
	s.track(ctx, k, via, req, op)
	return op, nil
}

func (s *scanSession) track(ctx context.Context, k Kind, via string, req *providerv1.StartRequest, op *providerv1.Operation) {
	if s.ops[op.GetOperationId()] == nil {
		frozen := uint32(0)
		if in, err := providerkit.ParseScanInput(req.GetInput(), 0); err == nil {
			frozen = in.Limits.MaxAttempts
		}
		s.ops[op.GetOperationId()] = &tracked{key: proto.CloneOf(req.GetKey()), frozen: frozen}
	}
	s.observe(ctx, k, via, op)
}

func (s *scanSession) get(ctx context.Context, cl *providerkit.Client, id string) (*providerv1.Operation, error) {
	cctx, done := s.call(ctx)
	defer done()
	op, err := cl.Get(cctx, id)
	if err == nil {
		s.observe(ctx, KindOperation, "a Get", op)
	}
	return op, err
}

func (s *scanSession) cancel(ctx context.Context, cl *providerkit.Client, id string) (*providerv1.Operation, error) {
	cctx, done := s.call(ctx)
	defer done()
	op, err := cl.Cancel(cctx, id)
	if err == nil {
		s.observe(ctx, KindCancel, "a Cancel", op)
	}
	return op, err
}

// await polls an operation until done holds or the case's timeout passes,
// reporting a timeout as k. It returns the last report, nil on failure.
func (s *scanSession) await(ctx context.Context, cl *providerkit.Client, k Kind, id, what string, done func(*providerv1.Operation) bool) *providerv1.Operation {
	until := time.Now().Add(s.timeout)
	for {
		op, err := s.get(ctx, cl, id)
		if err != nil {
			s.fail(KindResponse, "get operation %s: %v", id, err)
			return nil
		}
		if done(op) {
			return op
		}
		if !time.Now().Before(until) {
			s.fail(k, "operation %s is still %s (%s) %s after %s", id, op.GetState(), op.GetMessage(), what, s.timeout)
			return nil
		}
		if !sleep(ctx, pollInterval) {
			return nil
		}
	}
}

// awaitWork polls Work.Running until it is want or the case's timeout
// passes, and reports whether it became want.
func (s *scanSession) awaitWork(ctx context.Context, id string, want bool) bool {
	until := time.Now().Add(s.timeout)
	for {
		running, err := s.w.Running(ctx, id)
		if err != nil {
			s.fail(KindSetup, "work of operation %s: %v", id, err)
			return false
		}
		if running == want {
			return true
		}
		if !time.Now().Before(until) || !sleep(ctx, pollInterval) {
			return false
		}
	}
}

// bound waits for the operation's work to start and checks that its
// runtime bound is at most the frozen deadline and the input's timeout
// after started, the time the Start that recorded it returned, within
// BoundTolerance.
func (s *scanSession) bound(ctx context.Context, id string, deadline, started time.Time) {
	until := time.Now().Add(s.timeout)
	for {
		b, err := s.w.Bound(ctx, id)
		if err != nil {
			s.fail(KindSetup, "work of operation %s: %v", id, err)
			return
		}
		if !b.IsZero() {
			if b.After(deadline.Add(BoundTolerance)) {
				s.fail(KindBudget, "work of operation %s may run until %s, after the frozen deadline %s", id, b.Format(time.RFC3339Nano), deadline.Format(time.RFC3339Nano))
			}
			if limit := started.Add(s.budget()).Add(BoundTolerance); b.After(limit) {
				s.fail(KindBudget, "work of operation %s may run until %s, more than the input's timeoutSeconds %d after its Start",
					id, b.Format(time.RFC3339Nano), s.c.Input.Limits.TimeoutSeconds)
			}
			return
		}
		if !time.Now().Before(until) {
			s.fail(KindSetup, "work of operation %s did not start, so its deadline and attempts are not checked", id)
			return
		}
		if !sleep(ctx, pollInterval) {
			return
		}
	}
}

func (s *scanSession) scans(ctx context.Context) (int, bool) {
	n, err := s.w.Scans(ctx)
	if err != nil {
		s.fail(KindSetup, "count the provider's scans: %v", err)
		return 0, false
	}
	return n, true
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// inputs checks that a Start whose input or scope is not exactly the
// frozen scan is refused with its reason and starts nothing.
func (s *scanSession) inputs(ctx context.Context) {
	cl, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	before, ok := s.scans(ctx)
	if !ok {
		return
	}
	other := *s.c.Input
	other.Provider.Name = otherName(other.Provider.Name)
	otherInput, err := other.Marshal()
	if err != nil {
		s.fail(KindSetup, "an input for another contract: %v", err)
		return
	}
	nonCanonical := append([]byte("{ "), s.input[1:]...)
	withMember := func(member string, value any) []byte {
		m, err := members(s.input)
		if err != nil {
			return nil
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return nil
		}
		m[member] = raw
		b, err := encodeMembers(m)
		if err != nil {
			return nil
		}
		return b
	}
	extra := &providerv1.Namespace{Name: "conformance-extra-namespace", Uid: "conformance-extra-namespace"}
	invalid := providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST
	cases := []struct {
		what   string
		input  []byte
		mutate func(*providerv1.StartRequest)
		want   providerv1.ErrorReason
	}{
		{"a start whose input is not its canonical serialization", nonCanonical, nil, invalid},
		{"a start whose input has an unknown member", withMember("image", "registry.conformance.test/scanner:latest"), nil, invalid},
		{"a start whose input is not version 1", withMember("version", 2), nil, invalid},
		{"a start whose input is for another contract", otherInput, nil, invalid},
		{"a start whose scope has a namespace the input does not", nil, func(q *providerv1.StartRequest) {
			q.Scope.Namespaces = append(q.Scope.Namespaces, extra)
		}, invalid},
		{"a start whose scope lacks a namespace of the input", nil, func(q *providerv1.StartRequest) {
			q.Scope.Namespaces = q.Scope.Namespaces[1:]
		}, invalid},
		{"a start whose scope renames a namespace of the input", nil, func(q *providerv1.StartRequest) {
			q.Scope.Namespaces[0].Name = "conformance-renamed"
		}, invalid},
		{"a start whose scope is of another cluster", nil, func(q *providerv1.StartRequest) { q.Scope.Cluster += "-other" }, invalid},
		{"a start whose input does not match the key's digest", nil, func(q *providerv1.StartRequest) {
			q.Key.InputDigest = providerkit.Digest([]byte("konstapel conformance: not the input"))
		}, providerv1.ErrorReason_ERROR_REASON_DIGEST_MISMATCH},
	}
	for i, tc := range cases {
		q := s.startRequest(fmt.Sprintf("refused-input-%d", i), time.Now().Add(s.budget()/2))
		if tc.input != nil {
			q.Input, q.Key.InputDigest = tc.input, providerkit.Digest(tc.input)
		} else if tc.mutate == nil {
			s.fail(KindSetup, "build %s", tc.what)
			continue
		}
		if tc.mutate != nil {
			tc.mutate(q)
		}
		cctx, done := s.call(ctx)
		_, err := cl.Start(cctx, q)
		done()
		s.refused(KindInput, tc.what, err, tc.want)
	}
	if after, ok := s.scans(ctx); ok && after != before {
		s.fail(KindInput, "refused Starts started %d scans", after-before)
	}
}

// otherName is a contract name that is not name.
func otherName(name string) string {
	if len(name) > 57 {
		name = name[:57]
	}
	return name + "-other"
}

// members decodes a JSON object's members, keeping their values as they
// are.
func members(b []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	return m, json.Unmarshal(b, &m)
}

// encodeMembers serializes members as RFC 8785 does for the ASCII member
// names and canonical member values of a scan input: sorted, without
// whitespace.
func encodeMembers(m map[string]json.RawMessage) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Compact(&out, b.Bytes()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// unknown checks that operations the provider never recorded are
// ERROR_REASON_NOT_FOUND.
func (s *scanSession) unknown(ctx context.Context) {
	cl, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	id := "conformance-" + s.nonce + "-unknown-operation"
	cctx, done := s.call(ctx)
	_, err = cl.Get(cctx, &providerv1.GetRequest{Header: s.expect.Header(), OperationId: id})
	done()
	s.refused(KindOperation, "a get of an unknown operation", err, providerv1.ErrorReason_ERROR_REASON_NOT_FOUND)
	cctx, done = s.call(ctx)
	_, err = cl.Cancel(cctx, &providerv1.CancelRequest{Header: s.expect.Header(), OperationId: id})
	done()
	s.refused(KindOperation, "a cancel of an unknown operation", err, providerv1.ErrorReason_ERROR_REASON_NOT_FOUND)
}

// success starts one logical scan from several connections and again
// after lost responses, checks that a conflicting input is refused, lets
// the work succeed and reads, checks and acknowledges the result. It
// returns the operation's ID, "" when it has none.
func (s *scanSession) success(ctx context.Context, cl *providerkit.Client) string {
	before, ok := s.scans(ctx)
	if !ok {
		return ""
	}
	deadline := time.Now().Add(s.budget() / 2)
	req := s.startRequest("success", deadline)

	// The first Start arrives on several connections at once, as from
	// replicas that each missed the others' responses.
	const parallel = 4
	clients := make([]*providerkit.Client, parallel)
	for i := range clients {
		c, err := s.host()
		if err != nil {
			s.fail(KindSetup, "dial: %v", err)
			return ""
		}
		clients[i] = c
	}
	ops, errs := make([]*providerv1.Operation, parallel), make([]error, parallel)
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Go(func() {
			cctx, done := s.call(ctx)
			defer done()
			ops[i], errs[i] = c.Start(cctx, req.GetKey(), req.GetScope(), req.GetInput(), deadline)
		})
	}
	wg.Wait()
	started := time.Now()
	var first *providerv1.Operation
	for i, op := range ops {
		if errs[i] != nil {
			s.fail(KindResponse, "a concurrent first start failed: %v", errs[i])
			continue
		}
		s.track(ctx, KindIdempotency, "a concurrent first Start", req, op)
		switch {
		case first == nil:
			first = op
		case op.GetOperationId() != first.GetOperationId():
			s.fail(KindIdempotency, "concurrent first Starts of one key returned operations %s and %s", first.GetOperationId(), op.GetOperationId())
		}
	}
	if first == nil {
		return ""
	}
	id := first.GetOperationId()
	s.bound(ctx, id, deadline, started)

	// Lost responses: the host retries on the same and a fresh
	// connection, and once with a later deadline, which must not extend
	// the recorded one.
	fresh, err := s.host()
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return id
	}
	later := proto.CloneOf(req)
	later.Deadline = timestamppb.New(deadline.Add(20 * time.Hour))
	for _, retry := range []struct {
		via string
		cl  *providerkit.Client
		req *providerv1.StartRequest
	}{{"a retried Start", cl, req}, {"a retried Start on a fresh connection", fresh, req}, {"a retried Start with a later deadline", cl, later}} {
		op, err := s.start(ctx, retry.cl, KindIdempotency, retry.via, retry.req)
		switch {
		case err != nil:
			s.fail(KindIdempotency, "%s failed: %v", retry.via, err)
		case op.GetOperationId() != id:
			s.fail(KindIdempotency, "%s returned operation %s, not the original %s", retry.via, op.GetOperationId(), id)
		}
	}
	s.bound(ctx, id, deadline, started)
	if after, ok := s.scans(ctx); ok && after-before != 1 {
		s.fail(KindIdempotency, "Starts of one key started %d logical scans, not 1", after-before)
	}

	// The same key with another input conflicts and changes nothing.
	s.conflict(ctx, cl, id, deadline)
	if after, ok := s.scans(ctx); ok && after-before != 1 {
		s.fail(KindConflict, "a conflicting Start started another scan: %d in all", after-before)
	}

	if err := s.w.Succeed(ctx, id); err != nil {
		s.fail(KindSetup, "let the work of operation %s succeed: %v", id, err)
		return id
	}
	op := s.await(ctx, cl, KindOperation, id, "after its work succeeded", func(op *providerv1.Operation) bool { return terminal(op.GetState()) })
	if op == nil {
		return id
	}
	if op.GetState() != providerv1.OperationState_OPERATION_STATE_SUCCEEDED {
		s.fail(KindOperation, "operation %s ended %s (%s) after its work succeeded", id, op.GetState(), op.GetMessage())
		return id
	}
	s.result(ctx, cl, req, op)
	return id
}

// conflict checks that the recorded key with another input digest is
// ERROR_REASON_OPERATION_CONFLICT and leaves the operation as it was.
func (s *scanSession) conflict(ctx context.Context, cl *providerkit.Client, id string, deadline time.Time) {
	other := *s.c.Input
	other.Subjects = slices.Clone(other.Subjects)
	last := len(other.Subjects) - 1
	other.Subjects[last].Revision += "-conflict"
	input, err := other.Marshal()
	if err != nil {
		s.fail(KindSetup, "a conflicting input: %v", err)
		return
	}
	req := s.startRequest("success", deadline)
	req.Input, req.Key.InputDigest = input, providerkit.Digest(input)
	cctx, done := s.call(ctx)
	op, err := cl.Start(cctx, req.GetKey(), req.GetScope(), req.GetInput(), deadline)
	done()
	switch {
	case err == nil:
		s.fail(KindConflict, "a Start of the recorded key with another input returned operation %s; want %s", op.GetOperationId(),
			providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT)
	case reason(err) != providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT:
		s.fail(KindConflict, "a Start of the recorded key with another input was refused with %s, want %s: %v", reason(err),
			providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT, err)
	}
	if _, err := s.get(ctx, cl, id); err != nil {
		s.fail(KindConflict, "operation %s is not readable after a conflicting Start: %v", id, err)
	}
}

// result reads, checks and acknowledges a succeeded operation's result,
// and checks that neither a Cancel nor a Start changes the operation.
func (s *scanSession) result(ctx context.Context, cl *providerkit.Client, req *providerv1.StartRequest, op *providerv1.Operation) {
	id, ref := op.GetOperationId(), op.GetResult()
	cctx, done := s.call(ctx)
	data, res, err := cl.ReadCollection(cctx, ref)
	done()
	if err != nil {
		s.fail(KindTransfer, "read result %s of operation %s: %v", ref.GetResultId(), id, err)
		return
	}
	if len(res.GetEvidence()) == 0 {
		s.fail(KindSetup, "the case's scan result has no evidence, so its scope check would pass vacuously")
	}
	s.scope(s.c.Input.Inventory(), s.c.Outside, data, res)
	half := len(data) / 2
	cctx, done = s.call(ctx)
	got, err := cl.ResumeResult(cctx, ref, data[:half])
	done()
	if err != nil || !bytes.Equal(got, data) {
		s.fail(KindTransfer, "resuming result %s at offset %d did not return the same result: %v", ref.GetResultId(), half, err)
	}
	raw, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	s.refused(KindTransfer, "reading a scan result past its end", s.read(ctx, raw, ref.GetResultId(), ref.GetSizeBytes()+1),
		providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST)

	// A terminal operation stays as it is.
	if _, err := s.cancel(ctx, cl, id); err != nil {
		s.fail(KindCancel, "a Cancel of succeeded operation %s failed: %v", id, err)
	}
	before, _ := s.scans(ctx)
	if again, err := s.start(ctx, cl, KindIdempotency, "a Start of a succeeded operation's key", req); err != nil {
		s.fail(KindIdempotency, "a Start of succeeded operation %s's key failed: %v", id, err)
	} else if again.GetOperationId() != id {
		s.fail(KindIdempotency, "a Start of succeeded operation %s's key returned operation %s", id, again.GetOperationId())
	}
	if after, ok := s.scans(ctx); ok && after != before {
		s.fail(KindIdempotency, "a Start of succeeded operation %s's key started another scan", id)
	}

	cctx, done = s.call(ctx)
	defer done()
	if got, err := cl.ReadResult(cctx, ref); err != nil || !bytes.Equal(got, data) {
		s.fail(KindCancel, "result %s is not readable unchanged after a Cancel of its succeeded operation: %v", ref.GetResultId(), err)
	}
	wrong := proto.CloneOf(ref)
	wrong.Sha256 = providerkit.Digest([]byte("konstapel conformance: not the result"))
	s.refused(KindDuplicate, "acknowledging a scan result with the wrong digest", cl.Acknowledge(cctx, wrong),
		providerv1.ErrorReason_ERROR_REASON_DIGEST_MISMATCH)
	if got, err := cl.ReadResult(cctx, ref); err != nil || !bytes.Equal(got, data) {
		s.fail(KindDuplicate, "result %s is not readable unchanged after an acknowledgement with the wrong digest: %v", ref.GetResultId(), err)
	}
	if err := cl.Acknowledge(cctx, ref); err != nil {
		s.fail(KindDuplicate, "acknowledging scan result %s: %v", ref.GetResultId(), err)
	}
	if err := cl.Acknowledge(cctx, ref); err != nil {
		switch reason(err) {
		case providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED:
		default:
			s.fail(KindDuplicate, "a repeated acknowledgement of scan result %s failed: %v", ref.GetResultId(), err)
		}
	}
	if _, err := s.get(ctx, cl, id); err != nil {
		s.fail(KindOperation, "get operation %s after its result was acknowledged: %v", id, err)
	}
}

// cancellation cancels a running operation twice and checks that it is
// never reported canceled while its work runs, and that a terminal one
// stays as it is.
func (s *scanSession) cancellation(ctx context.Context, cl *providerkit.Client) {
	deadline := time.Now().Add(s.budget() / 2)
	req := s.startRequest("cancel", deadline)
	op, err := s.start(ctx, cl, KindIdempotency, "a Start", req)
	if err != nil {
		s.fail(KindResponse, "start: %v", err)
		return
	}
	id := op.GetOperationId()
	if !s.awaitWork(ctx, id, true) {
		s.fail(KindSetup, "work of operation %s never ran, so its cancellation is not checked", id)
		return
	}
	for i := range 2 {
		op, err := s.cancel(ctx, cl, id)
		switch {
		case err != nil:
			s.fail(KindCancel, "cancel %d of running operation %s failed: %v", i+1, id, err)
		case op.GetState() == providerv1.OperationState_OPERATION_STATE_PENDING || op.GetState() == providerv1.OperationState_OPERATION_STATE_RUNNING:
			s.fail(KindCancel, "cancel %d of running operation %s left it %s", i+1, id, op.GetState())
		}
	}
	if _, err := s.get(ctx, cl, id); err != nil {
		s.fail(KindResponse, "get operation %s: %v", id, err)
	}
	if err := s.w.Stop(ctx, id); err != nil {
		s.fail(KindSetup, "let the work of operation %s stop: %v", id, err)
		return
	}
	// The protocol does not require cancellation to complete: a provider
	// may stay CANCELING, which the host records as unconfirmed. Only an
	// operation that does end is checked further.
	op = s.settle(ctx, cl, id)
	if op == nil || !terminal(op.GetState()) {
		return
	}
	if _, err := s.cancel(ctx, cl, id); err != nil {
		s.fail(KindCancel, "a Cancel of %s operation %s failed: %v", op.GetState(), id, err)
	}
	before, _ := s.scans(ctx)
	if again, err := s.start(ctx, cl, KindIdempotency, "a Start of an ended operation's key", req); err != nil {
		s.fail(KindIdempotency, "a Start of %s operation %s's key failed: %v", op.GetState(), id, err)
	} else if again.GetOperationId() != id {
		s.fail(KindIdempotency, "a Start of %s operation %s's key returned operation %s", op.GetState(), id, again.GetOperationId())
	}
	if after, ok := s.scans(ctx); ok && after != before {
		s.fail(KindIdempotency, "a Start of %s operation %s's key started another scan", op.GetState(), id)
	}
}

// settle polls an operation until it is terminal or the case's timeout
// passes, without requiring either.
func (s *scanSession) settle(ctx context.Context, cl *providerkit.Client, id string) *providerv1.Operation {
	until := time.Now().Add(s.timeout)
	for {
		op, err := s.get(ctx, cl, id)
		if err != nil {
			s.fail(KindResponse, "get operation %s: %v", id, err)
			return nil
		}
		if terminal(op.GetState()) || !time.Now().Before(until) || !sleep(ctx, pollInterval) {
			return op
		}
	}
}

// attempts fails every attempt the input allows and checks that no
// further attempt runs and the operation does not succeed.
func (s *scanSession) attempts(ctx context.Context, cl *providerkit.Client) {
	deadline := time.Now().Add(s.budget() / 2)
	op, err := s.start(ctx, cl, KindIdempotency, "a Start", s.startRequest("attempts", deadline))
	if err != nil {
		s.fail(KindResponse, "start: %v", err)
		return
	}
	id := op.GetOperationId()
	n := s.c.Input.Limits.MaxAttempts
	for i := range n {
		if !s.awaitWork(ctx, id, true) {
			if i == 0 {
				s.fail(KindSetup, "work of operation %s never ran, so its attempts are not checked", id)
			} else {
				s.fail(KindOperation, "operation %s ran no attempt %d after attempt %d failed, within maxAttempts %d", id, i+1, i, n)
			}
			return
		}
		if err := s.w.FailAttempt(ctx, id); err != nil {
			s.fail(KindSetup, "fail attempt %d of operation %s: %v", i+1, id, err)
			return
		}
		if _, err := s.get(ctx, cl, id); err != nil {
			s.fail(KindResponse, "get operation %s: %v", id, err)
		}
	}
	if !s.awaitWork(ctx, id, false) {
		s.fail(KindBudget, "work of operation %s still runs after %d failed attempts, its input's maxAttempts", id, n)
		return
	}
	op = s.settle(ctx, cl, id)
	if op.GetState() == providerv1.OperationState_OPERATION_STATE_SUCCEEDED {
		s.fail(KindBudget, "operation %s succeeded after all %d attempts failed", id, n)
	}
	if op != nil && terminal(op.GetState()) {
		if _, err := s.cancel(ctx, cl, id); err != nil {
			s.fail(KindCancel, "a Cancel of %s operation %s failed: %v", op.GetState(), id, err)
		}
	}
}

// timeoutBound starts a scan whose deadline is beyond the input's timeout
// and checks that its work is bounded by the timeout, then cancels it.
func (s *scanSession) timeoutBound(ctx context.Context, cl *providerkit.Client) {
	deadline := time.Now().Add(2 * s.budget())
	op, err := s.start(ctx, cl, KindIdempotency, "a Start", s.startRequest("timeout", deadline))
	if err != nil {
		s.fail(KindResponse, "start: %v", err)
		return
	}
	started := time.Now()
	id := op.GetOperationId()
	s.bound(ctx, id, deadline, started)
	if _, err := s.cancel(ctx, cl, id); err != nil {
		s.fail(KindCancel, "cancel running operation %s: %v", id, err)
	}
	if err := s.w.Stop(ctx, id); err != nil {
		s.fail(KindSetup, "let the work of operation %s stop: %v", id, err)
	}
}

// requests checks that scan requests of another protocol revision,
// provider, contract or payload version, or without a key, deadline or
// operation ID are refused with their reason. id is a known operation,
// so a Get or Cancel is refused for its request, not its operation.
func (s *scanSession) requests(ctx context.Context, id string) {
	cl, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	if id == "" {
		id = "conformance-" + s.nonce + "-unknown-operation"
	}
	cases := []struct {
		what   string
		mutate func(*providerv1.StartRequest)
		want   providerv1.ErrorReason
	}{
		{"a start of protocol revision 1", func(q *providerv1.StartRequest) { q.Header.ProtocolVersion = 1 },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_PROTOCOL_VERSION},
		{"a start for another provider", func(q *providerv1.StartRequest) { q.Header.Provider.Name = otherName(q.Header.Provider.Name) },
			providerv1.ErrorReason_ERROR_REASON_PROVIDER_MISMATCH},
		{"a start for another contract version", func(q *providerv1.StartRequest) { q.Header.Provider.Version++ },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_CONTRACT_VERSION},
		{"a start of a payload version the provider does not write", func(q *providerv1.StartRequest) { q.PayloadVersion++ },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_PAYLOAD_VERSION},
		{"a start without a deadline", func(q *providerv1.StartRequest) { q.Deadline = nil },
			providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST},
		{"a start without a scan key", func(q *providerv1.StartRequest) { q.Key = nil },
			providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST},
	}
	for i, tc := range cases {
		q := s.startRequest(fmt.Sprintf("refused-request-%d", i), time.Now().Add(s.budget()/2))
		tc.mutate(q)
		cctx, done := s.call(ctx)
		_, err := cl.Start(cctx, q)
		done()
		s.refused(KindRequest, tc.what, err, tc.want)
	}
	other := s.expect.Header()
	other.Provider.Name = otherName(other.Provider.Name)
	old := s.expect.Header()
	old.ProtocolVersion = 1
	cctx, done := s.call(ctx)
	defer done()
	_, err = cl.Get(cctx, &providerv1.GetRequest{Header: other, OperationId: id})
	s.refused(KindRequest, "a get for another provider", err, providerv1.ErrorReason_ERROR_REASON_PROVIDER_MISMATCH)
	_, err = cl.Get(cctx, &providerv1.GetRequest{Header: s.expect.Header()})
	s.refused(KindRequest, "a get without an operation ID", err, providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST)
	_, err = cl.Cancel(cctx, &providerv1.CancelRequest{Header: old, OperationId: id})
	s.refused(KindRequest, "a cancel of protocol revision 1", err, providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_PROTOCOL_VERSION)
}
