package conformance

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Deliberate regressions of a scan provider. Like the reporting
// catalogue, each breaks a working provider in one way a real provider
// could ship: in its serving configuration, its kit handlers, or on the
// wire in front of the kit, as a provider outside the kit could.

type scanMutation struct {
	name     string
	kind     Kind
	serve    func(m *material, c *ServeConfig) error
	handlers func(c Scan, h providerkit.Handlers) providerkit.Handlers
	server   func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer
}

func (mu *scanMutation) apply(c Scan, m *material, cfg *ServeConfig) error {
	if mu.serve != nil {
		if err := mu.serve(m, cfg); err != nil {
			return err
		}
	}
	if mu.handlers != nil {
		cfg.Handlers = func(h providerkit.Handlers) providerkit.Handlers { return mu.handlers(c, h) }
	}
	if mu.server != nil {
		cfg.Server = mu.server
	}
	return nil
}

// ScanMutations names the scan catalogue's mutations with the Kind each
// must be reported as.
func ScanMutations() map[string]Kind {
	out := map[string]Kind{}
	for _, m := range scanMutations() {
		out[m.name] = m.kind
	}
	return out
}

// RunScanMutations requires c to pass unmutated, then breaks its provider
// once per mutation of the scan catalogue and requires the suite to
// report each break with the mutation's own Kind. c.Target must apply
// ServeConfig's Handlers and Server hooks, as KitScan does.
func RunScanMutations(t *testing.T, c Scan) {
	t.Helper()
	if errs := CheckScan(t.Context(), c); len(errs) > 0 {
		for _, err := range errs {
			t.Errorf("unmutated provider: %v", err)
		}
		return
	}
	for _, m := range scanMutations() {
		t.Run(m.name, func(t *testing.T) {
			errs := checkScan(t.Context(), c, &m)
			kinds := make([]Kind, 0, len(errs))
			for _, err := range errs {
				kinds = append(kinds, KindOf(err))
			}
			if !slices.Contains(kinds, m.kind) {
				t.Errorf("the suite missed mutation %s: want a %s violation, got %v", m.name, m.kind, errs)
				return
			}
			t.Logf("caught: %v", errs)
		})
	}
}

func scanMutations() []scanMutation {
	scanner := func(wrap func(c Scan, s providerkit.Scanner) providerkit.Scanner) func(Scan, providerkit.Handlers) providerkit.Handlers {
		return func(c Scan, h providerkit.Handlers) providerkit.Handlers {
			h.Scanner = wrap(c, h.Scanner)
			return h
		}
	}
	server := func(wrap func(providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer) func(providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
		return wrap
	}
	return []scanMutation{
		// Credentials.
		{name: "authorizes-an-unlisted-host", kind: KindCredential, serve: func(_ *material, c *ServeConfig) error {
			c.AuthorizedHosts = append(slices.Clone(c.AuthorizedHosts), IntruderName)
			return nil
		}},

		// Malformed requests and responses.
		{name: "ignores-the-start-header", kind: KindRequest, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &headerless{AssessmentProviderServer: s}
		})},
		{name: "answers-start-with-another-key", kind: KindResponse, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &startHook{AssessmentProviderServer: s, resp: func(r *providerv1.StartResponse) {
				r.Operation.Key.RunUid += "-other"
			}}
		})},

		// Scan input: each accepts, in front of the kit, a Start the kit
		// would refuse.
		{name: "canonicalizes-a-non-canonical-input", kind: KindInput, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &startHook{AssessmentProviderServer: s, req: func(q *providerv1.StartRequest) { rewriteMembers(q, nil) }}
		})},
		{name: "drops-unknown-input-members", kind: KindInput, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &startHook{AssessmentProviderServer: s, req: func(q *providerv1.StartRequest) {
				rewriteMembers(q, func(m map[string]json.RawMessage) {
					for k := range m {
						if !slices.Contains([]string{"checks", "cluster", "content", "limits", "provider", "subjects", "version"}, k) {
							delete(m, k)
						}
					}
				})
			}}
		})},
		{name: "ignores-the-input-contract", kind: KindInput, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &startHook{AssessmentProviderServer: s, req: func(q *providerv1.StartRequest) {
				rewriteMembers(q, func(m map[string]json.RawMessage) {
					p := q.GetHeader().GetProvider()
					m["provider"] = json.RawMessage(`{"name":` + strconv.Quote(p.GetName()) + `,"version":` + strconv.FormatUint(uint64(p.GetVersion()), 10) + `}`)
				})
			}}
		})},
		{name: "takes-the-scope-from-the-input", kind: KindInput, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &startHook{AssessmentProviderServer: s, req: func(q *providerv1.StartRequest) {
				if in, err := providerkit.ParseScanInput(q.GetInput(), 0); err == nil {
					q.Scope = in.Scope()
				}
			}}
		})},

		// Idempotency and conflicts.
		{name: "a-new-operation-per-retry", kind: KindIdempotency, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &retrying{Scanner: s, seen: map[string]int{}}
		})},
		{name: "a-second-scan-behind-one-operation", kind: KindIdempotency, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &retrying{Scanner: s, seen: map[string]int{}, shadow: true}
		})},
		{name: "accepts-a-conflicting-input", kind: KindConflict, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &unconflicted{Scanner: s, ids: map[string]string{}}
		})},

		// Operation states.
		{name: "invents-unknown-operations", kind: KindOperation, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &inventing{Scanner: s}
		})},
		{name: "succeeded-operation-reverts", kind: KindOperation, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &reverting{Scanner: s, succeeded: map[string]bool{}}
		})},

		// Cancellation.
		{name: "reports-canceled-before-the-work-is-gone", kind: KindCancel, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &cancelHook{Scanner: s, rewrite: func(op *providerv1.Operation) {
				if op.GetState() == providerv1.OperationState_OPERATION_STATE_CANCELING {
					op.State = providerv1.OperationState_OPERATION_STATE_CANCELED
				}
			}}
		})},
		{name: "refuses-a-repeated-cancel", kind: KindCancel, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &cancelHook{Scanner: s, once: map[string]bool{}}
		})},
		{name: "cancel-overwrites-a-terminal-operation", kind: KindCancel, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &cancelHook{Scanner: s, rewrite: func(op *providerv1.Operation) {
				switch op.GetState() {
				case providerv1.OperationState_OPERATION_STATE_SUCCEEDED, providerv1.OperationState_OPERATION_STATE_FAILED:
					op.State, op.Result = providerv1.OperationState_OPERATION_STATE_CANCELED, nil
				}
			}}
		})},

		// Deadline, timeout and attempts.
		{name: "ignores-the-start-deadline", kind: KindBudget, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &deadlineless{Scanner: s}
		})},
		{name: "ignores-the-input-timeout", kind: KindBudget, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &reinput{Scanner: s, rewrite: func(in *providerkit.ScanInput) { in.Limits.TimeoutSeconds = providerkit.MaxScanTimeoutSeconds },
				keys: map[string]reported{}}
		})},
		{name: "retries-beyond-the-attempt-bound", kind: KindBudget, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &reinput{Scanner: s, rewrite: func(in *providerkit.ScanInput) { in.Limits.MaxAttempts++ }, keys: map[string]reported{}}
		})},
		{name: "reports-more-attempts-than-frozen", kind: KindBudget, handlers: scanner(func(_ Scan, s providerkit.Scanner) providerkit.Scanner {
			return &operationHook{Scanner: s, rewrite: func(op *providerv1.Operation) { op.MaxAttempts++ }}
		})},

		// Results.
		{name: "scan-result-beyond-the-input", kind: KindScope, handlers: func(c Scan, h providerkit.Handlers) providerkit.Handlers {
			l := &leaking{scanner: h.Scanner, results: h.Results, outside: c.Outside[0], check: c.Input.Checks[0], own: map[string]stagedResult{}}
			h.Scanner, h.Results = l, l
			return h
		}},
		{name: "corrupts-a-scan-result-byte", kind: KindTransfer, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &corrupted{AssessmentProviderServer: s}
		})},
		{name: "acknowledges-a-scan-result-with-the-wrong-digest", kind: KindDuplicate, server: server(func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &lenientAck{AssessmentProviderServer: s}
		})},
	}
}

// startHook rewrites Start requests before, and responses after, the
// provider's own handling.
type startHook struct {
	providerv1.AssessmentProviderServer
	req  func(*providerv1.StartRequest)
	resp func(*providerv1.StartResponse)
}

func (h *startHook) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.StartResponse, error) {
	if h.req != nil {
		req = proto.CloneOf(req)
		h.req(req)
	}
	resp, err := h.AssessmentProviderServer.Start(ctx, req)
	if err != nil || h.resp == nil {
		return resp, err
	}
	resp = proto.CloneOf(resp)
	h.resp(resp)
	return resp, nil
}

// rewriteMembers re-serializes a Start's input after edit, sorted and
// without whitespace, and gives its key the new digest: a provider that
// normalizes what it is sent instead of refusing it.
func rewriteMembers(q *providerv1.StartRequest, edit func(map[string]json.RawMessage)) {
	m, err := members(q.GetInput())
	if err != nil {
		return
	}
	if edit != nil {
		edit(m)
	}
	b, err := encodeMembers(m)
	if err != nil {
		return
	}
	q.Input = b
	if q.GetKey() != nil {
		q.Key.InputDigest = providerkit.Digest(b)
	}
}

// Start makes headerless serve Start under the last header Describe
// received too.
func (h *headerless) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.StartResponse, error) {
	h.mu.Lock()
	header := proto.CloneOf(h.header)
	h.mu.Unlock()
	if header != nil {
		req = proto.CloneOf(req)
		req.Header = header
	}
	return h.AssessmentProviderServer.Start(ctx, req)
}

// logical is a key's logical scan: the key without its input digest.
func logical(k *providerv1.ScanKey) string {
	return k.GetRunUid() + "\x00" + k.GetRegistrationUid() + "\x00" + strconv.FormatInt(k.GetRegistrationRevision(), 10)
}

// retrying starts a scan of its own for every repeated Start of a key:
// returned as a new operation, or, with shadow, run behind the original.
type retrying struct {
	providerkit.Scanner
	shadow bool
	mu     sync.Mutex
	seen   map[string]int
}

func (r *retrying) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	r.mu.Lock()
	n := r.seen[logical(req.GetKey())]
	r.seen[logical(req.GetKey())]++
	r.mu.Unlock()
	if n == 0 {
		return r.Scanner.Start(ctx, req)
	}
	again := proto.CloneOf(req)
	again.Key.RunUid += "-retry-" + strconv.Itoa(n)
	op, err := r.Scanner.Start(ctx, again)
	if err != nil || r.shadow {
		return r.Scanner.Start(ctx, req)
	}
	op = proto.CloneOf(op)
	op.Key = proto.CloneOf(req.GetKey())
	return op, nil
}

// unconflicted answers a Start of a recorded key with another input with
// the recorded operation.
type unconflicted struct {
	providerkit.Scanner
	mu  sync.Mutex
	ids map[string]string
}

func (u *unconflicted) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	op, err := u.Scanner.Start(ctx, req)
	if err == nil {
		u.mu.Lock()
		u.ids[logical(req.GetKey())] = op.GetOperationId()
		u.mu.Unlock()
		return op, nil
	}
	u.mu.Lock()
	id, ok := u.ids[logical(req.GetKey())]
	u.mu.Unlock()
	if !ok || providerkit.ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT {
		return nil, err
	}
	op, err = u.Scanner.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	op = proto.CloneOf(op)
	op.Key = proto.CloneOf(req.GetKey())
	return op, nil
}

// inventing answers a Get or Cancel of an operation it does not know with
// a pending one.
type inventing struct {
	providerkit.Scanner
}

func (i *inventing) invent(id string, op *providerv1.Operation, err error) (*providerv1.Operation, error) {
	if providerkit.ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND {
		return op, err
	}
	return &providerv1.Operation{OperationId: id, State: providerv1.OperationState_OPERATION_STATE_PENDING, Attempt: 1, MaxAttempts: 1,
		Key: &providerv1.ScanKey{RunUid: "invented", RegistrationUid: "invented", RegistrationRevision: 1,
			InputDigest: providerkit.Digest([]byte("invented"))}}, nil
}

func (i *inventing) Get(ctx context.Context, id string) (*providerv1.Operation, error) {
	op, err := i.Scanner.Get(ctx, id)
	return i.invent(id, op, err)
}

func (i *inventing) Cancel(ctx context.Context, id string) (*providerv1.Operation, error) {
	op, err := i.Scanner.Cancel(ctx, id)
	return i.invent(id, op, err)
}

// reverting reports a succeeded operation as running again on every Get
// after the first that saw it succeed.
type reverting struct {
	providerkit.Scanner
	mu        sync.Mutex
	succeeded map[string]bool
}

func (r *reverting) Get(ctx context.Context, id string) (*providerv1.Operation, error) {
	op, err := r.Scanner.Get(ctx, id)
	if err != nil || op.GetState() != providerv1.OperationState_OPERATION_STATE_SUCCEEDED {
		return op, err
	}
	r.mu.Lock()
	seen := r.succeeded[id]
	r.succeeded[id] = true
	r.mu.Unlock()
	if !seen {
		return op, nil
	}
	op = proto.CloneOf(op)
	op.State, op.Result = providerv1.OperationState_OPERATION_STATE_RUNNING, nil
	return op, nil
}

// cancelHook rewrites what Cancel returns, or, with once, refuses a
// repeated Cancel of an operation.
type cancelHook struct {
	providerkit.Scanner
	rewrite func(*providerv1.Operation)
	mu      sync.Mutex
	once    map[string]bool
}

func (c *cancelHook) Cancel(ctx context.Context, id string) (*providerv1.Operation, error) {
	if c.once != nil {
		c.mu.Lock()
		seen := c.once[id]
		c.once[id] = true
		c.mu.Unlock()
		if seen {
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "operation %s is already being canceled", id)
		}
	}
	op, err := c.Scanner.Cancel(ctx, id)
	if err != nil || c.rewrite == nil {
		return op, err
	}
	op = proto.CloneOf(op)
	c.rewrite(op)
	return op, nil
}

// operationHook rewrites every operation it returns.
type operationHook struct {
	providerkit.Scanner
	rewrite func(*providerv1.Operation)
}

func (o *operationHook) fix(op *providerv1.Operation, err error) (*providerv1.Operation, error) {
	if err != nil {
		return op, err
	}
	op = proto.CloneOf(op)
	o.rewrite(op)
	return op, nil
}

func (o *operationHook) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	return o.fix(o.Scanner.Start(ctx, req))
}

func (o *operationHook) Get(ctx context.Context, id string) (*providerv1.Operation, error) {
	return o.fix(o.Scanner.Get(ctx, id))
}

func (o *operationHook) Cancel(ctx context.Context, id string) (*providerv1.Operation, error) {
	return o.fix(o.Scanner.Cancel(ctx, id))
}

// deadlineless runs every scan under a deadline of its own, a day after
// the one the host froze.
type deadlineless struct {
	providerkit.Scanner
}

func (d *deadlineless) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	req = proto.CloneOf(req)
	req.Deadline = timestamppb.New(req.GetDeadline().AsTime().Add(24 * time.Hour))
	return d.Scanner.Start(ctx, req)
}

// reported is what reinput reports for an operation: the host's key and
// attempt bound.
type reported struct {
	key    *providerv1.ScanKey
	frozen uint32
}

// reinput runs every scan under limits of its own, rewritten from the
// input, and reports the host's key and attempt bound: a provider that
// applies other limits than the frozen ones and hides it.
type reinput struct {
	providerkit.Scanner
	rewrite func(*providerkit.ScanInput)
	mu      sync.Mutex
	keys    map[string]reported
}

func (r *reinput) report(op *providerv1.Operation, err error) (*providerv1.Operation, error) {
	if err != nil {
		return op, err
	}
	r.mu.Lock()
	rep, ok := r.keys[op.GetOperationId()]
	r.mu.Unlock()
	if !ok {
		return op, nil
	}
	op = proto.CloneOf(op)
	op.Key = proto.CloneOf(rep.key)
	op.MaxAttempts = min(op.GetMaxAttempts(), rep.frozen)
	op.Attempt = min(op.GetAttempt(), op.GetMaxAttempts())
	return op, nil
}

func (r *reinput) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	in, err := providerkit.ParseScanInput(req.GetInput(), 0)
	if err != nil {
		return r.Scanner.Start(ctx, req)
	}
	frozen := in.Limits.MaxAttempts
	r.rewrite(in)
	b, err := in.Marshal()
	if err != nil {
		return r.Scanner.Start(ctx, req)
	}
	own := proto.CloneOf(req)
	own.Input, own.Key.InputDigest = b, providerkit.Digest(b)
	op, err := r.Scanner.Start(ctx, own)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.keys[op.GetOperationId()] = reported{key: proto.CloneOf(req.GetKey()), frozen: frozen}
	r.mu.Unlock()
	return r.report(op, nil)
}

func (r *reinput) Get(ctx context.Context, id string) (*providerv1.Operation, error) {
	return r.report(r.Scanner.Get(ctx, id))
}

func (r *reinput) Cancel(ctx context.Context, id string) (*providerv1.Operation, error) {
	return r.report(r.Scanner.Cancel(ctx, id))
}

// leaking adds evidence of an outside subject to every scan result, as a
// scan that reads its whole source rather than the frozen input would.
type leaking struct {
	scanner providerkit.Scanner
	results providerkit.Results
	outside *providerv1.InventorySubject
	check   string

	mu  sync.Mutex
	own map[string]stagedResult
}

func (l *leaking) restage(ctx context.Context, op *providerv1.Operation, err error) (*providerv1.Operation, error) {
	if err != nil || op.GetResult() == nil {
		return op, err
	}
	id := op.GetResult().GetResultId()
	l.mu.Lock()
	s, ok := l.own[id]
	l.mu.Unlock()
	if !ok {
		ref, data, err := l.results.Result(ctx, id)
		if err != nil {
			return nil, err
		}
		res := &providerv1.CollectionResult{}
		if err := protojson.Unmarshal(data, res); err != nil {
			return nil, err
		}
		observed := timestamppb.Now()
		if len(res.GetEvidence()) > 0 {
			observed = res.GetEvidence()[0].GetObserved()
		}
		details, err := structpb.NewStruct(map[string]any{"name": l.outside.GetName()})
		if err != nil {
			return nil, err
		}
		res.Evidence = append(res.Evidence, &providerv1.Evidence{Id: "conformance-leak", Observed: observed, Details: details,
			Attributions: []*providerv1.Attribution{{Subject: l.outside.GetUid(), Check: l.check}}})
		out, err := protojson.Marshal(res)
		if err != nil {
			return nil, err
		}
		ref = proto.CloneOf(ref)
		ref.SizeBytes, ref.Sha256 = uint64(len(out)), providerkit.Digest(out)
		s = stagedResult{ref: ref, data: out}
		l.mu.Lock()
		l.own[id] = s
		l.mu.Unlock()
	}
	op = proto.CloneOf(op)
	op.Result.SizeBytes, op.Result.Sha256 = s.ref.GetSizeBytes(), s.ref.GetSha256()
	return op, nil
}

func (l *leaking) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	op, err := l.scanner.Start(ctx, req)
	return l.restage(ctx, op, err)
}

func (l *leaking) Get(ctx context.Context, id string) (*providerv1.Operation, error) {
	op, err := l.scanner.Get(ctx, id)
	return l.restage(ctx, op, err)
}

func (l *leaking) Cancel(ctx context.Context, id string) (*providerv1.Operation, error) {
	op, err := l.scanner.Cancel(ctx, id)
	return l.restage(ctx, op, err)
}

func (l *leaking) Result(ctx context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	l.mu.Lock()
	s, ok := l.own[id]
	l.mu.Unlock()
	if ok {
		return s.ref, s.data, nil
	}
	return l.results.Result(ctx, id)
}

func (l *leaking) Release(ctx context.Context, id string) error {
	return l.results.Release(ctx, id)
}
