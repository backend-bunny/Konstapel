package conformance

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Deliberate regressions. Each mutation breaks a working provider in one
// way a real provider could ship: in its serving configuration, its kit
// handlers or on the wire, as a provider outside the kit could. Wire
// mutations sit behind the kit's transport, so they model a provider's
// own protocol handling rather than a broken TLS stack.

type mutation struct {
	name     string
	kind     Kind
	serve    func(m *material, c *ServeConfig) error
	handlers func(r Reporting, h providerkit.Handlers) providerkit.Handlers
	server   func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer
}

func (mu *mutation) apply(r Reporting, m *material, c *ServeConfig) error {
	if mu.serve != nil {
		if err := mu.serve(m, c); err != nil {
			return err
		}
	}
	if mu.handlers != nil {
		c.Handlers = func(h providerkit.Handlers) providerkit.Handlers { return mu.handlers(r, h) }
	}
	if mu.server != nil {
		c.Server = mu.server
	}
	return nil
}

// Mutations names the catalogue's mutations with the Kind each must be
// reported as.
func Mutations() map[string]Kind {
	out := map[string]Kind{}
	for _, m := range mutations() {
		out[m.name] = m.kind
	}
	return out
}

// RunMutations requires r to pass unmutated, then breaks its provider once
// per mutation of the catalogue and requires the suite to report each
// break with the mutation's own Kind. r.Target must apply ServeConfig's
// Handlers and Server hooks, as Kit does.
func RunMutations(t *testing.T, r Reporting) {
	t.Helper()
	if errs := Check(t.Context(), r); len(errs) > 0 {
		for _, err := range errs {
			t.Errorf("unmutated provider: %v", err)
		}
		return
	}
	for _, m := range mutations() {
		t.Run(m.name, func(t *testing.T) {
			errs := check(t.Context(), r, &m)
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

func mutations() []mutation {
	return []mutation{
		// Credentials.
		{name: "authorizes-an-unlisted-host", kind: KindCredential, serve: func(_ *material, c *ServeConfig) error {
			c.AuthorizedHosts = append(slices.Clone(c.AuthorizedHosts), IntruderName)
			return nil
		}},
		{name: "trusts-a-foreign-ca", kind: KindCredential, serve: func(m *material, c *ServeConfig) error {
			trust, err := os.ReadFile(c.TLS.Trust)
			if err != nil {
				return err
			}
			path := filepath.Join(m.dir, "server-trust-with-foreign-ca.crt")
			if err := os.WriteFile(path, append(trust, m.foreign...), 0o600); err != nil {
				return err
			}
			c.TLS.Trust = path
			return nil
		}},

		// Malformed requests.
		{name: "ignores-the-request-header", kind: KindRequest, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &headerless{AssessmentProviderServer: s}
		}},
		{name: "drops-subjects-outside-the-scope", kind: KindRequest, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &sanitizing{AssessmentProviderServer: s}
		}},

		// Malformed responses.
		{name: "misnames-the-result-provider", kind: KindResponse, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &misnamed{AssessmentProviderServer: s}
		}},
		{name: "miscounts-observations", kind: KindResponse, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &evaluateHook{AssessmentProviderServer: s, send: func(m *providerv1.EvaluateResponse) *providerv1.EvaluateResponse {
				if sum := m.GetSummary(); sum != nil {
					sum = proto.CloneOf(sum)
					sum.ObservationCount++
					return &providerv1.EvaluateResponse{Part: &providerv1.EvaluateResponse_Summary{Summary: sum}}
				}
				return m
			}}
		}},

		// Negative scope.
		{name: "collects-beyond-the-inventory", kind: KindScope, handlers: func(r Reporting, h providerkit.Handlers) providerkit.Handlers {
			h.Collector = &widened{Collector: h.Collector, outside: r.Outside}
			return h
		}},
		{name: "attributes-an-unexpected-check", kind: KindScope, handlers: func(_ Reporting, h providerkit.Handlers) providerkit.Handlers {
			return restage(h, func(_ int, res *providerv1.CollectionResult) bool {
				if len(res.GetEvidence()) == 0 {
					return false
				}
				e := res.GetEvidence()[0]
				e.Attributions = append(e.Attributions, &providerv1.Attribution{Subject: e.GetAttributions()[0].GetSubject(), Check: "conformance-unexpected-check"})
				return true
			})
		}},

		// Bounded transfer.
		{name: "sends-an-oversized-chunk", kind: KindTransfer, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &merged{AssessmentProviderServer: s}
		}},
		{name: "corrupts-a-result-byte", kind: KindTransfer, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &corrupted{AssessmentProviderServer: s}
		}},
		{name: "ignores-the-read-offset", kind: KindTransfer, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &offsetless{AssessmentProviderServer: s}
		}},
		{name: "accepts-an-offset-past-the-result", kind: KindTransfer, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &pastEnd{AssessmentProviderServer: s}
		}},
		{name: "accepts-an-oversized-payload-chunk", kind: KindTransfer, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &evaluateHook{AssessmentProviderServer: s, splitChunks: true}
		}},

		// Duplicate operations.
		{name: "repeated-collect-differs", kind: KindDuplicate, handlers: func(_ Reporting, h providerkit.Handlers) providerkit.Handlers {
			return restage(h, func(n int, res *providerv1.CollectionResult) bool {
				if n < 2 || len(res.GetEvidence()) == 0 {
					return false
				}
				res.Evidence = res.GetEvidence()[:len(res.GetEvidence())-1]
				return true
			})
		}},
		{name: "acknowledges-the-wrong-digest", kind: KindDuplicate, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &lenientAck{AssessmentProviderServer: s}
		}},
		{name: "refuses-a-repeated-acknowledgement", kind: KindDuplicate, server: func(s providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer {
			return &onceAck{AssessmentProviderServer: s, seen: map[string]bool{}}
		}},
		{name: "acknowledgement-releases-every-result", kind: KindDuplicate, handlers: func(_ Reporting, h providerkit.Handlers) providerkit.Handlers {
			r := &releaseAll{collector: h.Collector, results: h.Results}
			h.Collector, h.Results = r, r
			return h
		}},

		// Deterministic evaluation.
		{name: "evaluation-flaps", kind: KindDeterminism, handlers: func(_ Reporting, h providerkit.Handlers) providerkit.Handlers {
			h.Evaluator = &flapping{inner: h.Evaluator}
			return h
		}},
	}
}

// refusal is a protocol error status as a provider returns it.
func refusal(r providerv1.ErrorReason, msg string) error {
	st, err := status.New(providerkit.Code(r), msg).WithDetails(protoadapt.MessageV1Of(&providerv1.ErrorDetail{Reason: r}))
	if err != nil {
		return err
	}
	return st.Err()
}

// headerless serves Collect under the last header Describe received,
// whatever the request's header says.
type headerless struct {
	providerv1.AssessmentProviderServer
	mu     sync.Mutex
	header *providerv1.RequestHeader
}

func (h *headerless) Describe(ctx context.Context, req *providerv1.DescribeRequest) (*providerv1.DescribeResponse, error) {
	resp, err := h.AssessmentProviderServer.Describe(ctx, req)
	if err == nil {
		h.mu.Lock()
		h.header = proto.CloneOf(req.GetHeader())
		h.mu.Unlock()
	}
	return resp, err
}

func (h *headerless) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.CollectResponse, error) {
	h.mu.Lock()
	header := proto.CloneOf(h.header)
	h.mu.Unlock()
	if header != nil {
		req = proto.CloneOf(req)
		req.Header = header
	}
	return h.AssessmentProviderServer.Collect(ctx, req)
}

// sanitizing drops inventory subjects outside the scope instead of
// refusing the request.
type sanitizing struct {
	providerv1.AssessmentProviderServer
}

func (s *sanitizing) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.CollectResponse, error) {
	req = proto.CloneOf(req)
	in := map[string]bool{}
	for _, ns := range req.GetScope().GetNamespaces() {
		in[ns.GetUid()] = true
	}
	if inv := req.GetInventory(); inv != nil {
		inv.Subjects = slices.DeleteFunc(inv.Subjects, func(s *providerv1.InventorySubject) bool { return !in[s.GetNamespaceUid()] })
	}
	return s.AssessmentProviderServer.Collect(ctx, req)
}

// misnamed returns result references naming another provider.
type misnamed struct {
	providerv1.AssessmentProviderServer
}

func (m *misnamed) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.CollectResponse, error) {
	resp, err := m.AssessmentProviderServer.Collect(ctx, req)
	if err != nil {
		return nil, err
	}
	resp = proto.CloneOf(resp)
	resp.Result.Provider.Name += "-other"
	return resp, nil
}

// readStream rewrites the chunks a ReadResult sends.
type readStream struct {
	grpc.ServerStreamingServer[providerv1.ReadResultResponse]
	send func(*providerv1.ReadResultResponse) error
}

func (r *readStream) Send(m *providerv1.ReadResultResponse) error { return r.send(m) }

// merged sends a result as one chunk, however long.
type merged struct {
	providerv1.AssessmentProviderServer
}

func (m *merged) ReadResult(req *providerv1.ReadResultRequest, stream grpc.ServerStreamingServer[providerv1.ReadResultResponse]) error {
	var all *providerv1.ReadResultResponse
	err := m.AssessmentProviderServer.ReadResult(req, &readStream{ServerStreamingServer: stream, send: func(c *providerv1.ReadResultResponse) error {
		if all == nil {
			all = &providerv1.ReadResultResponse{Offset: c.GetOffset()}
		}
		all.Data = append(all.Data, c.GetData()...)
		return nil
	}})
	if err != nil || all == nil {
		return err
	}
	return stream.Send(all)
}

// corrupted flips one bit of every result it sends.
type corrupted struct {
	providerv1.AssessmentProviderServer
}

func (c *corrupted) ReadResult(req *providerv1.ReadResultRequest, stream grpc.ServerStreamingServer[providerv1.ReadResultResponse]) error {
	first := true
	return c.AssessmentProviderServer.ReadResult(req, &readStream{ServerStreamingServer: stream, send: func(m *providerv1.ReadResultResponse) error {
		if first {
			first = false
			m = proto.CloneOf(m)
			m.Data[len(m.Data)-1] ^= 0x01
		}
		return stream.Send(m)
	}})
}

// offsetless always reads from the start.
type offsetless struct {
	providerv1.AssessmentProviderServer
}

func (o *offsetless) ReadResult(req *providerv1.ReadResultRequest, stream grpc.ServerStreamingServer[providerv1.ReadResultResponse]) error {
	req = proto.CloneOf(req)
	req.Offset = 0
	return o.AssessmentProviderServer.ReadResult(req, stream)
}

// pastEnd answers a read at a refused offset with an empty result.
type pastEnd struct {
	providerv1.AssessmentProviderServer
}

func (p *pastEnd) ReadResult(req *providerv1.ReadResultRequest, stream grpc.ServerStreamingServer[providerv1.ReadResultResponse]) error {
	err := p.AssessmentProviderServer.ReadResult(req, stream)
	if err != nil && req.GetOffset() > 0 && reason(err) == providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
		return nil
	}
	return err
}

// evaluateStream rewrites what an Evaluate receives and sends.
type evaluateStream struct {
	grpc.BidiStreamingServer[providerv1.EvaluateRequest, providerv1.EvaluateResponse]
	hook    *evaluateHook
	pending []*providerv1.EvaluateRequest
}

func (e *evaluateStream) Recv() (*providerv1.EvaluateRequest, error) {
	if len(e.pending) > 0 {
		m := e.pending[0]
		e.pending = e.pending[1:]
		return m, nil
	}
	m, err := e.BidiStreamingServer.Recv()
	if err != nil || !e.hook.splitChunks {
		return m, err
	}
	// Split every chunk in two, so no chunk the provider sees is over
	// its bound.
	if c := m.GetPayloadChunk(); len(c) > 1 {
		h := len(c) / 2
		e.pending = append(e.pending, &providerv1.EvaluateRequest{Part: &providerv1.EvaluateRequest_PayloadChunk{PayloadChunk: c[h:]}})
		return &providerv1.EvaluateRequest{Part: &providerv1.EvaluateRequest_PayloadChunk{PayloadChunk: c[:h]}}, nil
	}
	return m, nil
}

func (e *evaluateStream) Send(m *providerv1.EvaluateResponse) error {
	if e.hook.send != nil {
		m = e.hook.send(m)
	}
	return e.BidiStreamingServer.Send(m)
}

type evaluateHook struct {
	providerv1.AssessmentProviderServer
	send        func(*providerv1.EvaluateResponse) *providerv1.EvaluateResponse
	splitChunks bool
}

func (e *evaluateHook) Evaluate(stream grpc.BidiStreamingServer[providerv1.EvaluateRequest, providerv1.EvaluateResponse]) error {
	return e.AssessmentProviderServer.Evaluate(&evaluateStream{BidiStreamingServer: stream, hook: e})
}

// lenientAck accepts an acknowledgement whose digest does not match,
// without releasing anything.
type lenientAck struct {
	providerv1.AssessmentProviderServer
}

func (l *lenientAck) Acknowledge(ctx context.Context, req *providerv1.AcknowledgeRequest) (*providerv1.AcknowledgeResponse, error) {
	resp, err := l.AssessmentProviderServer.Acknowledge(ctx, req)
	if reason(err) == providerv1.ErrorReason_ERROR_REASON_DIGEST_MISMATCH {
		return &providerv1.AcknowledgeResponse{}, nil
	}
	return resp, err
}

// onceAck refuses a second acknowledgement of a result.
type onceAck struct {
	providerv1.AssessmentProviderServer
	mu   sync.Mutex
	seen map[string]bool
}

func (o *onceAck) Acknowledge(ctx context.Context, req *providerv1.AcknowledgeRequest) (*providerv1.AcknowledgeResponse, error) {
	o.mu.Lock()
	seen := o.seen[req.GetResultId()]
	o.mu.Unlock()
	if seen {
		return nil, refusal(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "result already acknowledged")
	}
	resp, err := o.AssessmentProviderServer.Acknowledge(ctx, req)
	if err == nil {
		o.mu.Lock()
		o.seen[req.GetResultId()] = true
		o.mu.Unlock()
	}
	return resp, err
}

// widened collects the outside subjects along with the inventory, as a
// provider that ignores the inventory and reads its whole source would.
type widened struct {
	providerkit.Collector
	outside []*providerv1.InventorySubject
}

func (w *widened) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.ResultReference, error) {
	req = proto.CloneOf(req)
	for _, o := range w.outside {
		s := proto.CloneOf(o)
		if s.GetResource() == "" {
			s.Resource = providerkit.NamespaceResource
		}
		if s.GetNamespaceUid() == "" {
			s.NamespaceUid = s.GetUid()
		}
		if s.GetRevision() == "" {
			s.Revision = "conformance"
		}
		if len(s.GetChecks()) == 0 {
			s.Checks = req.GetInventory().GetSubjects()[0].GetChecks()
		}
		req.Inventory.Subjects = append(req.Inventory.Subjects, s)
	}
	return w.Collector.Collect(ctx, req)
}

type stagedResult struct {
	ref  *providerv1.ResultReference
	data []byte
}

// restaged rewrites the collection of the n-th Collect and stages the
// rewritten bytes under the same result id.
type restaged struct {
	collector providerkit.Collector
	results   providerkit.Results
	rewrite   func(n int, res *providerv1.CollectionResult) bool

	mu  sync.Mutex
	n   int
	own map[string]stagedResult
}

func restage(h providerkit.Handlers, rewrite func(int, *providerv1.CollectionResult) bool) providerkit.Handlers {
	r := &restaged{collector: h.Collector, results: h.Results, rewrite: rewrite, own: map[string]stagedResult{}}
	h.Collector, h.Results = r, r
	return h
}

func (r *restaged) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.ResultReference, error) {
	ref, err := r.collector.Collect(ctx, req)
	if err != nil {
		return nil, err
	}
	_, data, err := r.results.Result(ctx, ref.GetResultId())
	if err != nil {
		return nil, err
	}
	res := &providerv1.CollectionResult{}
	if err := protojson.Unmarshal(data, res); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	if !r.rewrite(r.n, res) {
		return ref, nil
	}
	out, err := protojson.Marshal(res)
	if err != nil {
		return nil, err
	}
	ref = proto.CloneOf(ref)
	ref.SizeBytes, ref.Sha256 = uint64(len(out)), providerkit.Digest(out)
	r.own[ref.GetResultId()] = stagedResult{ref: ref, data: out}
	return ref, nil
}

func (r *restaged) Result(ctx context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	r.mu.Lock()
	s, ok := r.own[id]
	r.mu.Unlock()
	if ok {
		return s.ref, s.data, nil
	}
	return r.results.Result(ctx, id)
}

func (r *restaged) Release(ctx context.Context, id string) error {
	r.mu.Lock()
	delete(r.own, id)
	r.mu.Unlock()
	return r.results.Release(ctx, id)
}

// releaseAll releases every staged result when one is acknowledged.
type releaseAll struct {
	collector providerkit.Collector
	results   providerkit.Results
	mu        sync.Mutex
	ids       []string
}

func (r *releaseAll) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.ResultReference, error) {
	ref, err := r.collector.Collect(ctx, req)
	if err == nil {
		r.mu.Lock()
		r.ids = append(r.ids, ref.GetResultId())
		r.mu.Unlock()
	}
	return ref, err
}

func (r *releaseAll) Result(ctx context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	return r.results.Result(ctx, id)
}

func (r *releaseAll) Release(ctx context.Context, id string) error {
	r.mu.Lock()
	ids := slices.Clone(r.ids)
	r.mu.Unlock()
	for _, other := range ids {
		if other != id {
			_ = r.results.Release(ctx, other)
		}
	}
	return r.results.Release(ctx, id)
}

// flapping changes one attributable outcome on every second evaluation.
type flapping struct {
	inner providerkit.Evaluator
	mu    sync.Mutex
	n     int
}

func (f *flapping) Evaluate(ctx context.Context, start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
	ev, err := f.inner.Evaluate(ctx, start, payload)
	if err != nil || ev == nil {
		return ev, err
	}
	f.mu.Lock()
	f.n++
	n := f.n
	f.mu.Unlock()
	if n%2 == 1 {
		return ev, nil
	}
	out := &providerkit.Evaluation{StaleScopes: ev.StaleScopes}
	flipped := false
	for _, o := range ev.Observations {
		o = proto.CloneOf(o)
		if !flipped && o.GetState() == providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE {
			flipped = true
			o.Raw = "flapped"
			if o.GetOutcome() == providerv1.Outcome_OUTCOME_PASS {
				o.Outcome = providerv1.Outcome_OUTCOME_FAIL
			} else {
				o.Outcome = providerv1.Outcome_OUTCOME_PASS
			}
		}
		out.Observations = append(out.Observations, o)
	}
	return out, nil
}
