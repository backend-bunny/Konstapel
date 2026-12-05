package conformance

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// DefaultTimeout is each call's deadline when Reporting.Timeout is zero.
const DefaultTimeout = 30 * time.Second

// Reporting is one conformance case of a remote reporting provider: the
// registration the host expects, how to serve the provider, and the frozen
// inputs of one assessment. The provider's source must hold evidence for
// at least one inventory subject and must not change during a run.
type Reporting struct {
	// Expect is the registration's compatibility. It must allow
	// CAPABILITY_COLLECT and CAPABILITY_EVALUATE, which the Target serves
	// on one endpoint.
	Expect providerkit.Compatibility
	// Target serves the provider.
	Target Target
	// Scope and Inventory are the host-frozen inputs of the collection;
	// the inventory must be valid for the scope (providerkit.CheckInventory).
	Scope     *providerv1.Scope
	Inventory *providerv1.Inventory
	// Outside are subjects the provider's source holds that the inventory
	// omits. At least one is required. The collection must not attribute
	// anything to them nor mention their UID or name, so both must be
	// distinctive: neither may occur in the scope, inventory or checks.
	// A mutation adds them to the inventory, so give each the resource,
	// namespace UID and checks it would have there (a namespace subject
	// of its own UID when unset).
	Outside []*providerv1.InventorySubject
	// Checks and Content are the evaluation's check definitions and
	// content references; At is its explicit evaluation time.
	Checks  []*providerv1.CheckDefinition
	Content []*providerv1.ContentReference
	At      time.Time
	// Timeout is each call's deadline (DefaultTimeout when zero).
	Timeout time.Duration
}

func (r Reporting) validate() error {
	switch {
	case r.Target == nil:
		return errors.New("the case has no Target")
	case !slices.Contains(r.Expect.Capabilities, providerv1.Capability_CAPABILITY_COLLECT) ||
		!slices.Contains(r.Expect.Capabilities, providerv1.Capability_CAPABILITY_EVALUATE):
		return errors.New("the case's Expect must allow CAPABILITY_COLLECT and CAPABILITY_EVALUATE")
	case len(r.Outside) == 0:
		return errors.New("the case needs at least one subject Outside the inventory, or negative scope passes vacuously")
	case len(r.Checks) == 0:
		return errors.New("the case has no check definitions")
	case r.At.IsZero():
		return errors.New("the case needs an explicit evaluation time At")
	case r.Timeout < 0:
		return errors.New("the case's Timeout is negative")
	}
	if err := r.Expect.Validate(); err != nil {
		return err
	}
	if err := providerkit.CheckInventory(r.Inventory, r.Scope, math.MaxUint32); err != nil {
		return fmt.Errorf("the case inventory: %w", err)
	}
	var known []byte
	for _, m := range []proto.Message{r.Scope, r.Inventory} {
		b, err := protojson.Marshal(m)
		if err != nil {
			return err
		}
		known = append(known, b...)
	}
	for _, c := range r.Checks {
		b, err := protojson.Marshal(c)
		if err != nil {
			return err
		}
		known = append(known, b...)
	}
	for i, o := range r.Outside {
		for _, v := range []string{o.GetUid(), o.GetName()} {
			if v == "" || bytes.Contains(known, []byte(v)) {
				return fmt.Errorf("outside subject %d needs a uid and a name that occur nowhere in the scope, inventory or checks", i)
			}
		}
	}
	return nil
}

// Run runs the suite for r and reports each violation as a test error.
func Run(t *testing.T, r Reporting) {
	t.Helper()
	for _, err := range Check(t.Context(), r) {
		t.Error(err)
	}
}

// Check runs the suite for r and returns its violations, each a
// *Violation.
func Check(ctx context.Context, r Reporting) []error {
	return check(ctx, r, nil)
}

func check(ctx context.Context, r Reporting, mut *mutation) []error {
	if err := r.validate(); err != nil {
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
		if err := mut.apply(r, m, &cfg); err != nil {
			return []error{violation(KindSetup, "apply mutation %s: %v", mut.name, err)}
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	addr, err := r.Target(ctx, cfg)
	if err != nil {
		return []error{violation(KindSetup, "serve the provider: %v", err)}
	}
	s := newSession(r.Expect, m, addr, r.Timeout)
	s.r = r
	defer s.close()
	s.credentials(ctx)
	c, err := s.host()
	if err != nil {
		s.fail(KindSetup, "dial the provider: %v", err)
		return s.errs
	}
	cctx, done := s.call(ctx)
	_, err = c.Describe(cctx)
	done()
	if err != nil {
		s.fail(KindSetup, "describe as the authorized host: %v", err)
		return s.errs
	}
	s.requests(ctx)
	if payload := s.collection(ctx, c); payload != nil {
		s.evaluation(ctx, c, payload)
	}
	return s.errs
}

// session is one run against one served provider.
type session struct {
	expect  providerkit.Compatibility
	r       Reporting
	m       *material
	addr    string
	timeout time.Duration
	conns   []*grpc.ClientConn
	errs    []error
}

func newSession(expect providerkit.Compatibility, m *material, addr string, timeout time.Duration) *session {
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	return &session{expect: expect, m: m, addr: addr, timeout: timeout}
}

func (s *session) fail(k Kind, format string, args ...any) {
	s.errs = append(s.errs, violation(k, format, args...))
}

// refused records a violation unless err refuses with want.
func (s *session) refused(k Kind, what string, err error, want providerv1.ErrorReason) {
	switch got := reason(err); {
	case err == nil:
		s.fail(k, "%s was accepted; want %s", what, want)
	case got != want:
		s.fail(k, "%s was refused with %s, want %s: %v", what, got, want, err)
	}
}

func (s *session) call(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.timeout)
}

func (s *session) close() {
	for _, c := range s.conns {
		_ = c.Close()
	}
}

// host is a fresh kit Client of the authorized host.
func (s *session) host() (*providerkit.Client, error) {
	mtls, err := providerkit.NewClientTLS(s.m.host, ServerName)
	if err != nil {
		return nil, err
	}
	opts, err := providerkit.DialOptions(mtls, providerkit.TransportLimits{})
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient("passthrough:///"+s.addr, opts...)
	if err != nil {
		return nil, err
	}
	s.conns = append(s.conns, conn)
	return providerkit.NewClient(conn, s.expect, nil)
}

// raw is a plain protocol client presenting cert (none when nil): it
// sends whatever it is given, without the kit's checks.
func (s *session) raw(cert *tls.Certificate) (providerv1.AssessmentProviderClient, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: s.m.roots, ServerName: ServerName}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	conn, err := grpc.NewClient("passthrough:///"+s.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return nil, err
	}
	s.conns = append(s.conns, conn)
	return providerv1.NewAssessmentProviderClient(conn), nil
}

// credentials checks that only the authorized host, certified by the
// trusted CA, is admitted.
func (s *session) credentials(ctx context.Context) {
	cases := []struct {
		who   string
		cert  *tls.Certificate
		admit bool
	}{
		{"the authorized host", &s.m.hostCert, true},
		{"a client without a certificate", nil, false},
		{"a client certified by a foreign CA under the authorized host name", &s.m.impostor, false},
		{"a trusted client whose name " + IntruderName + " is not authorized", &s.m.intruder, false},
	}
	for _, c := range cases {
		cl, err := s.raw(c.cert)
		if err != nil {
			s.fail(KindSetup, "dial as %s: %v", c.who, err)
			continue
		}
		cctx, done := s.call(ctx)
		_, err = cl.Describe(cctx, &providerv1.DescribeRequest{Header: s.expect.Header()})
		done()
		switch {
		case c.admit && err != nil:
			s.fail(KindCredential, "%s was refused: %v", c.who, err)
		case !c.admit && err == nil:
			s.fail(KindCredential, "%s was admitted", c.who)
		}
	}
}

// collectRequest is a well-formed Collect request.
func (s *session) collectRequest() *providerv1.CollectRequest {
	return &providerv1.CollectRequest{Header: s.r.Expect.Header(), Scope: proto.CloneOf(s.r.Scope),
		Inventory: proto.CloneOf(s.r.Inventory), PayloadVersion: s.r.Expect.PayloadVersion,
		Deadline: timestamppb.New(time.Now().Add(s.timeout))}
}

// evaluateStart is a well-formed evaluation start for payload.
func (s *session) evaluateStart(payload []byte) *providerv1.EvaluateStart {
	return &providerv1.EvaluateStart{Header: s.r.Expect.Header(), EvaluatorVersion: s.r.Expect.EvaluatorVersion,
		PayloadVersion: s.r.Expect.PayloadVersion, PayloadSizeBytes: uint64(len(payload)), PayloadSha256: providerkit.Digest(payload),
		EvaluationTime: timestamppb.New(s.r.At), Scope: proto.CloneOf(s.r.Scope), Content: s.r.Content, Checks: s.r.Checks}
}

// requests checks that malformed or incompatible Collect requests are
// refused with their reason.
func (s *session) requests(ctx context.Context) {
	cl, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	outside := &providerv1.InventorySubject{Uid: "conformance-outside-scope", NamespaceUid: "conformance-outside-scope",
		Resource: providerkit.NamespaceResource, Name: "conformance-outside-scope", Revision: "conformance",
		Checks: s.r.Inventory.GetSubjects()[0].GetChecks()}
	cases := []struct {
		what   string
		mutate func(*providerv1.CollectRequest)
		want   providerv1.ErrorReason
	}{
		{"a collect of protocol revision 1", func(q *providerv1.CollectRequest) { q.Header.ProtocolVersion = 1 },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_PROTOCOL_VERSION},
		{"a collect for another provider", func(q *providerv1.CollectRequest) { q.Header.Provider.Name += "-other" },
			providerv1.ErrorReason_ERROR_REASON_PROVIDER_MISMATCH},
		{"a collect for another contract version", func(q *providerv1.CollectRequest) { q.Header.Provider.Version++ },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_CONTRACT_VERSION},
		{"a collect of a payload version the provider does not write", func(q *providerv1.CollectRequest) { q.PayloadVersion++ },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_PAYLOAD_VERSION},
		{"a collect without a deadline", func(q *providerv1.CollectRequest) { q.Deadline = nil },
			providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST},
		{"a collect without an inventory", func(q *providerv1.CollectRequest) { q.Inventory = nil },
			providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST},
		{"a collect whose inventory has a subject outside the scope", func(q *providerv1.CollectRequest) {
			q.Inventory.Subjects = append(q.Inventory.Subjects, proto.CloneOf(outside))
		}, providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST},
	}
	for _, c := range cases {
		q := s.collectRequest()
		c.mutate(q)
		cctx, done := s.call(ctx)
		_, err := cl.Collect(cctx, q)
		done()
		s.refused(KindRequest, c.what, err, c.want)
	}
}

// collection collects twice, reads, checks and acknowledges the results,
// and returns the first result's bytes, the captured payload.
func (s *session) collection(ctx context.Context, c *providerkit.Client) []byte {
	cctx, done := s.call(ctx)
	ref, err := c.Collect(cctx, s.r.Scope, s.r.Inventory, time.Now().Add(s.timeout))
	done()
	if err != nil {
		s.fail(KindResponse, "collect: %v", err)
		return nil
	}
	cctx, done = s.call(ctx)
	data, res, err := c.ReadCollection(cctx, ref)
	done()
	if err != nil {
		s.fail(KindTransfer, "read result %s: %v", ref.GetResultId(), err)
		return nil
	}
	if len(res.GetEvidence()) == 0 {
		s.fail(KindSetup, "the case's collection has no evidence, so scope, duplicate and determinism checks would pass vacuously")
	}
	s.scope(s.r.Inventory, s.r.Outside, data, res)
	s.transfer(ctx, c, ref, data)
	s.duplicates(ctx, c, ref, data, res)
	return data
}

// scope checks that a collection stays within the frozen inventory and
// never mentions an outside subject.
func (s *session) scope(inv *providerv1.Inventory, outside []*providerv1.InventorySubject, data []byte, res *providerv1.CollectionResult) {
	expected := map[string]map[string]bool{}
	workloads := map[string]bool{}
	for _, sub := range inv.GetSubjects() {
		checks := map[string]bool{}
		for _, c := range sub.GetChecks() {
			checks[c] = true
		}
		expected[sub.GetUid()] = checks
		workloads[sub.GetUid()] = sub.GetResource() != providerkit.NamespaceResource
	}
	parents := map[string]string{}
	for i, sp := range res.GetSupplements() {
		switch {
		case inv.GetSupplements() != providerv1.Supplements_SUPPLEMENTS_WITHIN_WORKLOADS:
			s.fail(KindScope, "supplement %d of an inventory that allows none", i)
		case !workloads[sp.GetParent()]:
			s.fail(KindScope, "supplement %d has a parent that is not an inventory workload", i)
		case expected[sp.GetId()] != nil:
			s.fail(KindScope, "supplement %d reuses an inventory subject's uid", i)
		default:
			parents[sp.GetId()] = sp.GetParent()
		}
	}
	checksOf := func(subject string) (map[string]bool, bool) {
		if c, ok := expected[subject]; ok {
			return c, true
		}
		if p, ok := parents[subject]; ok {
			return expected[p], true
		}
		return nil, false
	}
	for i, e := range res.GetEvidence() {
		for j, a := range e.GetAttributions() {
			checks, ok := checksOf(a.GetSubject())
			switch {
			case !ok:
				s.fail(KindScope, "evidence %d attribution %d names a subject outside the inventory", i, j)
			case !checks[a.GetCheck()]:
				s.fail(KindScope, "evidence %d attribution %d names a check the inventory does not expect for its subject", i, j)
			}
		}
	}
	for i, l := range res.GetLimitations() {
		checks, ok := checksOf(l.GetSubject())
		switch {
		case !ok:
			s.fail(KindScope, "limitation %d names a subject outside the inventory", i)
		case l.GetCheck() != "" && !checks[l.GetCheck()]:
			s.fail(KindScope, "limitation %d names a check the inventory does not expect for its subject", i)
		}
	}
	for i, o := range outside {
		for _, v := range []string{o.GetUid(), o.GetName()} {
			if bytes.Contains(data, []byte(v)) {
				s.fail(KindScope, "the result mentions %q of outside subject %d", v, i)
			}
		}
	}
}

// transfer checks resumption and the provider's transfer bounds.
func (s *session) transfer(ctx context.Context, c *providerkit.Client, ref *providerv1.ResultReference, data []byte) {
	half := len(data) / 2
	cctx, done := s.call(ctx)
	got, err := c.ResumeResult(cctx, ref, data[:half])
	done()
	if err != nil || !bytes.Equal(got, data) {
		s.fail(KindTransfer, "resuming result %s at offset %d did not return the same result: %v", ref.GetResultId(), half, err)
	}
	cl, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	s.refused(KindTransfer, "reading a result past its end", s.read(ctx, cl, ref.GetResultId(), ref.GetSizeBytes()+1),
		providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST)
	s.refused(KindTransfer, "reading an unknown result", s.read(ctx, cl, "conformance-unknown-result", 0),
		providerv1.ErrorReason_ERROR_REASON_NOT_FOUND)
	l := c.Limits()
	start := s.evaluateStart(data)
	start.PayloadSizeBytes = l.GetMaxResultBytes() + 1
	s.refused(KindTransfer, "an evaluation declaring a payload over max_result_bytes", s.evaluate(ctx, cl, start, nil),
		providerv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED)
	pad := padding(int(l.GetMaxChunkBytes()) + 1)
	s.refused(KindTransfer, "an evaluation payload chunk over max_chunk_bytes", s.evaluate(ctx, cl, s.evaluateStart(pad), [][]byte{pad}),
		providerv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED)
}

// duplicates checks repeated collection and acknowledgement.
func (s *session) duplicates(ctx context.Context, c *providerkit.Client, ref1 *providerv1.ResultReference, data1 []byte, res1 *providerv1.CollectionResult) {
	cctx, done := s.call(ctx)
	defer done()
	ref2, err := c.Collect(cctx, s.r.Scope, s.r.Inventory, time.Now().Add(s.timeout))
	if err != nil {
		s.fail(KindDuplicate, "a repeated collect failed: %v", err)
		return
	}
	data2, res2, err := c.ReadCollection(cctx, ref2)
	if err != nil {
		s.fail(KindDuplicate, "reading the repeated collect's result failed: %v", err)
		return
	}
	if ref2.GetResultId() == ref1.GetResultId() && !bytes.Equal(data1, data2) {
		s.fail(KindDuplicate, "a repeated collect restaged result %s with other bytes", ref1.GetResultId())
	}
	if a, b := shape(res1), shape(res2); !slices.Equal(a, b) {
		s.fail(KindDuplicate, "a repeated collect of the same request staged another collection: %d items, then %d", len(a), len(b))
	}
	wrong := proto.CloneOf(ref1)
	wrong.Sha256 = providerkit.Digest([]byte("konstapel conformance: not the result"))
	s.refused(KindDuplicate, "acknowledging a result with the wrong digest", c.Acknowledge(cctx, wrong),
		providerv1.ErrorReason_ERROR_REASON_DIGEST_MISMATCH)
	if got, err := c.ReadResult(cctx, ref1); err != nil || !bytes.Equal(got, data1) {
		s.fail(KindDuplicate, "result %s is not readable unchanged after an acknowledgement with the wrong digest: %v", ref1.GetResultId(), err)
	}
	if err := c.Acknowledge(cctx, ref1); err != nil {
		s.fail(KindDuplicate, "acknowledging result %s: %v", ref1.GetResultId(), err)
	}
	if err := c.Acknowledge(cctx, ref1); err != nil {
		switch reason(err) {
		case providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED:
		default:
			s.fail(KindDuplicate, "a repeated acknowledgement of result %s failed: %v", ref1.GetResultId(), err)
		}
	}
	if ref2.GetResultId() == ref1.GetResultId() {
		return
	}
	if got, err := c.ReadResult(cctx, ref2); err != nil || !bytes.Equal(got, data2) {
		s.fail(KindDuplicate, "acknowledging result %s released or changed result %s: %v", ref1.GetResultId(), ref2.GetResultId(), err)
	}
	if err := c.Acknowledge(cctx, ref2); err != nil {
		s.fail(KindDuplicate, "acknowledging result %s: %v", ref2.GetResultId(), err)
	}
}

// shape is a collection's attributions, limitations and supplements,
// sorted, without item identifiers, times or details.
func shape(r *providerv1.CollectionResult) []string {
	var out []string
	for _, e := range r.GetEvidence() {
		for _, a := range e.GetAttributions() {
			out = append(out, "evidence\x00"+a.GetSubject()+"\x00"+a.GetCheck())
		}
	}
	for _, l := range r.GetLimitations() {
		out = append(out, "limitation\x00"+l.GetSubject()+"\x00"+l.GetCheck())
	}
	for _, sp := range r.GetSupplements() {
		out = append(out, "supplement\x00"+sp.GetId()+"\x00"+sp.GetParent()+"\x00"+sp.GetKind()+"\x00"+sp.GetName())
	}
	slices.Sort(out)
	return out
}

// evaluation evaluates the captured payload repeatedly, over the same and
// a fresh connection, and checks malformed evaluations are refused.
func (s *session) evaluation(ctx context.Context, c *providerkit.Client, payload []byte) {
	in := providerkit.EvaluateInput{PayloadVersion: s.r.Expect.PayloadVersion, EvaluatorVersion: s.r.Expect.EvaluatorVersion,
		Payload: payload, At: s.r.At, Scope: s.r.Scope, Content: s.r.Content, Checks: s.r.Checks}
	cctx, done := s.call(ctx)
	first, err := c.Evaluate(cctx, in)
	done()
	if err != nil {
		s.fail(KindResponse, "evaluate the captured result: %v", err)
		return
	}
	if len(first.Observations) == 0 {
		s.fail(KindSetup, "the case's evaluation has no observations, so determinism would pass vacuously")
	}
	fresh, err := s.host()
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	for i, cl := range []*providerkit.Client{c, fresh} {
		cctx, done := s.call(ctx)
		again, err := cl.Evaluate(cctx, in)
		done()
		if err != nil {
			s.fail(KindDeterminism, "evaluating the same capture again (%d) failed: %v", i+1, err)
			continue
		}
		if diff := compare(first, again); diff != "" {
			s.fail(KindDeterminism, "evaluating the same capture again (%d) differs: %s", i+1, diff)
		}
	}
	cl, err := s.raw(&s.m.hostCert)
	if err != nil {
		s.fail(KindSetup, "dial: %v", err)
		return
	}
	chunks := split(payload, int(c.Limits().GetMaxChunkBytes()))
	cases := []struct {
		what   string
		mutate func(*providerv1.EvaluateStart)
		want   providerv1.ErrorReason
	}{
		{"an evaluation whose payload does not match its digest", func(st *providerv1.EvaluateStart) {
			st.PayloadSha256 = providerkit.Digest([]byte("konstapel conformance: not the payload"))
		}, providerv1.ErrorReason_ERROR_REASON_DIGEST_MISMATCH},
		{"an evaluation of an unsupported evaluator version", func(st *providerv1.EvaluateStart) { st.EvaluatorVersion++ },
			providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_EVALUATOR_VERSION},
		{"an evaluation without an evaluation time", func(st *providerv1.EvaluateStart) { st.EvaluationTime = nil },
			providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST},
	}
	for _, tc := range cases {
		st := s.evaluateStart(payload)
		tc.mutate(st)
		s.refused(KindRequest, tc.what, s.evaluate(ctx, cl, st, chunks), tc.want)
	}
}

// compare describes how two evaluations differ, ignoring observation
// order; "" when they do not.
func compare(a, b *providerkit.Evaluation) string {
	if a.StaleScopes != b.StaleScopes {
		return fmt.Sprintf("%d stale scopes, then %d", a.StaleScopes, b.StaleScopes)
	}
	x, y := canonical(a.Observations), canonical(b.Observations)
	if len(x) != len(y) {
		return fmt.Sprintf("%d observations, then %d", len(x), len(y))
	}
	for i := range x {
		if x[i] != y[i] {
			return fmt.Sprintf("observation %d of %d changed", i+1, len(x))
		}
	}
	return ""
}

func canonical(obs []*providerv1.Observation) []string {
	out := make([]string, 0, len(obs))
	for _, o := range obs {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(o)
		if err != nil {
			b = []byte(err.Error())
		}
		out = append(out, string(b))
	}
	slices.Sort(out)
	return out
}

// read reads a result over a raw client and returns the call's error.
func (s *session) read(ctx context.Context, cl providerv1.AssessmentProviderClient, id string, offset uint64) error {
	cctx, done := s.call(ctx)
	defer done()
	stream, err := cl.ReadResult(cctx, &providerv1.ReadResultRequest{Header: s.expect.Header(), ResultId: id, Offset: offset})
	if err != nil {
		return err
	}
	for {
		if _, err := stream.Recv(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// evaluate sends a start and chunks over a raw client and returns the
// call's error.
func (s *session) evaluate(ctx context.Context, cl providerv1.AssessmentProviderClient, start *providerv1.EvaluateStart, chunks [][]byte) error {
	cctx, done := s.call(ctx)
	defer done()
	stream, err := cl.Evaluate(cctx)
	if err != nil {
		return err
	}
	// A provider that refuses ends the stream; Recv returns its status.
	if stream.Send(&providerv1.EvaluateRequest{Part: &providerv1.EvaluateRequest_Start{Start: start}}) == nil {
		for _, ch := range chunks {
			if stream.Send(&providerv1.EvaluateRequest{Part: &providerv1.EvaluateRequest_PayloadChunk{PayloadChunk: ch}}) != nil {
				break
			}
		}
		_ = stream.CloseSend()
	}
	for {
		if _, err := stream.Recv(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func split(b []byte, n int) [][]byte {
	var out [][]byte
	for off := 0; off < len(b); off += n {
		out = append(out, b[off:min(off+n, len(b))])
	}
	return out
}

// padding is a JSON object of at least n bytes.
func padding(n int) []byte {
	const open, end = `{"conformance":"`, `"}`
	return []byte(open + strings.Repeat("a", max(n-len(open)-len(end), 1)) + end)
}

// reason is a failed call's protocol reason, from a kit error or a raw
// status's ErrorDetail.
func reason(err error) providerv1.ErrorReason {
	if r := providerkit.ReasonOf(err); r != providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED {
		return r
	}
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
