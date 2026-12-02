package external_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Durable result transfer and acknowledgement (task 3.2, design
// Decision 13).

const chunk = 16

// reads observes the provider's ReadResult streams: the offset each asks
// for, and an interruption after cut(read) chunks (negative: none).
type reads struct {
	mu      sync.Mutex
	offsets []uint64
	cut     func(read int) int
	// interrupted runs when a stream is cut, before it fails.
	interrupted func()
}

func (r *reads) got() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uint64(nil), r.offsets...)
}

func (r *reads) intercept(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	if !strings.HasSuffix(info.FullMethod, "/ReadResult") {
		return h(srv, ss)
	}
	return h(srv, &cutStream{ServerStream: ss, r: r})
}

type cutStream struct {
	grpc.ServerStream
	r          *reads
	read, sent int
}

func (s *cutStream) RecvMsg(m any) error {
	err := s.ServerStream.RecvMsg(m)
	if req, ok := m.(*providerv1.ReadResultRequest); ok && err == nil {
		s.r.mu.Lock()
		s.r.offsets = append(s.r.offsets, req.GetOffset())
		s.read = len(s.r.offsets)
		s.r.mu.Unlock()
	}
	return err
}

func (s *cutStream) SendMsg(m any) error {
	if s.r.cut != nil && s.r.cut(s.read) >= 0 && s.sent >= s.r.cut(s.read) {
		if s.r.interrupted != nil {
			s.r.interrupted()
		}
		return status.Error(codes.Unavailable, "connection reset mid-transfer")
	}
	s.sent++
	return s.ServerStream.SendMsg(m)
}

// newTransfer is a collection whose provider sends chunks of 16 bytes
// through r, keeping its transfer in a directory.
func newTransfer(t *testing.T, doc string, r *reads) (*collection, string) {
	c := newCollection(t, doc, func(o *externaltest.ServerOptions) {
		o.Description = externaltest.Description()
		o.Description.Limits = &providerv1.Limits{MaxChunkBytes: chunk}
		o.Stream = r.intercept
	})
	dir := t.TempDir()
	c.transfers = external.TransferDir(dir)
	return c, dir
}

func goodDoc(t *testing.T) string {
	return document(t, map[string]any{"evidence": []any{evidence("e-web-a", "2026-11-27T10:00:00Z", [2]string{webA, imagePosture})}})
}

func received(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "result.part"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An interrupted stream resumes the same result at the bytes received, on
// a new connection, and the bytes received are recorded first.
func TestTransferResumesAnInterruptedStream(t *testing.T) {
	r := &reads{cut: func(read int) int {
		if read == 1 {
			return 2
		}
		return -1
	}}
	c, dir := newTransfer(t, goodDoc(t), r)
	got := c.run(t, time.Time{})
	if got.Stop != nil || len(got.Evidence) != 1 || string(got.Payload) != c.st.doc {
		t.Fatalf("resumed collection %+v", got)
	}
	if offs := r.got(); len(offs) != 2 || offs[0] != 0 || offs[1] != 2*chunk {
		t.Fatalf("ReadResult offsets %v, want 0 then %d", offs, 2*chunk)
	}
	if b := received(t, dir); string(b) != c.st.doc[:2*chunk] {
		t.Fatalf("recorded %q at the interruption", b)
	}
	if len(c.st.requests) != 1 || c.st.released() != 0 {
		t.Fatalf("%d collections, %d releases", len(c.st.requests), c.st.released())
	}

	// Interrupted at every read: bounded attempts, then incomplete.
	r = &reads{cut: func(int) int { return 1 }}
	c, dir = newTransfer(t, goodDoc(t), r)
	wantStop(t, c.run(t, time.Time{}), external.StopUnavailable, "ReadResult")
	if offs := r.got(); len(offs) != external.MaxTransferAttempts || offs[2] != 2*chunk {
		t.Fatalf("ReadResult offsets %v", offs)
	}
	if b := received(t, dir); len(b) != external.MaxTransferAttempts*chunk {
		t.Fatalf("recorded %d bytes", len(b))
	}
}

// A host that restarts mid-transfer resumes the recorded result: it sends
// no second Collect and reads on from the recorded offset.
func TestTransferResumesAfterHostRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &reads{cut: func(read int) int {
		if read == 1 {
			return 3
		}
		return -1
	}}
	c, dir := newTransfer(t, goodDoc(t), r)
	// The host stops right after it recorded the bytes of the interrupted
	// read.
	stops := stopAfterProgress{Transfers: c.transfers, stop: cancel}
	got, err := external.Collect(ctx, c.w.dialer, c.frozen, c.inv, c.limits, time.Time{}, stops)
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("host context ended: %+v, %v", got, err)
	}
	if b := received(t, dir); string(b) != c.st.doc[:3*chunk] {
		t.Fatalf("recorded %q", b)
	}

	// The successor: same staging, new process.
	got = c.run(t, time.Time{})
	if got.Stop != nil || len(got.Evidence) != 1 || got.Result.GetResultId() != "result-1" {
		t.Fatalf("after restart %+v", got)
	}
	if offs := r.got(); len(offs) != 2 || offs[1] != 3*chunk {
		t.Fatalf("ReadResult offsets %v", offs)
	}
	if len(c.st.requests) != 1 {
		t.Fatalf("collected %d times across the restart", len(c.st.requests))
	}

	// The successor checks the frozen registration first.
	c, _ = newTransfer(t, goodDoc(t), &reads{cut: func(int) int { return -1 }})
	if err := c.transfers.Save(&external.Transfer{Reference: c.st.ref()}); err != nil {
		t.Fatal(err)
	}
	c.ap.UID = "uid-other"
	wantStop(t, c.run(t, time.Time{}), external.StopRegistration, "RegistrationReplaced")
	if c.srv.Calls.Load() != 0 {
		t.Fatal("work frozen to a replaced registration resumed its transfer")
	}
}

// stopAfterProgress ends the host once received bytes are recorded.
type stopAfterProgress struct {
	external.Transfers
	stop func()
}

func (s stopAfterProgress) Save(t *external.Transfer) error {
	err := s.Transfers.Save(t)
	if len(t.Received) > 0 {
		s.stop()
	}
	return err
}

// Resumed bytes that do not complete the reference's digest are never
// evidence, whether the recorded prefix or the provider's bytes changed.
func TestTransferChecksumMismatch(t *testing.T) {
	c, _ := newTransfer(t, goodDoc(t), &reads{})
	bad := []byte(strings.Replace(c.st.doc[:2*chunk], "e", "x", 1))
	if err := c.transfers.Save(&external.Transfer{Reference: c.st.ref(), Received: bad}); err != nil {
		t.Fatal(err)
	}
	wantStop(t, c.run(t, time.Time{}), external.StopDigestMismatch, "digest")
	if len(c.st.requests) != 0 {
		t.Fatal("a recorded transfer was collected again")
	}

	// A recorded reference the provider no longer serves the same bytes for.
	c, _ = newTransfer(t, goodDoc(t), &reads{})
	ref := c.st.ref()
	ref.Sha256 = providerkit.Digest([]byte("other bytes"))
	if err := c.transfers.Save(&external.Transfer{Reference: ref}); err != nil {
		t.Fatal(err)
	}
	wantStop(t, c.run(t, time.Time{}), external.StopDigestMismatch, "")

	// More bytes recorded than the result has.
	c, _ = newTransfer(t, goodDoc(t), &reads{})
	if err := c.transfers.Save(&external.Transfer{Reference: c.st.ref(), Received: []byte(c.st.doc + "{}")}); err != nil {
		t.Fatal(err)
	}
	if got := c.run(t, time.Time{}); got.Stop == nil || len(got.Evidence) != 0 {
		t.Fatalf("overlong recorded transfer %+v", got)
	}
}

// A result whose handoff window ended, or that the provider lost, is lost
// evidence: incomplete, never an empty result.
func TestTransferResultExpiry(t *testing.T) {
	r := &reads{}
	c, _ := newTransfer(t, goodDoc(t), r)
	ref := c.st.ref()
	ref.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
	if err := c.transfers.Save(&external.Transfer{Reference: ref, Received: []byte(c.st.doc[:chunk])}); err != nil {
		t.Fatal(err)
	}
	wantStop(t, c.run(t, time.Time{}), external.StopResultLost, "expired at")
	if len(r.got()) != 0 {
		t.Fatal("an expired result was read")
	}

	c, _ = newTransfer(t, goodDoc(t), &reads{})
	if err := c.transfers.Save(&external.Transfer{Reference: c.st.ref()}); err != nil {
		t.Fatal(err)
	}
	c.st.result = func(context.Context) error {
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "result result-1 is unknown")
	}
	wantStop(t, c.run(t, time.Time{}), external.StopResultLost, "NOT_FOUND")

	c, _ = newTransfer(t, goodDoc(t), &reads{})
	c.st.result = func(context.Context) error {
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED, "result expired unacknowledged")
	}
	wantStop(t, c.run(t, time.Time{}), external.StopResultLost, "RESULT_EXPIRED")
}

// Acknowledge releases a result only for the captured bytes of its
// reference; a provider that already released it counts as released.
func TestAcknowledgeReleasesOnlyACapturedResult(t *testing.T) {
	c := newCollection(t, goodDoc(t))
	got := c.run(t, time.Time{})
	if got.Stop != nil || c.st.released() != 0 {
		t.Fatalf("collection %+v, %d releases", got.Stop, c.st.released())
	}
	ack := func(payload []byte) error {
		return external.Acknowledge(context.Background(), c.w.dialer, c.frozen, got.Result, payload, 5*time.Second)
	}
	calls := c.srv.Calls.Load()
	if err := ack([]byte(c.st.doc + " ")); err == nil || !strings.Contains(err.Error(), "are not result result-1") {
		t.Fatalf("acknowledged other bytes: %v", err)
	}
	if c.srv.Calls.Load() != calls || c.st.released() != 0 {
		t.Fatal("a mismatched capture reached the provider")
	}
	if err := ack(got.Payload); err != nil || c.st.released() != 1 {
		t.Fatalf("acknowledge: %v, %d releases", err, c.st.released())
	}

	c.st.result = func(context.Context) error {
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "result result-1 is unknown")
	}
	if err := ack(got.Payload); err != nil || c.st.released() != 1 {
		t.Fatalf("acknowledging a released result: %v, %d releases", err, c.st.released())
	}
	c.st.result = func(context.Context) error {
		return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "staging unavailable")
	}
	if err := ack(got.Payload); err == nil {
		t.Fatal("an unavailable provider acknowledged")
	}
	if err := external.Acknowledge(context.Background(), c.w.dialer, c.frozen, got.Result, got.Payload, 0); err == nil {
		t.Fatal("acknowledged without a timeout")
	}
}
