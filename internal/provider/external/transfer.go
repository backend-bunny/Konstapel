package external

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Durable result transfer and acknowledgement
// (add-external-assessment-providers 3.2, design Decision 13).
//
// A staged result is immutable, so its transfer is resumable: the host
// records the checked reference the provider returned before it reads a
// byte, and the bytes it received so far whenever a read is interrupted.
// A host that restarts resumes the same result at the recorded offset
// instead of collecting again. Bytes are evidence only once the complete
// transfer matches the recorded size and digest; nothing partial is ever
// used. A result whose handoff window ended (expires_at) is lost evidence,
// never an empty result.
//
// Acknowledge confirms durable capture. The host sends it only after the
// capture is durably recorded where its successor can read it, and only
// for bytes that match the reference, so the provider never releases a
// result the host holds only in memory or in per-process staging.

// Transfer is a result transfer's durable state: the checked reference
// the provider's Collect returned and the bytes received so far.
type Transfer struct {
	Reference *providerv1.ResultReference
	Received  []byte
}

// Transfers keep one collection's transfer durably across host restarts.
// Load returns nil when no transfer started. Save replaces the recorded
// transfer; Collect calls it with the reference before it reads a byte,
// and with the bytes received whenever a read is interrupted.
type Transfers interface {
	Load() (*Transfer, error)
	Save(*Transfer) error
}

// TransferDir keeps a transfer in dir: the reference as result.json and
// the bytes received as result.part, each replaced atomically and synced.
// The offset to resume at is the length of result.part.
func TransferDir(dir string) Transfers { return transferDir(dir) }

type transferDir string

const (
	transferReference = "result.json"
	transferReceived  = "result.part"
)

func (d transferDir) Load() (*Transfer, error) {
	data, err := os.ReadFile(filepath.Join(string(d), transferReference))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	ref := &providerv1.ResultReference{}
	if err := protojson.Unmarshal(data, ref); err != nil {
		return nil, fmt.Errorf("recorded result reference: %w", err)
	}
	received, err := os.ReadFile(filepath.Join(string(d), transferReceived))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return &Transfer{Reference: ref, Received: received}, nil
}

func (d transferDir) Save(t *Transfer) error {
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return err
	}
	ref, err := protojson.Marshal(t.Reference)
	if err != nil {
		return err
	}
	// The bytes first: a reference is never recorded with bytes of another
	// result, as a new reference starts with none.
	if err := syncedWrite(filepath.Join(string(d), transferReceived), t.Received); err != nil {
		return err
	}
	return syncedWrite(filepath.Join(string(d), transferReference), ref)
}

// syncedWrite replaces path with data through a synced temporary file.
func syncedWrite(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// memoryTransfers keep a transfer for one Collect call only.
type memoryTransfers struct{ t *Transfer }

func (m *memoryTransfers) Load() (*Transfer, error) { return m.t, nil }
func (m *memoryTransfers) Save(t *Transfer) error   { m.t = t; return nil }

// MaxTransferAttempts bounds the reads of one result within one Collect
// call: the first and the resumptions after an interrupted stream.
const MaxTransferAttempts = 3

// Acknowledge tells f's source endpoint that the host durably captured
// payload as the result ref names, so the provider may release it. Call
// it only once the capture is durably recorded, never for a capture that
// is discarded: a discarded capture's result is left to expire at
// ref.expires_at. The payload's size and digest are checked against ref
// before anything is sent, and the provider checks them again.
//
// It is idempotent: a result the provider already released (NOT_FOUND)
// or let expire counts as released, because the host's capture does not
// depend on it.
func Acknowledge(ctx context.Context, d *Dialer, f Frozen, ref *providerv1.ResultReference, payload []byte, timeout time.Duration) error {
	switch {
	case ref == nil:
		return errors.New("acknowledge: no result reference")
	case uint64(len(payload)) != ref.GetSizeBytes() || providerkit.Digest(payload) != ref.GetSha256():
		return fmt.Errorf("acknowledge: the captured %d bytes %s are not result %s of %d bytes %s",
			len(payload), providerkit.Digest(payload), ref.GetResultId(), ref.GetSizeBytes(), ref.GetSha256())
	case timeout <= 0:
		return errors.New("acknowledge: no timeout")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.Connect(cctx, f)
	if err != nil {
		return fmt.Errorf("acknowledge result %s: %w", ref.GetResultId(), err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Client.Acknowledge(cctx, ref); err != nil {
		switch providerkit.ReasonOf(err) {
		case providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED:
			return nil
		}
		return fmt.Errorf("acknowledge result %s: %w", ref.GetResultId(), err)
	}
	return nil
}

// expired reports whether ref's handoff window ended at now.
func expired(ref *providerv1.ResultReference, now time.Time) bool {
	return !now.Before(ref.GetExpiresAt().AsTime())
}
