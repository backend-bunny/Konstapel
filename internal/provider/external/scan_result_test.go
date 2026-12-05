package external_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// A succeeded scan's result (add-external-assessment-providers task 4.3,
// design 4K): it is read through the durable transfer of Decision 13 within
// the scan deadline and verified before it is used, and the run's
// collection attributes it against the run's frozen inventory.

func retrieve(t *testing.T, c *collection, ref *providerv1.ResultReference, deadline time.Time) ([]byte, *external.Stop) {
	t.Helper()
	data, stop, err := external.RetrieveScanResult(context.Background(), c.w.dialer, c.frozen, ref, c.limits, deadline, c.transfers)
	if err != nil {
		t.Fatal(err)
	}
	return data, stop
}

// An interrupted read resumes at the recorded offset; the bytes are
// returned only once complete and verified.
func TestRetrieveScanResultResumesAndVerifies(t *testing.T) {
	r := &reads{cut: func(read int) int {
		if read == 1 {
			return 2
		}
		return -1
	}}
	c, dir := newTransfer(t, goodDoc(t), r)
	data, stop := retrieve(t, c, c.st.ref(), time.Now().Add(time.Minute))
	if stop != nil || string(data) != c.st.doc {
		t.Fatalf("retrieved %q, stop %+v", data, stop)
	}
	if offs := r.got(); len(offs) != 2 || offs[1] != 2*chunk {
		t.Fatalf("ReadResult offsets %v", offs)
	}
	if b := received(t, dir); string(b) != c.st.doc[:2*chunk] {
		t.Fatalf("recorded %q at the interruption", b)
	}
	// The recorded transfer is of this result; another one is refused.
	other := c.st.ref()
	other.ResultId = "result-2"
	if _, stop := retrieve(t, c, other, time.Now().Add(time.Minute)); stop == nil || stop.Reason != external.StopMalformed {
		t.Fatalf("another result than the recorded one: %+v", stop)
	}
	if len(c.st.requests) != 0 {
		t.Fatal("retrieving a scan result sent Collect")
	}
}

// Nothing unverified, expired or late is returned.
func TestRetrieveScanResultStops(t *testing.T) {
	for name, c := range map[string]struct {
		prepare  func(c *collection) *providerv1.ResultReference
		deadline time.Duration
		reason   external.StopReason
	}{
		"digest mismatch": {func(c *collection) *providerv1.ResultReference {
			c.st.serve = func(b []byte) []byte { return append([]byte{' '}, b[1:]...) }
			return c.st.ref()
		}, time.Minute, external.StopDigestMismatch},
		"expired": {func(c *collection) *providerv1.ResultReference {
			ref := c.st.ref()
			ref.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
			return ref
		}, time.Minute, external.StopResultLost},
		"past the scan deadline": {func(c *collection) *providerv1.ResultReference { return c.st.ref() }, -time.Second, external.StopDeadline},
		"no result":              {func(*collection) *providerv1.ResultReference { return nil }, time.Minute, external.StopMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			col, _ := newTransfer(t, goodDoc(t), &reads{})
			data, stop := retrieve(t, col, c.prepare(col), time.Now().Add(c.deadline))
			if stop == nil || stop.Reason != c.reason || data != nil {
				t.Fatalf("stop %+v, %d bytes, want %s", stop, len(data), c.reason)
			}
		})
	}
}

// The scan's collection is the verified bytes attributed against the
// run's whole inventory when the scan covers it: expectations the result
// does not cover stay missing, and bytes that are not the reference's are
// refused.
func TestScanCollectionAttributesAgainstTheInventory(t *testing.T) {
	c, _ := newTransfer(t, goodDoc(t), &reads{})
	ref := c.st.ref()
	got, err := external.ScanCollection(c.frozen, c.inv, c.inv, ref, []byte(c.st.doc))
	if err != nil {
		t.Fatal(err)
	}
	if got.Stop != nil || len(got.Evidence) != 1 || len(got.Missing) != 2 || len(got.Capture) == 0 || !proto.Equal(got.Result, ref) {
		t.Fatalf("collection %+v", got)
	}
	// A well-formed result, but not the reference's bytes.
	other := document(t, map[string]any{"evidence": []any{evidence("e-web-b", "2026-11-27T10:00:00Z", [2]string{webB, imagePosture})}})
	if _, err := external.ScanCollection(c.frozen, c.inv, c.inv, ref, []byte(other)); err == nil {
		t.Fatal("bytes that are not the reference's were used")
	}
}

// A running scan is revoked by a registration that is removed, replaced,
// disabled or no longer allows Scan, or whose frozen identity changed; a
// registration that is only not Ready or at a newer revision with the
// frozen release keeps it.
func TestRevokesScan(t *testing.T) {
	base := externaltest.Registration("reporting", func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Capabilities = append(ap.Spec.Capabilities, v1alpha1.ProviderCapabilityScan)
	})
	f := external.Expected(base)
	for name, c := range map[string]struct {
		mutate func(*v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider
		reason external.DispatchReason
	}{
		"removed":  {func(*v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider { return nil }, external.DispatchRegistrationRemoved},
		"replaced": {func(ap *v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider { ap.UID = "uid-other"; return ap }, external.DispatchRegistrationReplaced},
		"disabled": {func(ap *v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider {
			ap.Spec.NewRequests = v1alpha1.ProviderNewRequestsDisabled
			return ap
		}, external.DispatchProviderDisabled},
		"Scan removed": {func(ap *v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider {
			ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect, v1alpha1.ProviderCapabilityEvaluate}
			return ap
		}, external.DispatchScanNotAllowed},
		"release changed": {func(ap *v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider {
			ap.Spec.Provider.ReleaseDigest = "sha256:" + strings.Repeat("0", 63) + "1"
			return ap
		}, external.DispatchRegistrationChanged},
		"revised": {func(ap *v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider { ap.Generation++; return ap }, ""},
		"not Ready": {func(ap *v1alpha1.AssessmentProvider) *v1alpha1.AssessmentProvider {
			ap.Status = v1alpha1.AssessmentProviderStatus{}
			return ap
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			err := f.RevokesScan(c.mutate(base.DeepCopy()))
			var de *external.DispatchError
			switch {
			case c.reason == "" && err != nil:
				t.Fatalf("revoked: %v", err)
			case c.reason != "" && (!errors.As(err, &de) || de.Reason != c.reason):
				t.Fatalf("%v, want %s", err, c.reason)
			}
		})
	}
}
