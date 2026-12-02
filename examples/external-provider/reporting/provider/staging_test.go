package provider

import (
	"context"
	"testing"
	"time"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// The cleanup contract: a staged result is served unchanged until the host
// acknowledges it (Release) or its handoff window ends; expired results
// are dropped even when nobody reads them again.
func TestStagingReleasesOnAcknowledgementAndExpiresOtherwise(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	p := New(Source())
	p.now = func() time.Time { return now }
	req := &providerv1.CollectRequest{
		Scope: &providerv1.Scope{Cluster: "test", Namespaces: []*providerv1.Namespace{{Name: "team-a", Uid: "6f1c7a52-0000-4000-8000-00000000000a"}}},
		Inventory: &providerv1.Inventory{Subjects: []*providerv1.InventorySubject{{Uid: "6f1c7a52-0000-4000-8000-00000000000a",
			NamespaceUid: "6f1c7a52-0000-4000-8000-00000000000a", Resource: providerkit.NamespaceResource, Name: "team-a", Revision: "r", Checks: []string{"owner"}}}},
	}
	collect := func() *providerv1.ResultReference {
		t.Helper()
		ref, err := p.Collect(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	read := func(ref *providerv1.ResultReference) providerv1.ErrorReason {
		t.Helper()
		got, data, err := p.Result(context.Background(), ref.GetResultId())
		if err == nil && (got.GetSha256() != ref.GetSha256() || providerkit.Digest(data) != ref.GetSha256()) {
			t.Fatalf("result %s changed", ref.GetResultId())
		}
		return providerkit.ReasonOf(err)
	}

	// Acknowledged: released.
	acked := collect()
	if !acked.GetExpiresAt().AsTime().Equal(now.Add(Handoff)) {
		t.Fatalf("expires_at %s", acked.GetExpiresAt().AsTime())
	}
	if err := p.Release(context.Background(), acked.GetResultId()); err != nil {
		t.Fatal(err)
	}
	if r := read(acked); r != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND || p.Staged() != 0 {
		t.Fatalf("after release: %s, %d staged", r, p.Staged())
	}

	// Unacknowledged: kept, and readable again, until its window ends.
	old := collect()
	now = now.Add(Handoff / 2)
	young := collect()
	now = now.Add(Handoff/2 - time.Second)
	if read(old) != providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED || read(old) != providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED || p.Staged() != 2 {
		t.Fatalf("an unacknowledged result was not kept through its window: %d staged", p.Staged())
	}
	now = now.Add(time.Second)
	if r := read(old); r != providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED {
		t.Fatalf("expired result: %s", r)
	}
	if read(young) != providerv1.ErrorReason_ERROR_REASON_UNSPECIFIED || p.Staged() != 1 {
		t.Fatalf("%d staged after the first window ended", p.Staged())
	}

	// Never read again: dropped when the staging is next used.
	now = now.Add(Handoff)
	if p.Staged() != 0 {
		t.Fatalf("%d expired results kept", p.Staged())
	}
	collect()
	if p.Staged() != 1 || read(young) != providerv1.ErrorReason_ERROR_REASON_NOT_FOUND {
		t.Fatalf("%d staged", p.Staged())
	}
}
