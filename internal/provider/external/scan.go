package external

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Scan dispatch (add-external-assessment-providers design 4E, task 4.1.2)
// and completion (design 4K, task 4.3): the host side of Start, Get,
// Cancel and the scan's result. A run's scan is frozen to a registration;
// before every Start the host checks that the registration still accepts
// it (Dispatchable), then sends exactly the staged scan input under the
// run's one ScanKey (StartScan). Get and Cancel (GetScan, CancelScan) reach
// a frozen operation also when the registration no longer accepts new
// requests. A succeeded operation's result is read through the durable
// transfer of Decision 13 (RetrieveScanResult) and becomes the run's
// collection result (ScanCollection), attributed like a Collect result
// against the run's frozen inventory, but only for the part of it the scan
// was authorized for (ScanPartition, AttributeWithin).

// DispatchReason is why a frozen scan may not be dispatched any more.
type DispatchReason string

const (
	// DispatchRegistrationRemoved: the registration no longer exists.
	DispatchRegistrationRemoved DispatchReason = "RegistrationRemoved"
	// DispatchRegistrationReplaced: the name is now another registration.
	DispatchRegistrationReplaced DispatchReason = "RegistrationReplaced"
	// DispatchRegistrationChanged: the registration's configuration
	// revision is not the frozen one.
	DispatchRegistrationChanged DispatchReason = "RegistrationChanged"
	// DispatchProviderDisabled: newRequests is Disabled or the
	// registration is being deleted.
	DispatchProviderDisabled DispatchReason = "ProviderDisabled"
	// DispatchScanNotAllowed: the registration no longer allows Scan.
	DispatchScanNotAllowed DispatchReason = "ScanNotAllowed"
	// DispatchNotReady: its status does not show it Ready, serving Scan,
	// for its revision within the maximum status age.
	DispatchNotReady DispatchReason = "NotReady"
)

// DispatchError is why a frozen scan may not be dispatched.
type DispatchError struct {
	Reason  DispatchReason
	Message string
}

func (e *DispatchError) Error() string { return string(e.Reason) + ": " + e.Message }

// Dispatchable reports whether a scan frozen to f may send Start with the
// registration as it is now (current, nil when gone): it still has the
// frozen UID and configuration revision, has newRequests Enabled and is not
// being deleted, allows Scan, and its status shows it Ready, compatible and
// observed serving Scan for that revision within maxAge of now. Unlike
// Continue, a disabled provider or a newer revision stops it: freezing
// never bypasses a later disablement (design 4E). Collection, result
// handoff and cancellation of existing work use Continue.
func (f Frozen) Dispatchable(current *v1alpha1.AssessmentProvider, builtIn *provider.Registry, now time.Time, maxAge time.Duration) error {
	fail := func(reason DispatchReason, format string, a ...any) error {
		return &DispatchError{Reason: reason, Message: fmt.Sprintf(format, a...)}
	}
	switch {
	case current == nil:
		return fail(DispatchRegistrationRemoved, "registration %s (uid %s) of %s no longer exists", f.Registration, f.UID, f.Contract())
	case string(current.UID) != f.UID:
		return fail(DispatchRegistrationReplaced, "registration %s is now uid %s; the scan is frozen to uid %s", f.Registration, current.UID, f.UID)
	case current.Generation != f.Revision:
		return fail(DispatchRegistrationChanged, "registration %s is at revision %d; the scan is frozen to revision %d", f.Registration, current.Generation, f.Revision)
	case !enabledForNew(current):
		return fail(DispatchProviderDisabled, "registration %s has newRequests Disabled or is being deleted", f.Registration)
	case !slices.Contains(current.Spec.Capabilities, v1alpha1.ProviderCapabilityScan) || !f.Allows(v1alpha1.ProviderCapabilityScan):
		return fail(DispatchScanNotAllowed, "registration %s does not allow Scan", f.Registration)
	}
	if err := f.Continue(current, v1alpha1.ProviderCapabilityScan); err != nil {
		return fail(DispatchRegistrationChanged, "%s", err.Error())
	}
	// The selection rules of new work, for this registration alone: another
	// Enabled registration of the contract never revokes a frozen scan.
	cat, err := NewCatalog(CatalogOptions{BuiltIn: builtIn, External: true, Registrations: []v1alpha1.AssessmentProvider{*current}, Now: now, MaxStatusAge: maxAge})
	if err != nil {
		return err
	}
	if _, serr := cat.Resolve(f.Contract(), v1alpha1.ProviderCapabilityScan); serr != nil {
		return fail(DispatchNotReady, "%s", serr.Message)
	}
	return nil
}

// ServesScan reports whether a registration's status shows its endpoint
// serving Scan, as the probe observed it for its current revision.
func ServesScan(ap *v1alpha1.AssessmentProvider) bool {
	id := ap.Status.Identity
	return ap.Status.ObservedGeneration == ap.Generation && id != nil && slices.Contains(id.Capabilities, v1alpha1.ProviderCapabilityScan)
}

// DescribeScan connects to f's source endpoint and returns its checked
// description and the negotiated protocol limits, for a scan's freeze:
// which check kinds it describes and how many subjects one input may have.
func DescribeScan(ctx context.Context, d *Dialer, f Frozen) (*providerv1.DescribeResponse, *providerv1.Limits, error) {
	conn, err := d.Connect(ctx, f)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.Description, conn.Client.Limits(), nil
}

// StartScan sends one Start for a frozen scan: the staged canonical input
// under key, with the input's namespace subjects as the scope and the
// frozen deadline. The input must be scan input version 1 whose digest is
// the key's; the kit refuses anything else before sending. It returns the
// provider's checked operation or the error: a *Problem when the endpoint
// could not be reached or no longer describes the frozen identity, or the
// kit's error otherwise (providerkit.ReasonOf classifies it).
func StartScan(ctx context.Context, d *Dialer, f Frozen, key *providerv1.ScanKey, input []byte, deadline time.Time) (*providerv1.Operation, error) {
	in, err := providerkit.ParseScanInput(input, 0)
	if err != nil {
		return nil, err
	}
	conn, err := d.Connect(ctx, f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.Client.Start(ctx, key, in.Scope(), input, deadline)
}

// GetScan sends Get for a frozen scan's operation and returns its checked
// state. It needs no new-request permission: polling a recorded operation
// continues frozen work (Frozen.Continue is the caller's check).
func GetScan(ctx context.Context, d *Dialer, f Frozen, operationID string) (*providerv1.Operation, error) {
	conn, err := d.Connect(ctx, f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.Client.Get(ctx, operationID)
}

// CancelScan sends Cancel for a frozen scan's operation and returns its
// checked state after the request. Cancel is idempotent and reaches a
// registration whose new requests are disabled (design 4H).
func CancelScan(ctx context.Context, d *Dialer, f Frozen, operationID string) (*providerv1.Operation, error) {
	conn, err := d.Connect(ctx, f)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.Client.Cancel(ctx, operationID)
}

// RetrieveScanResult reads a succeeded scan's result (ref, from its checked
// operation) by deadline, within the stricter of the host's collection
// limits and the provider's, through the durable transfer st exactly as
// Collect reads its result: the reference is recorded before a byte is
// read, an interrupted stream resumes at the recorded offset (at most
// MaxTransferAttempts reads), and the bytes are returned only once the
// complete transfer has the reference's size and digest, is a well-formed
// CollectionResult and reads back as a capture of f. A recorded transfer
// of another result is not replaced. Every failure other than ctx ending
// is a Stop: nothing partial or unverified is returned.
func RetrieveScanResult(ctx context.Context, d *Dialer, f Frozen, ref *providerv1.ResultReference, limits provider.Limits, deadline time.Time, st Transfers) ([]byte, *Stop, error) {
	if err := limits.Validate(); err != nil {
		return nil, nil, err
	}
	stop := func(reason StopReason, format string, a ...any) ([]byte, *Stop, error) {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("external %s scan result: %w", f.Contract(), ctx.Err())
		}
		if !time.Now().Before(deadline) || reason == StopDeadline {
			reason, format, a = StopDeadline, "the scan result was not retrieved by the scan deadline %s (%s)", []any{deadline.UTC().Format(time.RFC3339), fmt.Sprintf(format, a...)}
		}
		return nil, &Stop{Reason: reason, Message: bound(fmt.Sprintf(format, a...), 512)}, nil
	}
	if ref == nil {
		return stop(StopMalformed, "the succeeded operation has no result")
	}
	cctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	t, err := st.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("external %s scan result: recorded transfer: %w", f.Contract(), err)
	}
	switch {
	case t == nil:
		t = &Transfer{Reference: ref}
		if err := st.Save(t); err != nil {
			return nil, nil, fmt.Errorf("external %s scan result: record result %s: %w", f.Contract(), ref.GetResultId(), err)
		}
	case t.Reference.GetResultId() != ref.GetResultId() || t.Reference.GetSha256() != ref.GetSha256() || t.Reference.GetSizeBytes() != ref.GetSizeBytes():
		return stop(StopMalformed, "the operation now reports another result than the recorded one")
	}
	dd := *d
	dd.Limits.Protocol = providerkit.NegotiateLimits(d.Limits.Protocol, collectionLimits(limits))
	conn, err := dd.Connect(cctx, f)
	if err != nil {
		var p *Problem
		if errors.As(err, &p) && p.Condition == v1alpha1.ProviderConditionCompatible {
			return stop(StopIncompatible, "%s", p.Error())
		}
		return stop(StopUnavailable, "%s", bound(err.Error(), 512))
	}
	data, _, conn, err := transfer(ctx, cctx, &dd, f, conn, st, t)
	defer func() { _ = conn.Close() }()
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("external %s scan result: %w", f.Contract(), ctx.Err())
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return stop(StopDeadline, "ReadResult: %s", bound(err.Error(), 512))
		}
		return stop(stopReason(err), "ReadResult: %s", bound(err.Error(), 512))
	}
	capture, err := collector.EncodeEnvelope(f.captureHeader(), data)
	if err == nil {
		_, err = collector.ReadCapture(capture, f.CaptureReaders())
	}
	if err != nil {
		return stop(StopMalformed, "the scan result does not read back as a capture: %s", bound(err.Error(), 256))
	}
	return data, nil, nil
}

// ScanPartition is the part of inv that the frozen scan input in was
// authorized for: inv's subjects that are subjects of in, in inv's order,
// each with those of its checks that in expects for it. A scan narrower
// than its run (its namespace selector or checks) has a partition smaller
// than inv; one that covers the run has inv's subjects and checks.
func ScanPartition(inv Inventory, in *providerkit.ScanInput) Inventory {
	scanned := map[string][]string{}
	for _, s := range in.Subjects {
		scanned[s.UID] = s.Checks
	}
	out := Inventory{Scope: provider.Scope{Cluster: inv.Scope.Cluster}, Subjects: []Subject{}, Supplements: inv.Supplements, CheckKinds: slices.Clone(inv.CheckKinds)}
	namespaces := map[string]bool{}
	for _, s := range inv.Subjects {
		checks, ok := scanned[s.UID]
		if !ok {
			continue
		}
		sub := s
		sub.Checks = []string{}
		for _, c := range s.Checks {
			if slices.Contains(checks, c) {
				sub.Checks = append(sub.Checks, c)
			}
		}
		out.Subjects = append(out.Subjects, sub)
		namespaces[s.NamespaceUID] = true
	}
	for _, n := range inv.Scope.Namespaces {
		if namespaces[n.UID] {
			out.Scope.Namespaces = append(out.Scope.Namespaces, n)
		}
	}
	return out
}

// Expectations counts inv's expected observations.
func (inv Inventory) Expectations() int {
	n := 0
	for _, s := range inv.Subjects {
		n += len(s.Checks)
	}
	return n
}

// ScanCollection is the collection of a retrieved scan result (payload,
// verified by RetrieveScanResult against ref): its capture document for
// f and its attribution against the run's frozen inventory inv within
// the scan's partition of it (ScanPartition, AttributeWithin), so the scan
// counts as evidence only for what it was authorized to scan. The
// inventory is the denominator: expectations outside the scan's scope
// stay missing, and items the provider reports for them are withheld with
// an OutsideScanScope diagnostic (add-narrow-scan-combined-evidence task
// 2.1). within must be a partition of inv.
func ScanCollection(f Frozen, inv, within Inventory, ref *providerv1.ResultReference, payload []byte) (*Collection, error) {
	if ref == nil || uint64(len(payload)) != ref.GetSizeBytes() || providerkit.Digest(payload) != ref.GetSha256() {
		return nil, errors.New("the scan result is not the recorded reference's bytes")
	}
	if err := partitionOf(inv, within); err != nil {
		return nil, err
	}
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		return nil, err
	}
	capture, err := collector.EncodeEnvelope(f.captureHeader(), payload)
	if err == nil {
		_, err = collector.ReadCapture(capture, f.CaptureReaders())
	}
	if err != nil {
		return nil, err
	}
	c := &Collection{Frozen: f, Inventory: inv.clone(), Result: ref, Payload: payload, Capture: capture, Limitations: slices.Clone(ref.GetLimitations())}
	c.Attribution = AttributeWithin(c.Inventory, within, res)
	return c, nil
}

// partitionOf reports why within is not a partition of inv: a subject
// that is not inv's, or a check not expected for it.
func partitionOf(inv, within Inventory) error {
	expected := map[string][]string{}
	for _, s := range inv.Subjects {
		expected[s.UID] = s.Checks
	}
	for _, s := range within.Subjects {
		checks, ok := expected[s.UID]
		if !ok {
			return fmt.Errorf("the scan's subject %s is not a subject of the run's inventory", s.UID)
		}
		for _, c := range s.Checks {
			if !slices.Contains(checks, c) {
				return fmt.Errorf("the scan's check %s of subject %s is not expected by the run's inventory", c, s.UID)
			}
		}
	}
	return nil
}

// RevokesScan reports why the registration as it is now (current, nil when
// gone) revokes a scan of f whose operation already runs, or nil (design
// 4H): removed, replaced, new requests disabled or being deleted, Scan
// removed from its capabilities, or an identity Continue rejects. Unlike
// Dispatchable, a registration that is only not Ready or at a newer
// revision that keeps the frozen release does not revoke running work:
// Get and Cancel still reach it.
func (f Frozen) RevokesScan(current *v1alpha1.AssessmentProvider) error {
	fail := func(reason DispatchReason, format string, a ...any) error {
		return &DispatchError{Reason: reason, Message: fmt.Sprintf(format, a...)}
	}
	switch {
	case current == nil:
		return fail(DispatchRegistrationRemoved, "registration %s (uid %s) of %s no longer exists", f.Registration, f.UID, f.Contract())
	case string(current.UID) != f.UID:
		return fail(DispatchRegistrationReplaced, "registration %s is now uid %s; the scan is frozen to uid %s", f.Registration, current.UID, f.UID)
	case !enabledForNew(current):
		return fail(DispatchProviderDisabled, "registration %s has newRequests Disabled or is being deleted", f.Registration)
	case !slices.Contains(current.Spec.Capabilities, v1alpha1.ProviderCapabilityScan):
		return fail(DispatchScanNotAllowed, "registration %s no longer allows Scan", f.Registration)
	}
	if err := f.Continue(current, v1alpha1.ProviderCapabilityScan); err != nil {
		return fail(DispatchRegistrationChanged, "%s", err.Error())
	}
	return nil
}
