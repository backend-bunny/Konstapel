package external

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Scan dispatch (add-external-assessment-providers design 4E, task 4.1.2):
// the host side of Start. A run's scan is frozen to a registration; before
// every Start the host checks that the registration still accepts it
// (Dispatchable), then sends exactly the staged scan input under the run's
// one ScanKey (StartScan). Get, Cancel and the scan's result are task 4.3.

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
