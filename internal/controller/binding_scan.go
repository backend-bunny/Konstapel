package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// scanReady is the binding's ScanReady condition (design 4D): nil while the
// binding does not enable scans, False with PreviousScanUnterminated while
// its previous scan is not known to have stopped at the provider and no
// acknowledgement names it (owner decision 2026-12-05), False with a
// ScanRefusalReason while its enabled authorization cannot currently be
// honored, False with DispatchUnavailable when only this controller's scan
// dispatch is off (the default), True otherwise.
// Admission cannot see registrations, so the controller reports it. It
// never contacts a provider: each run's freeze also checks the endpoint's
// check kinds and the input's bounds, and refuses the run's scan itself.
func (r *BindingReconciler) scanReady(ctx context.Context, b *v1alpha1.ComplianceBinding, br targeting.BindingResult, snap bindingInput) (*metav1.Condition, error) {
	block := scanBlock(b)
	if block == nil || block.Mode != v1alpha1.ScanModeEnabled {
		return nil, nil
	}
	c := &metav1.Condition{Type: v1alpha1.ConditionScanReady, Status: metav1.ConditionFalse, ObservedGeneration: b.Generation}
	no := func(reason v1alpha1.ScanRefusalReason, format string, a ...any) (*metav1.Condition, error) {
		c.Reason, c.Message = string(reason), truncate(fmt.Sprintf(format, a...))
		return c, nil
	}
	// The previous scan's termination comes first: it holds back every
	// later scan, whatever else changes, until it is resolved.
	acknowledged := ""
	if b.Status.Assessment != nil && b.Status.Assessment.ScanReservation != nil && b.Status.Assessment.ScanReservation.Termination != nil {
		held := b.Status.Assessment.ScanReservation
		t := held.Termination
		if t.State == v1alpha1.ScanTerminationUnconfirmed {
			if acknowledgement(b, held, scanTermination{state: t.State, reason: t.Reason, operationID: t.OperationID}) == nil {
				op := "no operation identity was recorded, so the acknowledgement names runUID only"
				if t.OperationID != "" {
					op = "the acknowledgement names runUID and termination.operationID"
				}
				c.Reason = v1alpha1.ReasonPreviousScanUnterminated
				c.Message = truncate(fmt.Sprintf("the binding's previous scan (status.assessment.scanReservation, run UID %s reserved at %s) is not known to have stopped at the provider (termination Unconfirmed: %s); its deadline passing does not establish that it stopped, so no further scan starts until the provider confirms it or a compliance administrator names that scan in spec.assessment.scan.acknowledgedUnconfirmedScan (%s)",
					held.RunUID, held.ReservedAt.UTC().Format(time.RFC3339), t.Reason, op))
				return c, nil
			}
			acknowledged = fmt.Sprintf("; the previous scan (run UID %s) is not known to have stopped, and spec.assessment.scan.acknowledgedUnconfirmedScan acknowledges it", held.RunUID)
		}
	}
	contract := ""
	if snap.content != nil {
		contract = snap.content.Bundle.Provider
	}
	switch {
	case snap.content == nil:
		return no(v1alpha1.ScanRefusedContractMismatch, "the binding resolves no content, so no content selects the pinned %s", block.Contract)
	case contract != string(block.Contract):
		if contract == "" {
			contract = "the built-in default provider"
		}
		return no(v1alpha1.ScanRefusedContractMismatch, "the binding's content selects %s, not the pinned %s", contract, block.Contract)
	case r.Providers == nil || !r.Providers.External:
		return no(v1alpha1.ScanRefusedProviderUnavailable, "registered external providers are not enabled on this controller")
	}
	sel, serr, err := r.Providers.Resolve(ctx, contract)
	switch {
	case err != nil:
		return nil, err
	case serr != nil:
		return no(v1alpha1.ScanRefusedProviderUnavailable, "%s", serr.Message)
	case sel.External == nil:
		return no(v1alpha1.ScanRefusedNotAvailable, "provider %s is built into Konstapel and serves no scans", contract)
	case !sel.External.Allows(v1alpha1.ProviderCapabilityScan):
		return no(v1alpha1.ScanRefusedNotAvailable, "registration %s does not allow Scan", sel.External.Registration)
	}
	ap := &v1alpha1.AssessmentProvider{}
	switch err := r.Providers.Reader.Get(ctx, client.ObjectKey{Name: sel.External.Registration}, ap); {
	case apierrors.IsNotFound(err):
		return no(v1alpha1.ScanRefusedProviderUnavailable, "registration %s no longer exists", sel.External.Registration)
	case err != nil:
		return nil, err
	}
	if !external.ServesScan(ap) {
		return no(v1alpha1.ScanRefusedNotAvailable, "the endpoint of registration %s was not observed serving Scan", ap.Name)
	}
	var checks []string
	for _, ct := range br.Contributions {
		checks = append(checks, ct.Policy)
	}
	for _, ck := range block.Checks {
		if !slices.Contains(checks, string(ck)) {
			return no(v1alpha1.ScanRefusedUnknownCheck, "check %s is not a check the binding's content selects for %s", ck, block.Contract)
		}
	}
	if block.Targets == nil {
		return no(v1alpha1.ScanRefusedNoTargets, "the scan has no namespace selector")
	}
	nsSel, err := block.Targets.NamespaceSelector.AsSelector()
	if err != nil {
		return no(v1alpha1.ScanRefusedNoTargets, "the scan namespace selector is invalid: %s", err)
	}
	nsLabels := map[string]labels.Set{}
	for _, ns := range snap.in.Namespaces {
		nsLabels[string(ns.UID)] = labels.Set(ns.Labels)
	}
	n := 0
	for _, t := range br.Targets {
		if nsSel.Matches(nsLabels[string(t.UID)]) {
			n++
		}
	}
	if n == 0 {
		return no(v1alpha1.ScanRefusedNoTargets, "the scan namespace selector selects none of the binding's %d target namespaces", len(br.Targets))
	}
	if !r.Providers.ScanDispatch {
		// Everything else is ready: only this controller's dispatch is
		// missing, so the authorization is reported unchanged.
		c.Reason = v1alpha1.ReasonScanDispatchUnavailable
		c.Message = truncate(fmt.Sprintf("scans of %s through registration %s (revision %d) are authorized for %d of the binding's %d target namespaces, but this controller does not dispatch scans (scan dispatch is off unless it runs with the experimental --experimental-scan-dispatch flag, until scan completion is accepted); runs record their scans not performed",
			block.Contract, ap.Name, ap.Generation, n, len(br.Targets)))
		return c, nil
	}
	c.Status, c.Reason = metav1.ConditionTrue, v1alpha1.ReasonScanReady
	c.Message = truncate(fmt.Sprintf("scans of %s through registration %s (revision %d) are authorized for %d of the binding's %d target namespaces; each run re-checks them before Start%s",
		block.Contract, ap.Name, ap.Generation, n, len(br.Targets), acknowledged))
	return c, nil
}
