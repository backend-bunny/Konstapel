package v1alpha1_test

import (
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

// Owner decision 2026-12-05 (add-external-assessment-providers task 4.3):
// a binding's scan reservation records, once, whether its scan is known to
// have stopped at the provider, and the reservation that replaces one
// whose termination is unconfirmed records the acknowledgement it relied
// on. Only compliance administrators write the acknowledgement (binding
// spec, TestOnlyComplianceAdministratorsAuthorizeScans) and only the
// controller writes the reservation (binding status).
func TestScanReservationRecordsTerminationOnce(t *testing.T) {
	v := crdtest.Load(t, "../../config/crd/bases")["ComplianceBinding"]
	withStatus := func(reservation string) map[string]any {
		o := obj(t, scanBinding)
		mergePatch(t, o, `{"status": {"assessment": {"scanReservation": `+reservation+`}}}`)
		return o
	}
	const held = `{"runUID": "uid-run-1", "runName": "run-1", "reservedAt": "2026-12-05T10:00:00Z", "deadline": "2026-12-05T12:00:00Z"`
	termination := func(state, reason, op string) string {
		s := `, "termination": {"state": "` + state + `", "reason": "` + reason + `", "observedAt": "2026-12-05T12:05:00Z"`
		if op != "" {
			s += `, "operationID": "` + op + `"`
		}
		return s + `}`
	}
	ack := `, "acknowledgedUnconfirmedScan": {"runUID": "uid-run-0", "operationID": "scan-0", "bindingGeneration": 4}`
	for name, r := range map[string]string{
		"in progress":         held + `}`,
		"unconfirmed":         held + termination("Unconfirmed", "Unreachable", "scan-1") + `}`,
		"run deleted":         held + termination("Unconfirmed", "RunDeleted", "") + `}`,
		"confirmed":           held + termination("Confirmed", "CancelConfirmed", "scan-1") + `}`,
		"not dispatched":      held + termination("Confirmed", "NotDispatched", "") + `}`,
		"acknowledged before": held + ack + `}`,
	} {
		if errs := v.Validate(withStatus(r)); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
	for name, r := range map[string]string{
		"confirmed by a cancellation reason": held + termination("Confirmed", "Unreachable", "") + `}`,
		"unconfirmed by a terminal state":    held + termination("Unconfirmed", "ProviderTerminal", "scan-1") + `}`,
		"unknown reason":                     held + termination("Unconfirmed", "DeadlinePassed", "") + `}`,
		"unknown state":                      held + termination("Stopped", "CancelConfirmed", "") + `}`,
		"bad operation identity":             held + termination("Unconfirmed", "Unreachable", "-x") + `}`,
		"acknowledgement without generation": held + `, "acknowledgedUnconfirmedScan": {"runUID": "uid-run-0"}}`,
	} {
		if errs := v.Validate(withStatus(r)); len(errs) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	unconfirmed := withStatus(held + termination("Unconfirmed", "Unreachable", "scan-1") + `}`)
	for name, c := range map[string]struct {
		prev, next map[string]any
		want       string
	}{
		"termination removed":         {unconfirmed, withStatus(held + `}`), "recorded once"},
		"unconfirmed rewritten":       {unconfirmed, withStatus(held + termination("Confirmed", "CancelConfirmed", "scan-1") + `}`), "recorded once"},
		"acknowledgement added later": {withStatus(held + `}`), withStatus(held + ack + `}`), "recorded with the reservation"},
		"acknowledgement removed":     {withStatus(held + ack + `}`), withStatus(held + `}`), "recorded with the reservation"},
	} {
		errs := v.ValidateUpdate(c.next, c.prev)
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, errs.ToAggregate())
		}
	}
	for name, c := range map[string][2]map[string]any{
		"termination recorded": {unconfirmed, withStatus(held + `}`)},
		"next reservation":     {withStatus(`{"runUID": "uid-run-2", "reservedAt": "2026-12-05T13:00:00Z"` + ack + `}`), unconfirmed},
	} {
		if errs := v.ValidateUpdate(c[0], c[1]); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}

	// Only the binding carries the acknowledgement: requests and runs
	// cannot name, and so cannot release, an unconfirmed scan.
	crds := crdtest.Load(t, "../../config/crd/bases")
	for kind, path := range map[string][]string{"AssessmentRequest": {"spec"}, "AssessmentRun": {"spec"}, "AssessmentProvider": {"spec"}} {
		if _, has := property(t, crds[kind].Schema(), path...).Properties["acknowledgedUnconfirmedScan"]; has {
			t.Errorf("%s %s accepts an acknowledgement", kind, strings.Join(path, "."))
		}
	}
	if _, has := property(t, crds["ComplianceBinding"].Schema(), "spec", "assessment", "scan").Properties["acknowledgedUnconfirmedScan"]; !has {
		t.Error("the binding's scan block has no acknowledgement")
	}
}
