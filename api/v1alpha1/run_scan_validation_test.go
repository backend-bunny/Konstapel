package v1alpha1_test

import (
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

// add-external-assessment-providers 4.1.2: a run's status.scan is
// additive and controller-owned. Its frozen settings are written once,
// dispatch and the operation are written once each, it is never removed,
// and an Authorized scan carries every setting while any other carries a
// reason and no dispatch.
func TestRunScanStatusIsWrittenOnce(t *testing.T) {
	v := crdtest.Load(t, "../../config/crd/bases")["AssessmentRun"]
	digest := "sha256:" + strings.Repeat("a", 64)
	authorized := func(mutate ...func(map[string]any)) map[string]any {
		s := map[string]any{"authorization": "Authorized", "bindingGeneration": 3, "trigger": "Scheduled",
			"contract":     map[string]any{"name": "example-scan", "version": 1},
			"registration": map[string]any{"name": "scan", "uid": "uid-scan", "revision": 2, "releaseDigest": digest, "protocolRevision": 2},
			"checks":       []any{"posture"}, "limits": map[string]any{"timeout": "2h", "minInterval": "24h", "maxAttempts": 3},
			"scope":       map[string]any{"namespaces": 2, "workloads": 5, "sha256": strings.Repeat("b", 64)},
			"inputDigest": digest, "state": "Pending"}
		for _, m := range mutate {
			m(s)
		}
		return s
	}
	run := func(scan map[string]any) map[string]any {
		o := runWithIntent(t, nil)
		if scan != nil {
			o["status"] = map[string]any{"scan": scan}
		}
		return o
	}
	dispatched := func(s map[string]any) {
		s["dispatch"] = map[string]any{"reservedAt": "2026-12-04T10:00:00Z", "deadline": "2026-12-04T12:00:00Z"}
		s["operation"] = map[string]any{"id": "scan-0123abcd"}
		s["state"] = "Dispatched"
	}
	for name, o := range map[string]map[string]any{
		"absent":         run(nil),
		"authorized":     run(authorized()),
		"dispatched":     run(authorized(dispatched)),
		"waiting":        run(authorized(func(s map[string]any) { s["nextEligibleAt"] = "2026-12-04T10:00:30Z" })),
		"not authorized": run(map[string]any{"authorization": "NotAuthorized", "reason": "TriggerNotAuthorized", "bindingGeneration": 1, "trigger": "Request"}),
		"refused": run(map[string]any{"authorization": "Refused", "reason": "ContractMismatch", "bindingGeneration": 1, "trigger": "Scheduled",
			"contract": map[string]any{"name": "example-scan", "version": 1}, "limits": map[string]any{"timeout": "2h", "minInterval": "24h", "maxAttempts": 3}}),
		// Earlier builds gated dispatch behind the removed
		// --experimental-scan-dispatch flag (task 4.3.a): what they wrote
		// with the gate off stays valid, so its cancellation can advance.
		"not performed by an earlier gate-off build": run(authorized(func(s map[string]any) { s["state"] = "NotPerformed" })),
		"cancelled by an earlier gate-off build": run(authorized(dispatched, func(s map[string]any) {
			s["state"] = "Lost"
			s["cancellation"] = map[string]any{"state": "Requested", "cause": "DispatchUnavailable", "requestedAt": "2026-12-04T10:30:00Z", "attempts": 1,
				"lastAttemptAt": "2026-12-04T10:30:00Z"}
		})),
	} {
		if errs := v.Validate(o); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
	for name, o := range map[string]map[string]any{
		"authorized without input":  run(authorized(func(s map[string]any) { delete(s, "inputDigest") })),
		"authorized with a reason":  run(authorized(func(s map[string]any) { s["reason"] = "NoTargets" })),
		"refused with a dispatch":   run(map[string]any{"authorization": "Refused", "reason": "NoTargets", "bindingGeneration": 1, "trigger": "Scheduled", "dispatch": map[string]any{"reservedAt": "2026-12-04T10:00:00Z", "deadline": "2026-12-04T12:00:00Z"}}),
		"operation before dispatch": run(authorized(func(s map[string]any) { s["operation"] = map[string]any{"id": "scan-1"} })),
		"deadline before reservedAt": run(authorized(func(s map[string]any) {
			s["dispatch"] = map[string]any{"reservedAt": "2026-12-04T12:00:00Z", "deadline": "2026-12-04T10:00:00Z"}
		})),
		"unknown reason":       run(map[string]any{"authorization": "Refused", "reason": "Throttled", "bindingGeneration": 1, "trigger": "Scheduled"}),
		"unknown state":        run(authorized(func(s map[string]any) { s["state"] = "Running" })),
		"operation id pattern": run(authorized(dispatched, func(s map[string]any) { s["operation"] = map[string]any{"id": "scan 1; rm -rf"} })),
		"bad digest":           run(authorized(func(s map[string]any) { s["inputDigest"] = "sha256:xyz" })),
		"maxAttempts above 5":  run(authorized(func(s map[string]any) { s["limits"].(map[string]any)["maxAttempts"] = 6 })),
	} {
		if errs := v.Validate(o); len(errs) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	prev := run(authorized(dispatched))
	for name, c := range map[string]struct {
		next map[string]any
		want string
	}{
		"removed":             {runWithIntent(t, nil), "never removed"},
		"authorization":       {run(authorized(dispatched, func(s map[string]any) { s["authorization"] = "Refused"; s["reason"] = "NoTargets" })), "written once"},
		"binding generation":  {run(authorized(dispatched, func(s map[string]any) { s["bindingGeneration"] = 4 })), "written once"},
		"registration":        {run(authorized(dispatched, func(s map[string]any) { s["registration"].(map[string]any)["revision"] = 3 })), "written once"},
		"checks":              {run(authorized(dispatched, func(s map[string]any) { s["checks"] = []any{"posture", "other"} })), "written once"},
		"limits":              {run(authorized(dispatched, func(s map[string]any) { s["limits"].(map[string]any)["timeout"] = "3h" })), "written once"},
		"scope":               {run(authorized(dispatched, func(s map[string]any) { s["scope"].(map[string]any)["namespaces"] = 3 })), "written once"},
		"input digest":        {run(authorized(dispatched, func(s map[string]any) { s["inputDigest"] = "sha256:" + strings.Repeat("c", 64) })), "written once"},
		"dispatch rewritten":  {run(authorized(dispatched, func(s map[string]any) { s["dispatch"].(map[string]any)["reservedAt"] = "2026-12-04T10:00:01Z" })), "dispatch is written once"},
		"dispatch removed":    {run(authorized(dispatched, func(s map[string]any) { delete(s, "dispatch"); delete(s, "operation") })), "dispatch is written once"},
		"operation rewritten": {run(authorized(dispatched, func(s map[string]any) { s["operation"] = map[string]any{"id": "scan-other"} })), "operation is written once"},
	} {
		errs := v.ValidateUpdate(c.next, prev)
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, errs.ToAggregate())
		}
	}
	// Progress may change; the first write and unchanged rewrites pass.
	pending := run(authorized())
	for name, c := range map[string][2]map[string]any{
		"first write":   {pending, runWithIntent(t, nil)},
		"unchanged":     {prev, prev},
		"dispatched":    {prev, pending},
		"pending waits": {run(authorized(func(s map[string]any) { s["nextEligibleAt"] = "2026-12-04T10:00:30Z" })), pending},
		"revoked":       {run(authorized(func(s map[string]any) { s["state"] = "Revoked" })), pending},
	} {
		if errs := v.ValidateUpdate(c[0], c[1]); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
}

// add-external-assessment-providers 4.3 (design 4K): an Authorized scan's
// phase deadlines are frozen once and each later phase deadline written
// once, capped by the maximum; a cancellation is requested once, keeps its
// cause and request time, and its final state is never rewritten.
func TestRunScanDeadlinesAndCancellation(t *testing.T) {
	v := crdtest.Load(t, "../../config/crd/bases")["AssessmentRun"]
	digest := "sha256:" + strings.Repeat("a", 64)
	scan := func(mutate ...func(map[string]any)) map[string]any {
		s := map[string]any{"authorization": "Authorized", "bindingGeneration": 3, "trigger": "Scheduled",
			"contract":     map[string]any{"name": "example-scan", "version": 1},
			"registration": map[string]any{"name": "scan", "uid": "uid-scan", "revision": 2, "releaseDigest": digest, "protocolRevision": 2},
			"checks":       []any{"posture"}, "limits": map[string]any{"timeout": "2h", "minInterval": "24h", "maxAttempts": 3},
			"scope":       map[string]any{"namespaces": 2, "workloads": 5, "sha256": strings.Repeat("b", 64)},
			"inputDigest": digest, "state": "Dispatched",
			"dispatch":  map[string]any{"reservedAt": "2026-12-04T10:01:00Z", "deadline": "2026-12-04T12:01:00Z"},
			"operation": map[string]any{"id": "scan-0123abcd"},
			"deadlines": map[string]any{"collectionTimeout": "5m0s", "eligibility": "2026-12-04T10:05:00Z", "maximum": "2026-12-04T12:10:00Z"}}
		for _, m := range mutate {
			m(s)
		}
		return s
	}
	run := func(s map[string]any) map[string]any {
		o := runWithIntent(t, nil)
		o["status"] = map[string]any{"scan": s}
		return o
	}
	ended := func(s map[string]any) {
		s["state"] = "TimedOut"
		d := s["deadlines"].(map[string]any)
		d["scanEnded"], d["collection"] = "2026-12-04T12:01:00Z", "2026-12-04T12:06:00Z"
	}
	cancel := func(state string, extra ...string) func(map[string]any) {
		return func(s map[string]any) {
			c := map[string]any{"state": state, "cause": "ScanTimedOut", "requestedAt": "2026-12-04T12:01:30Z", "attempts": 1}
			for i := 0; i+1 < len(extra); i += 2 {
				c[extra[i]] = extra[i+1]
			}
			s["cancellation"] = c
		}
	}
	for name, o := range map[string]map[string]any{
		"frozen":      run(scan()),
		"ended":       run(scan(ended)),
		"requested":   run(scan(ended, cancel("Requested"))),
		"confirmed":   run(scan(ended, cancel("Confirmed", "operationState", "Canceled"))),
		"unconfirmed": run(scan(ended, cancel("Unconfirmed", "reason", "NoOperation"))),
	} {
		if errs := v.Validate(o); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
	for name, o := range map[string]map[string]any{
		"deadlines of a refused scan": run(map[string]any{"authorization": "Refused", "reason": "NoTargets", "bindingGeneration": 1, "trigger": "Scheduled",
			"deadlines": map[string]any{"collectionTimeout": "5m0s", "eligibility": "2026-12-04T10:05:00Z", "maximum": "2026-12-04T12:10:00Z"}}),
		"collection after maximum":     run(scan(ended, func(s map[string]any) { s["deadlines"].(map[string]any)["collection"] = "2026-12-04T12:11:00Z" })),
		"eligibility after maximum":    run(scan(func(s map[string]any) { s["deadlines"].(map[string]any)["eligibility"] = "2026-12-04T13:00:00Z" })),
		"unconfirmed without a reason": run(scan(ended, cancel("Unconfirmed"))),
		"confirmed without a state":    run(scan(ended, cancel("Confirmed"))),
		"unknown cause":                run(scan(ended, cancel("Requested"), func(s map[string]any) { s["cancellation"].(map[string]any)["cause"] = "Bored" })),
		"too many attempts":            run(scan(ended, cancel("Requested"), func(s map[string]any) { s["cancellation"].(map[string]any)["attempts"] = 6 })),
		"unknown state":                run(scan(ended, cancel("Stopped"))),
	} {
		if errs := v.Validate(o); len(errs) == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	for name, c := range map[string]struct {
		prev, next map[string]any
		want       string
	}{
		"deadlines removed":    {run(scan()), run(scan(func(s map[string]any) { delete(s, "deadlines") })), "written once"},
		"maximum moved":        {run(scan()), run(scan(func(s map[string]any) { s["deadlines"].(map[string]any)["maximum"] = "2026-12-04T13:10:00Z" })), "written once"},
		"collection timeout":   {run(scan()), run(scan(func(s map[string]any) { s["deadlines"].(map[string]any)["collectionTimeout"] = "10m0s" })), "written once"},
		"collection extended":  {run(scan(ended)), run(scan(ended, func(s map[string]any) { s["deadlines"].(map[string]any)["collection"] = "2026-12-04T12:08:00Z" })), "collection is written once"},
		"scan end moved":       {run(scan(ended)), run(scan(ended, func(s map[string]any) { s["deadlines"].(map[string]any)["scanEnded"] = "2026-12-04T12:02:00Z" })), "scanEnded is written once"},
		"cancellation removed": {run(scan(ended, cancel("Requested"))), run(scan(ended)), "requested once"},
		"cause rewritten":      {run(scan(ended, cancel("Requested"))), run(scan(ended, cancel("Requested"), func(s map[string]any) { s["cancellation"].(map[string]any)["cause"] = "ScanRevoked" })), "requested once"},
		"unconfirmed reopened": {run(scan(ended, cancel("Unconfirmed", "reason", "Uncertain"))), run(scan(ended, cancel("Requested"))), "final state is kept"},
		"confirmed rewritten":  {run(scan(ended, cancel("Confirmed", "operationState", "Canceled"))), run(scan(ended, cancel("Unconfirmed", "reason", "Uncertain"))), "final state is kept"},
	} {
		errs := v.ValidateUpdate(c.next, c.prev)
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, errs.ToAggregate())
		}
	}
	for name, c := range map[string][2]map[string]any{
		"collection entered":    {run(scan(ended)), run(scan())},
		"cancel requested":      {run(scan(ended, cancel("Requested"))), run(scan(ended))},
		"cancel confirmed":      {run(scan(ended, cancel("Confirmed", "operationState", "Canceled"))), run(scan(ended, cancel("Requested")))},
		"cancel unconfirmed":    {run(scan(ended, cancel("Unconfirmed", "reason", "AttemptsExhausted"))), run(scan(ended, cancel("Requested")))},
		"completed":             {run(scan(ended, func(s map[string]any) { s["state"] = "Completed" })), run(scan(ended, func(s map[string]any) { s["state"] = "Retrieved" }))},
		"deadlines added later": {run(scan()), run(scan(func(s map[string]any) { delete(s, "deadlines") }))},
	} {
		if errs := v.ValidateUpdate(c[0], c[1]); len(errs) > 0 {
			t.Errorf("%s rejected: %v", name, errs.ToAggregate())
		}
	}
}
