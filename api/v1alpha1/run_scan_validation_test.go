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
