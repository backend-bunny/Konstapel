//go:build live

package controller

// Live binding scan authorization API (add-external-assessment-providers
// 4.1.1, design 4A, 4B, 4G, 4I), against the real API server with the
// generated CRDs and the shipped roles:
//   - the API server defaults an enabled block (triggers [Scheduled],
//     timeout 2h, minInterval 24h, maxAttempts 3) and rejects invalid blocks
//     with field-specific errors (missing contract, selector or limits, a
//     bare contract name, repeated triggers, out-of-bound limits);
//   - execution configuration (images, commands, credentials, service
//     accounts, regions, provider parameters) is an unknown field: strict
//     field validation rejects it, and under Warn it is pruned, never
//     stored; AssessmentRequest and AssessmentRun specs have no scan field
//     and are handled the same way;
//   - only konstapel-compliance-admin creates, updates and patches bindings
//     and so sets the block: the requester, the provider administrator and
//     viewer, the operator, the compliance viewer, the controller, an
//     unbound user and users of the built-in admin, edit and view roles (in
//     a namespace and cluster-wide) are denied (real requests and
//     SubjectAccessReview);
//   - the acknowledgement of an unconfirmed scan (owner decision
//     2026-12-05) is validated with the block, and only the compliance
//     admin sets it; only the controller records a reservation's
//     termination, once;
//   - only the controller writes binding status (the scan reservation) and
//     run status (status.scan); status sent through the main resource is
//     ignored. A run's frozen status.scan settings, dispatch and operation
//     are written once and status.scan is never removed (4.1.2).
// The API server's responses are kept as evidence. A scan-only edit keeping
// the epoch and engine policies is TestLiveEnforcementEpoch. Run through
// scripts/targeting-live.sh (acceptance group "admission").

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

func TestLiveBindingScanAPI(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	const (
		ns, teamNS                                 = "konstapel-system", "scan-live-team"
		complianceAdmin, complianceViewer          = "scan-compliance-admin", "scan-compliance-viewer"
		providerAdmin, providerViewer              = "scan-provider-admin", "scan-provider-viewer"
		operator, nobody                           = "scan-assessment-operator", "scan-nobody"
		teamAdmin, teamEditor, teamViewer          = "scan-team-admin", "scan-team-editor", "scan-team-viewer"
		clusterAdmin, clusterEditor, clusterViewer = "scan-cluster-namespace-admin", "scan-cluster-editor", "scan-cluster-viewer"
		team                                       = "system:serviceaccount:scan-live-team:dev"
		controllerUser                             = "system:serviceaccount:konstapel-system:scan-live-controller"
	)
	_ = l.c.Create(l.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	teamNamespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamNS}}
	if err := l.c.Create(l.ctx, teamNamespace); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), teamNamespace) })

	// Shipped roles under test-owned names; rules and labels unchanged.
	suffix := func(u *unstructured.Unstructured) { u.SetName(u.GetName() + "-scan-live") }
	for _, f := range []string{"compliance-admin", "compliance-viewer", "assessment-providers", "assessment-operator", "assessment-requester", "exception-editor", "controller-assessments"} {
		l.applyManifests("../../config/rbac/"+f+".yaml", suffix)
	}
	l.applyManifests("../../config/rbac/controller/role.yaml", suffix)
	shipped := func(name string) rbacv1.RoleRef {
		return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name + "-scan-live"}
	}
	builtIn := func(name string) rbacv1.RoleRef {
		return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name}
	}
	l.bind("scan-live-compliance-admin", complianceAdmin, shipped("konstapel-compliance-admin"), "")
	l.bind("scan-live-compliance-viewer", complianceViewer, shipped("konstapel-compliance-viewer"), "")
	l.bind("scan-live-provider-admin", providerAdmin, shipped("konstapel-assessment-provider-admin"), "")
	l.bind("scan-live-provider-viewer", providerViewer, shipped("konstapel-assessment-provider-viewer"), "")
	l.bind("scan-live-operator", operator, shipped("konstapel-assessment-operator"), "")
	l.bind("scan-live-team-requester", team, shipped("konstapel-assessment-requester"), teamNS)
	l.bind("scan-live-team-exceptions", team, shipped("konstapel-exception-editor"), teamNS)
	l.bind("scan-live-team-admin", teamAdmin, builtIn("admin"), teamNS)
	l.bind("scan-live-team-editor", teamEditor, builtIn("edit"), teamNS)
	l.bind("scan-live-team-viewer", teamViewer, builtIn("view"), teamNS)
	// Cluster-wide bindings of the built-in namespace roles: they would
	// reach bindings only through aggregation.
	l.bind("scan-live-cluster-namespace-admin", clusterAdmin, builtIn("admin"), "")
	l.bind("scan-live-cluster-editor", clusterEditor, builtIn("edit"), "")
	l.bind("scan-live-cluster-viewer", clusterViewer, builtIn("view"), "")
	l.bind("scan-live-controller", controllerUser, shipped("konstapel-controller"), "")
	l.bind("scan-live-controller-assessments", controllerUser, shipped("konstapel-controller-assessments"), "")

	authenticated := []string{"system:authenticated"}
	groupsOf := func(who string) []string {
		switch who {
		case team:
			return []string{"system:serviceaccounts", "system:serviceaccounts:" + teamNS, "system:authenticated"}
		case controllerUser:
			return []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}
		}
		return authenticated
	}
	denied := []string{team, teamAdmin, teamEditor, teamViewer, clusterAdmin, clusterEditor, clusterViewer,
		providerAdmin, providerViewer, operator, complianceViewer, nobody, controllerUser}
	clients := map[string]client.Client{complianceAdmin: l.as(complianceAdmin, authenticated...)}
	for _, who := range denied {
		clients[who] = l.as(who, groupsOf(who)...)
	}
	adminC, ctlC := clients[complianceAdmin], clients[controllerUser]

	binding := func(name string, scan map[string]any) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(), "kind": "ComplianceBinding",
			"metadata": map[string]any{"name": name},
			"spec": map[string]any{"profileRef": map[string]any{"name": "scan-live-baseline"}, "mode": "Audit",
				"namespaceSelector": map[string]any{"matchLabels": map[string]any{"scan-live.konstapel.dev/none": "true"}}},
		}}
		if scan != nil {
			if err := unstructured.SetNestedField(u.Object, scan, "spec", "assessment", "scan"); err != nil {
				t.Fatal(err)
			}
		}
		return u
	}
	enabled := func(extra map[string]any) map[string]any {
		s := map[string]any{"mode": "Enabled", "contract": "example-scan/v1",
			"targets": map[string]any{"namespaceSelector": map[string]any{}}, "limits": map[string]any{}}
		for k, v := range extra {
			if v == nil {
				delete(s, k)
			} else {
				s[k] = v
			}
		}
		return s
	}
	t.Cleanup(func() {
		var list v1alpha1.ComplianceBindingList
		_ = l.c.List(context.Background(), &list)
		for i := range list.Items {
			if strings.HasPrefix(list.Items[i].Name, "scan-live-") {
				_ = l.c.Delete(context.Background(), &list.Items[i])
			}
		}
	})
	denials := map[string]string{}
	deny := func(what string, err error, ok func(error) bool, contains ...string) {
		t.Helper()
		if err == nil || !ok(err) {
			t.Fatalf("%s: want a denial, got %v", what, err)
		}
		for _, c := range contains {
			if !strings.Contains(err.Error(), c) {
				t.Fatalf("%s: want a denial containing %q, got %v", what, c, err)
			}
		}
		denials[what] = err.Error()
	}
	anyError := func(error) bool { return true }

	// Validation against the API server, as the compliance admin, dry run.
	l.eventually("compliance admin can create bindings", func() (bool, string) {
		err := adminC.Create(l.ctx, binding("scan-live-probe", enabled(nil)), client.DryRunAll)
		return err == nil, errString(err)
	})
	const scan = "spec.assessment.scan"
	sixtyFive := make([]any, 65)
	for i := range sixtyFive {
		sixtyFive[i] = fmt.Sprintf("check-%02d", i)
	}
	for name, c := range map[string]struct {
		extra      map[string]any
		path, want string
	}{
		"no mode":                  {map[string]any{"mode": nil}, scan + ".mode", "Required value"},
		"enabled without contract": {map[string]any{"contract": nil}, scan + ".contract", "contract is required when mode is Enabled"},
		"enabled without targets":  {map[string]any{"targets": nil}, scan + ".targets", "targets.namespaceSelector is required when mode is Enabled"},
		"enabled without limits":   {map[string]any{"limits": nil}, scan + ".limits", "limits is required when mode is Enabled"},
		"targets without selector": {map[string]any{"targets": map[string]any{}}, scan + ".targets.namespaceSelector", "Required value"},
		"bare contract name":       {map[string]any{"contract": "example-scan"}, scan + ".contract", "a bare name is not a pin"},
		"64-character name":        {map[string]any{"contract": strings.Repeat("a", 64) + "/v1"}, scan + ".contract", "the provider name must be at most 63 characters"},
		"repeated trigger":         {map[string]any{"triggers": []any{"Manual", "Manual"}}, scan + ".triggers[1]", "Duplicate value"},
		"unknown trigger":          {map[string]any{"triggers": []any{"Webhook"}}, scan + ".triggers[0]", "Unsupported value"},
		"65 checks":                {map[string]any{"checks": sixtyFive}, scan + ".checks", "must have at most 64 items"},
		"timeout above 24h":        {map[string]any{"limits": map[string]any{"timeout": "25h"}}, scan + ".limits.timeout", "must be at most 24h"},
		"minInterval below 1h":     {map[string]any{"limits": map[string]any{"minInterval": "30m"}}, scan + ".limits.minInterval", "must be at least 1h"},
		"six attempts":             {map[string]any{"limits": map[string]any{"maxAttempts": int64(6)}}, scan + ".limits.maxAttempts", "less than or equal to 5"},
		"acknowledgement without run": {map[string]any{"acknowledgedUnconfirmedScan": map[string]any{"operationID": "scan-1"}},
			scan + ".acknowledgedUnconfirmedScan.runUID", "Required value"},
		"acknowledgement, bad operation": {map[string]any{"acknowledgedUnconfirmedScan": map[string]any{"runUID": "uid-run", "operationID": "-scan"}},
			scan + ".acknowledgedUnconfirmedScan.operationID", "should match"},
	} {
		deny("create with "+name, adminC.Create(l.ctx, binding("scan-live-invalid", enabled(c.extra)), client.DryRunAll), apierrors.IsInvalid, c.path, c.want)
	}

	// Execution configuration: rejected under strict field validation,
	// pruned (never stored) under Warn.
	type unknownField struct {
		at    []string
		name  string
		value any
	}
	unknown := []unknownField{
		{nil, "image", "ghcr.io/example/scanner:1"}, {nil, "command", []any{"/scan", "--all"}},
		{nil, "credentials", map[string]any{"secretRef": "aws"}}, {nil, "serviceAccountName", "scanner"},
		{nil, "roleArn", "arn:aws:iam::123456789012:role/scan"}, {nil, "region", "eu-north-1"},
		{nil, "parameters", map[string]any{"severity": "HIGH"}},
		{[]string{"targets"}, "cloudAccount", "123456789012"}, {[]string{"limits"}, "flags", []any{"--fast"}},
	}
	for i, f := range unknown {
		path := append(append([]string{"spec", "assessment", "scan"}, f.at...), f.name)
		dotted := strings.Join(path, ".")
		u := binding(fmt.Sprintf("scan-live-unknown-%d", i), enabled(nil))
		if err := unstructured.SetNestedField(u.Object, f.value, path...); err != nil {
			t.Fatal(err)
		}
		deny("strict create with "+dotted, adminC.Create(l.ctx, u.DeepCopy(), client.DryRunAll, client.FieldValidation("Strict")), anyError,
			`unknown field "`+dotted+`"`)
		if err := adminC.Create(l.ctx, u.DeepCopy(), client.FieldValidation("Warn")); err != nil {
			t.Fatalf("create with %s under Warn: %v", dotted, err)
		}
		stored := &unstructured.Unstructured{}
		stored.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("ComplianceBinding"))
		if err := l.c.Get(l.ctx, client.ObjectKey{Name: u.GetName()}, stored); err != nil {
			t.Fatal(err)
		}
		if _, found, _ := unstructured.NestedFieldNoCopy(stored.Object, path...); found {
			t.Fatalf("%s was stored", dotted)
		}
		if c, _, _ := unstructured.NestedString(stored.Object, "spec", "assessment", "scan", "contract"); c != "example-scan/v1" {
			t.Fatalf("the rest of the block was not stored: %s", toJSON(stored.Object["spec"]))
		}
		_ = l.c.Delete(l.ctx, stored)
	}
	l.record("unknown-fields", map[string]any{"fields": len(unknown), "strict": "rejected", "warn": "pruned"})

	// Requests and runs have no scan field.
	request := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(), "kind": "AssessmentRequest",
		"metadata": map[string]any{"name": "scan-live-request", "namespace": teamNS},
		"spec": map[string]any{"bindingRef": map[string]any{"name": "scan-live-binding"},
			"scan": enabled(map[string]any{"triggers": []any{"Request"}})},
	}}
	teamC := clients[team]
	l.eventually("team can create requests", func() (bool, string) {
		u := request.DeepCopy()
		unstructured.RemoveNestedField(u.Object, "spec", "scan")
		err := teamC.Create(l.ctx, u, client.DryRunAll)
		return err == nil, errString(err)
	})
	deny("requester submits spec.scan (strict)", teamC.Create(l.ctx, request.DeepCopy(), client.DryRunAll, client.FieldValidation("Strict")), anyError, `unknown field "spec.scan"`)
	if err := teamC.Create(l.ctx, request.DeepCopy(), client.FieldValidation("Warn")); err != nil {
		t.Fatalf("request under Warn: %v", err)
	}
	storedRequest := &unstructured.Unstructured{}
	storedRequest.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("AssessmentRequest"))
	if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: teamNS, Name: "scan-live-request"}, storedRequest); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(storedRequest.Object, "spec", "scan"); found {
		t.Fatalf("request stored spec.scan: %s", toJSON(storedRequest.Object["spec"]))
	}
	_ = l.c.Delete(l.ctx, storedRequest)
	run := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.GroupVersion.String(), "kind": "AssessmentRun",
		"metadata": map[string]any{"name": "scan-live-run"},
		"spec": map[string]any{"bindingRef": map[string]any{"name": "scan-live-binding"}, "scope": "Binding",
			"scan": enabled(nil)},
	}}
	opC := clients[operator]
	deny("operator submits a run spec.scan (strict)", opC.Create(l.ctx, run.DeepCopy(), client.DryRunAll, client.FieldValidation("Strict")), anyError, `unknown field "spec.scan"`)
	warned := run.DeepCopy()
	if err := opC.Create(l.ctx, warned, client.DryRunAll, client.FieldValidation("Warn")); err != nil {
		t.Fatalf("run under Warn: %v", err)
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(warned.Object, "spec", "scan"); found {
		t.Fatalf("run would store spec.scan: %s", toJSON(warned.Object["spec"]))
	}
	l.record("requests-and-runs", map[string]any{"request": "spec.scan rejected (strict), pruned (warn)", "run": "spec.scan rejected (strict), pruned (warn)"})

	// The compliance admin creates an enabled block: defaults applied.
	const name = "scan-live-binding"
	if err := adminC.Create(l.ctx, binding(name, enabled(nil)), client.FieldValidation("Strict")); err != nil {
		t.Fatal(err)
	}
	stored := l.binding(name)
	sc := stored.Spec.Assessment.Scan
	if sc == nil || sc.Mode != v1alpha1.ScanModeEnabled || sc.Contract != "example-scan/v1" || sc.Targets == nil || sc.Targets.NamespaceSelector == nil ||
		!slices.Equal(sc.Triggers, []v1alpha1.TriggerType{v1alpha1.TriggerScheduled}) || sc.Checks != nil || sc.Limits == nil ||
		sc.Limits.Timeout != "2h" || sc.Limits.MinInterval != "24h" || sc.Limits.MaxAttempts == nil || *sc.Limits.MaxAttempts != 3 {
		t.Fatalf("defaults not applied: %s", toJSON(stored.Spec.Assessment))
	}
	l.record("defaults", map[string]any{"scan": sc})

	// Authority with real requests: nobody but the compliance admin creates,
	// updates or patches a binding, so nobody else sets the block.
	// The bindings that grant something are effective, so the denials
	// below are not an RBAC propagation delay.
	for _, who := range []string{complianceViewer, controllerUser} {
		l.eventually(who+" reads bindings", func() (bool, string) {
			err := clients[who].Get(l.ctx, client.ObjectKey{Name: name}, &v1alpha1.ComplianceBinding{})
			return err == nil, errString(err)
		})
	}
	patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"assessment":{"scan":{"triggers":["Scheduled","Request"],"targets":{"namespaceSelector":{"matchLabels":{"team":"any"}}}}}}}`))
	// The administrative recovery of an unconfirmed scan (owner decision
	// 2026-12-05) is part of the block: only the compliance admin sets it.
	ackPatch := client.RawPatch(types.MergePatchType,
		[]byte(`{"spec":{"assessment":{"scan":{"acknowledgedUnconfirmedScan":{"runUID":"0b1c2d3e-4f50-4617-8899-aabbccddeeff","operationID":"scan-0123abcd"}}}}}`))
	for _, who := range denied {
		c := clients[who]
		deny(who+" creates a binding with a scan block", c.Create(l.ctx, binding("scan-live-denied", enabled(nil)), client.DryRunAll), apierrors.IsForbidden, "forbidden")
		edit := l.binding(name)
		edit.Spec.Assessment.Scan.Triggers = append(edit.Spec.Assessment.Scan.Triggers, v1alpha1.TriggerRequest)
		deny(who+" updates the scan block", c.Update(l.ctx, edit, client.DryRunAll), apierrors.IsForbidden, "forbidden")
		deny(who+" patches the scan block", c.Patch(l.ctx, l.binding(name), patch, client.DryRunAll), apierrors.IsForbidden, "forbidden")
		deny(who+" acknowledges an unconfirmed scan", c.Patch(l.ctx, l.binding(name), ackPatch, client.DryRunAll), apierrors.IsForbidden, "forbidden")
	}
	if err := adminC.Patch(l.ctx, l.binding(name), ackPatch, client.FieldValidation("Strict")); err != nil {
		t.Fatalf("compliance admin cannot acknowledge an unconfirmed scan: %v", err)
	}
	if a := l.binding(name).Spec.Assessment.Scan.AcknowledgedUnconfirmedScan; a == nil || a.RunUID != "0b1c2d3e-4f50-4617-8899-aabbccddeeff" || a.OperationID != "scan-0123abcd" {
		t.Fatalf("acknowledgement not stored: %s", toJSON(l.binding(name).Spec.Assessment.Scan))
	}
	deny("compliance admin acknowledges with an unknown field (strict)", adminC.Patch(l.ctx, l.binding(name),
		client.RawPatch(types.MergePatchType, []byte(`{"spec":{"assessment":{"scan":{"acknowledgedUnconfirmedScan":{"runUID":"x","force":true}}}}}`)),
		client.DryRunAll, client.FieldValidation("Strict")), anyError, `unknown field "spec.assessment.scan.acknowledgedUnconfirmedScan.force"`)
	edit := l.binding(name)
	edit.Spec.Assessment.Scan.Checks = []v1alpha1.ScanCheckName{"check-a"}
	if err := adminC.Update(l.ctx, edit); err != nil {
		t.Fatalf("compliance admin cannot update the block: %v", err)
	}
	if err := adminC.Patch(l.ctx, l.binding(name), client.RawPatch(types.MergePatchType, []byte(`{"spec":{"assessment":{"scan":{"mode":"Disabled"}}}}`))); err != nil {
		t.Fatalf("compliance admin cannot patch the block: %v", err)
	}
	if got := l.binding(name).Spec.Assessment.Scan; got.Mode != v1alpha1.ScanModeDisabled || !slices.Equal(got.Checks, []v1alpha1.ScanCheckName{"check-a"}) {
		t.Fatalf("admin edits not stored: %s", toJSON(got))
	}

	// SubjectAccessReview matrix.
	can := func(user string, resource, sub, verb string) bool {
		sar := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: user, Groups: groupsOf(user),
			ResourceAttributes: &authorizationv1.ResourceAttributes{Group: v1alpha1.GroupVersion.Group, Resource: resource, Subresource: sub, Verb: verb}}}
		if err := l.c.Create(l.ctx, sar); err != nil {
			t.Fatal(err)
		}
		return sar.Status.Allowed
	}
	results := map[string]map[string]bool{}
	for _, who := range append([]string{complianceAdmin}, denied...) {
		results[who] = map[string]bool{}
		for _, p := range []struct{ resource, sub string }{{"compliancebindings", ""}, {"compliancebindings", "status"}, {"assessmentruns", "status"}} {
			for _, verb := range []string{"create", "update", "patch"} {
				if p.sub != "" && verb == "create" {
					continue
				}
				got := can(who, p.resource, p.sub, verb)
				want := (p.sub == "" && p.resource == "compliancebindings" && who == complianceAdmin) || (p.sub == "status" && who == controllerUser)
				results[who][verb+" "+p.resource+"/"+p.sub] = got
				if got != want {
					t.Errorf("%s %s %s/%s = %v, want %v", who, verb, p.resource, p.sub, got, want)
				}
			}
		}
	}
	l.record("authority", map[string]any{"subjectAccessReviews": results})

	// Status: only the controller writes the reservation.
	reservation := fmt.Sprintf(`{"status":{"assessment":{"scanReservation":{"runUID":"0b1c2d3e-4f50-4617-8899-aabbccddeeff","reservedAt":%q}}}}`,
		time.Now().UTC().Truncate(time.Second).Format(time.RFC3339))
	statusPatch := client.RawPatch(types.MergePatchType, []byte(reservation))
	for _, who := range []string{complianceAdmin, providerAdmin, team, clusterAdmin, operator} {
		deny(who+" writes the scan reservation", clients[who].Status().Patch(l.ctx, l.binding(name), statusPatch, client.DryRunAll), apierrors.IsForbidden, "forbidden")
	}
	if err := adminC.Patch(l.ctx, l.binding(name), statusPatch); err != nil {
		t.Fatalf("compliance admin main-resource patch: %v", err)
	}
	if got := l.binding(name).Status.Assessment; got != nil && got.ScanReservation != nil {
		t.Fatalf("status sent through the main resource was stored: %s", toJSON(got))
	}
	if err := ctlC.Status().Patch(l.ctx, l.binding(name), statusPatch); err != nil {
		t.Fatalf("the controller cannot write the scan reservation: %v", err)
	}
	if got := l.binding(name).Status.Assessment; got == nil || got.ScanReservation == nil || got.ScanReservation.RunUID != "0b1c2d3e-4f50-4617-8899-aabbccddeeff" {
		t.Fatalf("controller reservation not stored: %s", toJSON(l.binding(name).Status))
	}
	deny("controller writes an empty reservation", ctlC.Status().Patch(l.ctx, l.binding(name),
		client.RawPatch(types.MergePatchType, []byte(`{"status":{"assessment":{"scanReservation":{"runUID":""}}}}`)), client.DryRunAll),
		apierrors.IsInvalid, "status.assessment.scanReservation")
	// The reserved scan's termination (owner decision 2026-12-05): only
	// the controller records it, once per reservation.
	termination := func(state, reason string) client.Patch {
		return client.RawPatch(types.MergePatchType, []byte(fmt.Sprintf(
			`{"status":{"assessment":{"scanReservation":{"termination":{"state":%q,"reason":%q,"operationID":"scan-0123abcd","observedAt":%q}}}}}`,
			state, reason, time.Now().UTC().Truncate(time.Second).Format(time.RFC3339))))
	}
	for _, who := range []string{complianceAdmin, providerAdmin, operator} {
		deny(who+" records a scan termination", clients[who].Status().Patch(l.ctx, l.binding(name), termination("Confirmed", "CancelConfirmed"), client.DryRunAll),
			apierrors.IsForbidden, "forbidden")
	}
	deny("controller records a Confirmed termination with a cancellation reason", ctlC.Status().Patch(l.ctx, l.binding(name),
		termination("Confirmed", "Unreachable"), client.DryRunAll), apierrors.IsInvalid, "a Confirmed termination")
	if err := ctlC.Status().Patch(l.ctx, l.binding(name), termination("Unconfirmed", "Unreachable")); err != nil {
		t.Fatalf("the controller cannot record the termination: %v", err)
	}
	deny("controller rewrites the recorded termination", ctlC.Status().Patch(l.ctx, l.binding(name), termination("Confirmed", "CancelConfirmed"), client.DryRunAll),
		apierrors.IsInvalid, "recorded once")
	l.record("status", map[string]any{"reservation": l.binding(name).Status.Assessment.ScanReservation, "writer": controllerUser})

	// A run's status.scan (task 4.1.2): only the controller writes it, its
	// frozen settings, dispatch and operation are written once, and it is
	// never removed; progress may change.
	arun := &v1alpha1.AssessmentRun{ObjectMeta: metav1.ObjectMeta{Name: name + "-manual"},
		Spec: v1alpha1.AssessmentRunSpec{BindingRef: v1alpha1.BindingReference{Name: name}, Scope: v1alpha1.RunScopeBinding}}
	if err := clients[operator].Create(l.ctx, arun); err != nil {
		t.Fatalf("operator creates a manual run: %v", err)
	}
	t.Cleanup(func() { _ = l.c.Delete(context.Background(), arun) })
	digest := "sha256:" + strings.Repeat("a", 64)
	frozen := fmt.Sprintf(`{"authorization":"Authorized","bindingGeneration":1,"trigger":"Manual","contract":{"name":"example-scan","version":1},`+
		`"registration":{"name":"scan","uid":"uid-scan","revision":1,"releaseDigest":%q,"protocolRevision":2},"checks":["posture"],`+
		`"limits":{"timeout":"2h","minInterval":"24h","maxAttempts":3},"scope":{"namespaces":1,"workloads":1,"sha256":%q},"inputDigest":%q`,
		digest, strings.Repeat("b", 64), digest)
	scanPatch := func(fields string) client.Patch {
		return client.RawPatch(types.MergePatchType, []byte(`{"status":{"scan":`+fields+`}}`))
	}
	for _, who := range []string{complianceAdmin, operator, providerAdmin, team} {
		deny(who+" writes run status.scan", clients[who].Status().Patch(l.ctx, arun, scanPatch(frozen+`,"state":"Pending"}`), client.DryRunAll), apierrors.IsForbidden, "forbidden")
	}
	if err := ctlC.Status().Patch(l.ctx, arun, scanPatch(frozen+`,"state":"Pending"}`)); err != nil {
		t.Fatalf("the controller cannot freeze status.scan: %v", err)
	}
	dispatch := `,"dispatch":{"reservedAt":"2026-12-04T10:00:00Z","deadline":"2026-12-04T12:00:00Z"},"operation":{"id":"scan-0123abcd"}`
	if err := ctlC.Status().Patch(l.ctx, arun, scanPatch(frozen+dispatch+`,"state":"Dispatched"}`)); err != nil {
		t.Fatalf("the controller cannot record the dispatch: %v", err)
	}
	for what, c := range map[string]struct{ patch, want string }{
		"rewrites the input digest": {strings.Replace(frozen, `"inputDigest":"`+digest+`"`, `"inputDigest":"sha256:`+strings.Repeat("c", 64)+`"`, 1) + dispatch + `}`, "written once"},
		"rewrites the limits":       {strings.Replace(frozen, `"timeout":"2h"`, `"timeout":"3h"`, 1) + dispatch + `}`, "written once"},
		"rewrites the dispatch":     {frozen + strings.Replace(dispatch, "10:00:00Z", "10:00:01Z", 1) + `}`, "dispatch is written once"},
		"rewrites the operation":    {frozen + strings.Replace(dispatch, "scan-0123abcd", "scan-other", 1) + `}`, "operation is written once"},
		"removes status.scan":       {`null`, "never removed"},
	} {
		if c.patch == frozen+dispatch+`}` {
			t.Fatalf("%s: the case does not change status.scan", what)
		}
		deny("the controller "+what, ctlC.Status().Patch(l.ctx, arun, scanPatch(c.patch), client.DryRunAll), apierrors.IsInvalid, c.want)
	}
	storedRun := &v1alpha1.AssessmentRun{}
	if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(arun), storedRun); err != nil {
		t.Fatal(err)
	}
	if st := storedRun.Status.Scan; st == nil || st.State != v1alpha1.RunScanDispatched || st.Operation == nil || st.Operation.ID != "scan-0123abcd" || st.InputDigest != digest {
		t.Fatalf("stored status.scan %s", toJSON(storedRun.Status.Scan))
	}
	l.record("run status.scan", map[string]any{"scan": storedRun.Status.Scan, "writer": controllerUser})

	if err := adminC.Delete(l.ctx, l.binding(name)); err != nil {
		t.Fatalf("compliance admin cannot delete the binding: %v", err)
	}
	keys := make([]string, 0, len(denials))
	for k := range denials {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	l.record("denials", map[string]any{"order": keys, "responses": denials})
}
