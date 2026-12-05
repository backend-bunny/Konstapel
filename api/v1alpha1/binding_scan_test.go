package v1alpha1_test

import (
	"context"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

// add-external-assessment-providers 4.1.1: the ComplianceBinding
// spec.assessment.scan authorization block (design 4A, 4B, 4G, 4I; specs
// continuous-assessments "Bindings carry an optional scan authorization
// block", "Scan settings have bounded defaults", "Scan blocks hold no
// execution configuration", "Only compliance administrators authorize
// scans", "Scan progress and reservations are controller-owned";
// external-assessment-providers "Scans carry no provider parameters in v1").
// Checked offline against the generated CRDs, the shipped epoch admission
// policy and the shipped roles. TestLiveBindingScanAPI checks the same
// against a real API server (strict field validation, authorization and
// status), and TestLiveEnforcementEpoch that a scan-only edit keeps the
// engine policies.

const scanBinding = assessedBinding + `  assessment:
    scan:
      mode: Enabled
      contract: example-scan/v1
      targets: {namespaceSelector: {}}
      limits: {}
`

func scanBlock(t *testing.T, o map[string]any) map[string]any {
	t.Helper()
	s, found, err := unstructured.NestedMap(o, "spec", "assessment", "scan")
	if err != nil || !found {
		t.Fatalf("no spec.assessment.scan in %v (%v)", o, err)
	}
	return s
}

func TestScanAuthorizationDefaults(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	v := crds["ComplianceBinding"]
	defaults := map[string]any{"timeout": "2h", "minInterval": "24h", "maxAttempts": int64(3)}
	for name, c := range map[string]struct {
		patch    string
		triggers []any
		limits   map[string]any
	}{
		"empty limits":       {``, []any{"Scheduled"}, defaults},
		"explicit triggers":  {`{"spec": {"assessment": {"scan": {"triggers": ["Request", "Manual", "Scheduled"]}}}}`, []any{"Request", "Manual", "Scheduled"}, defaults},
		"partial limits":     {`{"spec": {"assessment": {"scan": {"limits": {"timeout": "30m"}}}}}`, []any{"Scheduled"}, map[string]any{"timeout": "30m", "minInterval": "24h", "maxAttempts": int64(3)}},
		"null triggers":      {`{"spec": {"assessment": {"scan": {"triggers": null}}}}`, []any{"Scheduled"}, defaults},
		"null limit values":  {`{"spec": {"assessment": {"scan": {"limits": {"timeout": null, "minInterval": null, "maxAttempts": null}}}}}`, []any{"Scheduled"}, defaults},
		"upper bounds":       {`{"spec": {"assessment": {"scan": {"limits": {"timeout": "24h", "maxAttempts": 5}}}}}`, []any{"Scheduled"}, map[string]any{"timeout": "24h", "minInterval": "24h", "maxAttempts": int64(5)}},
		"lower bounds":       {`{"spec": {"assessment": {"scan": {"limits": {"timeout": "1s", "minInterval": "60m", "maxAttempts": 1}}}}}`, []any{"Scheduled"}, map[string]any{"timeout": "1s", "minInterval": "60m", "maxAttempts": int64(1)}},
		"long minInterval":   {`{"spec": {"assessment": {"scan": {"limits": {"minInterval": "8760h"}}}}}`, []any{"Scheduled"}, map[string]any{"timeout": "2h", "minInterval": "8760h", "maxAttempts": int64(3)}},
		"selected namespace": {`{"spec": {"assessment": {"scan": {"targets": {"namespaceSelector": {"matchLabels": {"scan": "yes"}, "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]}}}}}}`, []any{"Scheduled"}, defaults},
	} {
		t.Run(name, func(t *testing.T) {
			o := obj(t, scanBinding)
			mergePatch(t, o, c.patch)
			if errs := v.Validate(o); len(errs) > 0 {
				t.Fatal(errs.ToAggregate())
			}
			s := scanBlock(t, o)
			if !reflect.DeepEqual(s["triggers"], c.triggers) {
				t.Errorf("triggers = %v, want %v", s["triggers"], c.triggers)
			}
			if !reflect.DeepEqual(s["limits"], c.limits) {
				t.Errorf("limits = %v, want %v", s["limits"], c.limits)
			}
			if _, has := s["checks"]; has {
				t.Errorf("checks defaulted to %v; omitted means every scan-capable check", s["checks"])
			}
			if s["mode"] != "Enabled" || s["contract"] != "example-scan/v1" || s["targets"] == nil {
				t.Errorf("settings changed: %v", s)
			}
		})
	}

	// {} is stored as written: every binding target, never "no selector".
	o := obj(t, scanBinding)
	if errs := v.Validate(o); len(errs) > 0 {
		t.Fatal(errs.ToAggregate())
	}
	if sel := scanBlock(t, o)["targets"].(map[string]any)["namespaceSelector"]; !reflect.DeepEqual(sel, map[string]any{}) {
		t.Errorf("empty selector stored as %v", sel)
	}

	// A Disabled block keeps its settings and needs none of them.
	o = obj(t, assessedBinding+"  assessment: {scan: {mode: Disabled}}\n")
	if errs := v.Validate(o); len(errs) > 0 {
		t.Fatal(errs.ToAggregate())
	}
	if s := scanBlock(t, o); !reflect.DeepEqual(s, map[string]any{"mode": "Disabled", "triggers": []any{"Scheduled"}}) {
		t.Errorf("disabled block stored as %v", s)
	}
	o = obj(t, scanBinding)
	mergePatch(t, o, `{"spec": {"assessment": {"scan": {"mode": "Disabled", "checks": ["check-a"]}}}}`)
	if errs := v.Validate(o); len(errs) > 0 {
		t.Fatal(errs.ToAggregate())
	}

	// The largest valid block: a 63-character provider name, a nine-digit
	// version, every trigger and 64 checks.
	o = obj(t, scanBinding)
	checks := make([]string, 64)
	for i := range checks {
		checks[i] = fmt.Sprintf(`"check.%02d-a"`, i)
	}
	mergePatch(t, o, `{"spec": {"assessment": {"scan": {"contract": "`+strings.Repeat("a", 63)+`/v999999999", "triggers": ["Scheduled", "Manual", "Request"], "checks": [`+strings.Join(checks, ",")+`]}}}}`)
	if errs := v.Validate(o); len(errs) > 0 {
		t.Fatal(errs.ToAggregate())
	}
}

// An omitted block means no scan; existing bindings stay without one.
func TestScanAuthorizationIsAbsentUnlessSet(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	v := crds["ComplianceBinding"]
	for name, patch := range map[string]string{
		"omitted":                 `{}`,
		"empty assessment":        `{"spec": {"assessment": {}}}`,
		"null block":              `{"spec": {"assessment": {"scan": null}}}`,
		"other settings":          `{"spec": {"assessment": {"interval": "1h"}}}`,
		"null with other setting": `{"spec": {"assessment": {"interval": "1h", "scan": null}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			o := obj(t, assessedBinding)
			mergePatch(t, o, patch)
			if errs := v.Validate(o); len(errs) > 0 {
				t.Fatal(errs.ToAggregate())
			}
			if _, found, _ := unstructured.NestedFieldNoCopy(o, "spec", "assessment", "scan"); found {
				t.Fatalf("scan block appeared: %v", o["spec"])
			}
		})
	}

	// Upgrade: a binding stored before the block existed (with an epoch, as
	// the admission policy maintains it) keeps validating, reporting edits
	// need no block, and the block can be added and removed later.
	stored := obj(t, assessedBinding)
	mergePatch(t, stored, `{"spec": {"enforcementEpoch": 4, "assessment": {"interval": "24h", "maxEvidenceAge": "2h", "collectionTimeout": "5m", "retention": "2160h"}}}`)
	withScan := copyObj(stored)
	mergePatch(t, withScan, `{"spec": {"assessment": {"scan": {"mode": "Enabled", "contract": "example-scan/v1", "targets": {"namespaceSelector": {}}, "limits": {}}}}}`)
	if errs := v.Validate(copyObj(withScan)); len(errs) > 0 {
		t.Fatal(errs.ToAggregate())
	}
	reporting := copyObj(stored)
	mergePatch(t, reporting, `{"spec": {"assessment": {"interval": "6h"}}}`)
	for name, c := range map[string]struct{ old, new map[string]any }{
		"reporting edit without a block": {stored, reporting},
		"add the block":                  {stored, withScan},
		"remove the block":               {withScan, stored},
		"unchanged":                      {stored, stored},
	} {
		if errs := v.ValidateUpdate(copyObj(c.new), copyObj(c.old)); len(errs) > 0 {
			t.Errorf("%s: %v", name, errs.ToAggregate())
		}
	}
}

func TestScanAuthorizationRejectsInvalidBlocks(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	v := crds["ComplianceBinding"]
	const scan = "spec.assessment.scan"
	sixtyFive := make([]string, 65)
	for i := range sixtyFive {
		sixtyFive[i] = fmt.Sprintf(`"check-%02d"`, i)
	}
	type want struct{ field, contains string }
	cases := map[string]struct {
		patch string // merged into a valid enabled block; null removes
		want  want
	}{
		"no mode":                     {`{"mode": null}`, want{scan + ".mode", "Required value"}},
		"unknown mode":                {`{"mode": "On"}`, want{scan + ".mode", "Unsupported value"}},
		"enabled without contract":    {`{"contract": null}`, want{scan + ".contract", "contract is required when mode is Enabled"}},
		"enabled without targets":     {`{"targets": null}`, want{scan + ".targets", "targets.namespaceSelector is required when mode is Enabled"}},
		"enabled without limits":      {`{"limits": null}`, want{scan + ".limits", "limits is required when mode is Enabled"}},
		"targets without selector":    {`{"targets": {"namespaceSelector": null}}`, want{scan + ".targets.namespaceSelector", "Required value"}},
		"bare contract name":          {`{"contract": "example-scan"}`, want{scan + ".contract", "a bare name is not a pin"}},
		"version without v":           {`{"contract": "example-scan/1"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"version zero":                {`{"contract": "example-scan/v0"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"leading zero":                {`{"contract": "example-scan/v01"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"dotted version":              {`{"contract": "example-scan/v1.2"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"ten-digit version":           {`{"contract": "example-scan/v1234567890"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"uppercase name":              {`{"contract": "Example-Scan/v1"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"double hyphen":               {`{"contract": "example--scan/v1"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"underscore":                  {`{"contract": "example_scan/v1"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"no name":                     {`{"contract": "/v1"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"extra segment":               {`{"contract": "example-scan/v1/start"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"image reference":             {`{"contract": "ghcr.io/example/scanner:v1"}`, want{scan + ".contract", "must be <name>/v<version>"}},
		"64-character name":           {`{"contract": "` + strings.Repeat("a", 64) + `/v1"}`, want{scan + ".contract", "the provider name must be at most 63 characters"}},
		"empty contract":              {`{"contract": ""}`, want{scan + ".contract", "at least 4 chars long"}},
		"empty contract (Disabled)":   {`{"mode": "Disabled", "contract": ""}`, want{scan + ".contract", "at least 4 chars long"}},
		"repeated trigger":            {`{"triggers": ["Scheduled", "Scheduled"]}`, want{scan + ".triggers[1]", "Duplicate value"}},
		"unknown trigger":             {`{"triggers": ["Webhook"]}`, want{scan + ".triggers[0]", "Unsupported value"}},
		"no triggers":                 {`{"triggers": []}`, want{scan + ".triggers", "should have at least 1 items"}},
		"repeated check":              {`{"checks": ["check-a", "check-b", "check-a"]}`, want{scan + ".checks[2]", "Duplicate value"}},
		"65 checks":                   {`{"checks": [` + strings.Join(sixtyFive, ",") + `]}`, want{scan + ".checks", "must have at most 64 items"}},
		"no checks":                   {`{"checks": []}`, want{scan + ".checks", "should have at least 1 items"}},
		"invalid check name":          {`{"checks": ["Check_A"]}`, want{scan + ".checks[0]", "should match"}},
		"empty check name":            {`{"checks": [""]}`, want{scan + ".checks[0]", "at least 1 chars long"}},
		"timeout above 24h":           {`{"limits": {"timeout": "24h0m1s"}}`, want{scan + ".limits.timeout", "must be at most 24h"}},
		"timeout of days":             {`{"limits": {"timeout": "1d"}}`, want{scan + ".limits.timeout", "must be a duration such as"}},
		"zero timeout":                {`{"limits": {"timeout": "0s"}}`, want{scan + ".limits.timeout", "must be a positive duration"}},
		"negative timeout":            {`{"limits": {"timeout": "-1h"}}`, want{scan + ".limits.timeout", "must be a duration such as"}},
		"empty timeout":               {`{"limits": {"timeout": ""}}`, want{scan + ".limits.timeout", "at least 2 chars long"}},
		"minInterval below 1h":        {`{"limits": {"minInterval": "59m59s"}}`, want{scan + ".limits.minInterval", "must be at least 1h"}},
		"zero minInterval":            {`{"limits": {"minInterval": "0s"}}`, want{scan + ".limits.minInterval", "must be a positive duration"}},
		"cron minInterval":            {`{"limits": {"minInterval": "@daily"}}`, want{scan + ".limits.minInterval", "must be a duration such as"}},
		"zero maxAttempts":            {`{"limits": {"maxAttempts": 0}}`, want{scan + ".limits.maxAttempts", "should be greater than or equal to 1"}},
		"six maxAttempts":             {`{"limits": {"maxAttempts": 6}}`, want{scan + ".limits.maxAttempts", "should be less than or equal to 5"}},
		"string maxAttempts":          {`{"limits": {"maxAttempts": "3"}}`, want{scan + ".limits.maxAttempts", "Invalid value"}},
		"invalid selector key":        {`{"targets": {"namespaceSelector": {"matchLabels": {"bad key": "x"}}}}`, want{scan + ".targets.namespaceSelector.matchLabels", "keys must be valid label keys"}},
		"In without values":           {`{"targets": {"namespaceSelector": {"matchExpressions": [{"key": "a", "operator": "In"}]}}}`, want{scan + ".targets.namespaceSelector.matchExpressions[0]", "In and NotIn require values"}},
		"acknowledgement without run": {`{"acknowledgedUnconfirmedScan": {"operationID": "scan-1"}}`, want{scan + ".acknowledgedUnconfirmedScan.runUID", "Required value"}},
		"acknowledgement, empty run":  {`{"acknowledgedUnconfirmedScan": {"runUID": ""}}`, want{scan + ".acknowledgedUnconfirmedScan.runUID", "at least 1 chars long"}},
		"acknowledgement, long run":   {`{"acknowledgedUnconfirmedScan": {"runUID": "` + strings.Repeat("u", 129) + `"}}`, want{scan + ".acknowledgedUnconfirmedScan.runUID", "may not be more than 128"}},
		"acknowledgement, bad operation": {`{"acknowledgedUnconfirmedScan": {"runUID": "uid-run", "operationID": "-scan"}}`,
			want{scan + ".acknowledgedUnconfirmedScan.operationID", "should match"}},
		"acknowledgement, empty operation": {`{"acknowledgedUnconfirmedScan": {"runUID": "uid-run", "operationID": ""}}`,
			want{scan + ".acknowledgedUnconfirmedScan.operationID", "at least 1 chars long"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := obj(t, scanBinding)
			mergePatch(t, o, `{"spec": {"assessment": {"scan": `+c.patch+`}}}`)
			errs := v.Validate(o)
			if len(errs) == 0 {
				t.Fatalf("accepted %s", c.patch)
			}
			if !hasFieldError(errs, c.want.field, c.want.contains) {
				t.Fatalf("want an error on %s containing %q, got %v", c.want.field, c.want.contains, errs.ToAggregate())
			}
		})
	}
}

// hasFieldError reports whether errs has an error on exactly path whose
// text contains s.
func hasFieldError(errs field.ErrorList, path, s string) bool {
	for _, e := range errs {
		if e.Field == path && strings.Contains(e.Error(), s) {
			return true
		}
	}
	return false
}

// scanFields is every field the scan block accepts. Adding one (an image,
// command, credential, region or provider parameter) needs a design change:
// design 4G and the spec "Scans carry no provider parameters in v1". The
// acknowledgement of an unconfirmed previous scan (owner decision
// 2026-12-05) names a run and an operation identity; it configures no
// execution.
var scanFields = []string{
	"acknowledgedUnconfirmedScan", "acknowledgedUnconfirmedScan.operationID", "acknowledgedUnconfirmedScan.runUID",
	"checks", "checks[]", "contract", "limits", "limits.maxAttempts", "limits.minInterval", "limits.timeout", "mode",
	"targets", "targets.namespaceSelector",
	"targets.namespaceSelector.matchExpressions", "targets.namespaceSelector.matchExpressions[]",
	"targets.namespaceSelector.matchExpressions[].key", "targets.namespaceSelector.matchExpressions[].operator",
	"targets.namespaceSelector.matchExpressions[].values", "targets.namespaceSelector.matchExpressions[].values[]",
	"targets.namespaceSelector.matchLabels", "targets.namespaceSelector.matchLabels{}",
	"triggers", "triggers[]",
}

// schemaPaths lists the paths of s below prefix: properties, list items
// ([]) and map values ({}), and fails on any schema that keeps unknown
// fields or embeds a resource.
func schemaPaths(t *testing.T, s *structuralschema.Structural, prefix string) []string {
	t.Helper()
	if s.XPreserveUnknownFields || s.XEmbeddedResource || s.XIntOrString {
		t.Errorf("%s keeps unknown fields, embeds a resource or takes any type", prefix)
	}
	var out []string
	add := func(p string, child *structuralschema.Structural) {
		out = append(append(out, strings.TrimPrefix(p, ".")), schemaPaths(t, child, p)...)
	}
	for name, child := range s.Properties {
		add(prefix+"."+name, &child)
	}
	if s.Items != nil {
		add(prefix+"[]", s.Items)
	}
	if ap := s.AdditionalProperties; ap != nil {
		if ap.Structural == nil {
			t.Errorf("%s is a free-form map", prefix)
		} else {
			add(prefix+"{}", ap.Structural)
		}
	}
	sort.Strings(out)
	return out
}

func property(t *testing.T, s *structuralschema.Structural, path ...string) *structuralschema.Structural {
	t.Helper()
	for _, p := range path {
		child, ok := s.Properties[p]
		if !ok {
			t.Fatalf("schema has no %s", strings.Join(path, "."))
		}
		s = &child
	}
	return s
}

func TestScanAuthorizationHoldsNoExecutionConfiguration(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	v := crds["ComplianceBinding"]

	// The schema accepts exactly the documented fields, all typed: no free
	// form map (the selector's labels are label values) and nothing that
	// keeps unknown fields.
	scan := property(t, v.Schema(), "spec", "assessment", "scan")
	got := schemaPaths(t, scan, "")
	want := slices.Clone(scanFields)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scan block fields:\n got %v\nwant %v", got, want)
	}
	if mv := property(t, scan, "targets", "namespaceSelector", "matchLabels").AdditionalProperties.Structural; mv.Type != "string" {
		t.Fatalf("matchLabels values are %q, want label value strings", mv.Type)
	}

	// Execution configuration and provider parameters are unknown fields:
	// strict field validation rejects them, and otherwise they are pruned,
	// never stored. The rest of the block is kept and valid.
	forbidden := map[string]any{
		"image": "ghcr.io/example/scanner:1", "command": []any{"/scan"}, "args": []any{"--all"},
		"env": []any{map[string]any{"name": "TOKEN", "value": "x"}}, "credentials": map[string]any{"secretRef": "aws"},
		"roleArn": "arn:aws:iam::123456789012:role/scan", "serviceAccountName": "scanner", "cloudAccount": "123456789012",
		"region": "eu-north-1", "regions": []any{"eu-north-1"}, "parameters": map[string]any{"severity": "HIGH"},
		"config": map[string]any{"any": "thing"}, "flags": []any{"--fast"}, "maxConcurrent": int64(4),
	}
	for _, at := range [][]string{{}, {"targets"}, {"limits"}, {"targets", "namespaceSelector"}} {
		for name, value := range forbidden {
			path := append(append([]string{"spec", "assessment", "scan"}, at...), name)
			t.Run(strings.Join(path[3:], "."), func(t *testing.T) {
				o := obj(t, scanBinding)
				if err := unstructured.SetNestedField(o, value, path...); err != nil {
					t.Fatal(err)
				}
				if unknown := v.UnknownFields(o); !reflect.DeepEqual(unknown, []string{strings.Join(path, ".")}) {
					t.Fatalf("strict field validation would report %v, want only %s", unknown, strings.Join(path, "."))
				}
				if _, found, _ := unstructured.NestedFieldNoCopy(o, path...); found {
					t.Fatalf("%s survived pruning", strings.Join(path, "."))
				}
				if errs := v.Validate(o); len(errs) > 0 {
					t.Fatalf("pruned block invalid: %v", errs.ToAggregate())
				}
				if s := scanBlock(t, o); s["contract"] != "example-scan/v1" || s["mode"] != "Enabled" {
					t.Fatalf("pruning changed the block: %v", s)
				}
			})
		}
	}
}

// AssessmentRequest has no scan field, and neither has AssessmentRun spec:
// a submitted one is an unknown field, rejected under strict field
// validation and never stored.
func TestRequestsAndRunsCannotCarryScans(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	if got := slices.Sorted(maps.Keys(property(t, crds["AssessmentRequest"].Schema(), "spec").Properties)); !reflect.DeepEqual(got, []string{"bindingRef", "requester"}) {
		t.Fatalf("AssessmentRequest spec fields %v, want bindingRef and requester only", got)
	}
	if _, has := property(t, crds["AssessmentRun"].Schema(), "spec").Properties["scan"]; has {
		t.Fatal("AssessmentRun spec has a scan field")
	}
	block := map[string]any{"mode": "Enabled", "contract": "example-scan/v1", "targets": map[string]any{"namespaceSelector": map[string]any{}},
		"triggers": []any{"Request"}, "limits": map[string]any{"minInterval": "1h"}, "image": "ghcr.io/example/scanner:1"}
	const run = `
apiVersion: compliance.erenius.io/v1alpha1
kind: AssessmentRun
metadata: {name: run}
spec:
  bindingRef: {name: baseline-audit}
  scope: Binding
`
	for _, c := range []struct {
		kind, doc string
		path      []string
	}{
		{"AssessmentRequest", request, []string{"spec", "scan"}},
		{"AssessmentRequest", request, []string{"spec", "assessment"}},
		{"AssessmentRequest", request, []string{"spec", "bindingRef", "scan"}},
		{"AssessmentRun", run, []string{"spec", "scan"}},
	} {
		name := c.kind + " " + strings.Join(c.path, ".")
		t.Run(name, func(t *testing.T) {
			o := obj(t, c.doc)
			value := any(block)
			if c.path[len(c.path)-1] == "assessment" {
				value = map[string]any{"scan": block}
			}
			if err := unstructured.SetNestedField(o, value, c.path...); err != nil {
				t.Fatal(err)
			}
			if unknown := crds[c.kind].UnknownFields(o); !reflect.DeepEqual(unknown, []string{strings.Join(c.path, ".")}) {
				t.Fatalf("strict field validation would report %v, want only %s", unknown, strings.Join(c.path, "."))
			}
			if _, found, _ := unstructured.NestedFieldNoCopy(o, c.path...); found {
				t.Fatal("scan field survived pruning")
			}
			if errs := crds[c.kind].Validate(o); len(errs) > 0 {
				t.Fatal(errs.ToAggregate())
			}
			want := obj(t, c.doc)
			if errs := crds[c.kind].Validate(want); len(errs) > 0 {
				t.Fatal(errs.ToAggregate())
			}
			if !reflect.DeepEqual(o["spec"], want["spec"]) {
				t.Fatalf("stored spec %v, want %v", o["spec"], want["spec"])
			}
		})
	}
}

// celVariable is a named admission policy variable.
type celVariable struct{ name, expression string }

func (v celVariable) GetName() string        { return v.name }
func (v celVariable) GetExpression() string  { return v.expression }
func (celVariable) ReturnTypes() []*cel.Type { return []*cel.Type{cel.AnyType} }

// Scan edits are reporting-only: the CRD transition rule rejects an epoch
// bump for them, and the shipped konstapel-binding-enforcement-epoch
// policy, evaluated offline with the API server's CEL compiler, carries the
// epoch forward. targeting.TestScanEditsKeepEnforcementRevisions checks that
// contribution and exception revisions stay; TestLiveEnforcementEpoch that
// the engine policies stay.
func TestScanEditsKeepTheEnforcementEpoch(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	v := crds["ComplianceBinding"]
	with := func(epoch int64, patch string) map[string]any {
		o := obj(t, scanBinding)
		if epoch > 0 {
			mergePatch(t, o, fmt.Sprintf(`{"spec": {"enforcementEpoch": %d}}`, epoch))
		}
		mergePatch(t, o, patch)
		return o
	}
	none := `{"spec": {"assessment": {"scan": null}}}`
	edits := map[string]struct{ old, new string }{
		"add the block":      {none, `{}`},
		"remove the block":   {`{}`, none},
		"disable":            {`{}`, `{"spec": {"assessment": {"scan": {"mode": "Disabled"}}}}`},
		"change the pin":     {`{}`, `{"spec": {"assessment": {"scan": {"contract": "example-scan/v2"}}}}`},
		"narrow the targets": {`{}`, `{"spec": {"assessment": {"scan": {"targets": {"namespaceSelector": {"matchLabels": {"scan": "yes"}}}}}}}`},
		"add triggers":       {`{}`, `{"spec": {"assessment": {"scan": {"triggers": ["Scheduled", "Request"]}}}}`},
		"list checks":        {`{}`, `{"spec": {"assessment": {"scan": {"checks": ["check-a"]}}}}`},
		"change limits":      {`{}`, `{"spec": {"assessment": {"scan": {"limits": {"timeout": "4h", "minInterval": "48h", "maxAttempts": 1}}}}}`},
	}

	// The CRD transition rule.
	for name, e := range edits {
		if errs := v.ValidateUpdate(with(2, e.new), with(2, e.old)); len(errs) > 0 {
			t.Errorf("%s with the same epoch rejected: %v", name, errs.ToAggregate())
		}
		errs := v.ValidateUpdate(with(3, e.new), with(2, e.old))
		if len(errs) == 0 || !strings.Contains(errs.ToAggregate().Error(), "enforcementEpoch is maintained by admission") {
			t.Errorf("%s with a bumped epoch: %v", name, errs.ToAggregate())
		}
	}

	// The shipped admission policy.
	raw, err := os.ReadFile("../../config/admission/binding-enforcement-epoch.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var policy admissionregistrationv1.MutatingAdmissionPolicy
	if err := yaml.UnmarshalStrict([]byte(strings.Split(string(raw), "\n---")[0]), &policy); err != nil {
		t.Fatal(err)
	}
	if len(policy.Spec.Mutations) != 1 || !strings.Contains(policy.Spec.Mutations[0].ApplyConfiguration.Expression, "enforcementEpoch: variables.epoch") {
		t.Fatalf("the policy no longer writes variables.epoch: %+v", policy.Spec.Mutations)
	}
	gvr := schema.GroupVersionResource{Group: "compliance.erenius.io", Version: "v1alpha1", Resource: "compliancebindings"}
	gvk := gvr.GroupVersion().WithKind("ComplianceBinding")
	epochOf := func(newObj, oldObj map[string]any, want int64) bool {
		t.Helper()
		compiler, err := plugincel.NewCompositedCompiler(environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion()))
		if err != nil {
			t.Fatal(err)
		}
		var vars []plugincel.NamedExpressionAccessor
		for _, pv := range policy.Spec.Variables {
			vars = append(vars, celVariable{pv.Name, pv.Expression})
		}
		compiler.CompileAndStoreVariables(vars, plugincel.OptionalVariableDeclarations{}, environment.NewExpressions)
		cond := compiler.CompileCondition([]plugincel.ExpressionAccessor{celCondition(fmt.Sprintf("variables.epoch == %d", want))},
			plugincel.OptionalVariableDeclarations{}, environment.NewExpressions)
		if errs := cond.CompilationErrors(); len(errs) > 0 {
			t.Fatal(errs)
		}
		n, o := &unstructured.Unstructured{Object: newObj}, &unstructured.Unstructured{Object: oldObj}
		o.SetGeneration(7)
		a := admission.NewAttributesRecord(n, o, gvk, "", "b", gvr, "", admission.Update, &metav1.UpdateOptions{}, false,
			&user.DefaultInfo{Name: "platform-admin", Groups: []string{"system:authenticated"}})
		va := &admission.VersionedAttributes{Attributes: a, VersionedKind: gvk, VersionedObject: admission.NewLazyObject(n), VersionedOldObject: admission.NewLazyObject(o)}
		req := plugincel.CreateAdmissionRequest(a, metav1.GroupVersionResource(gvr), metav1.GroupVersionKind(gvk))
		results, _, err := cond.ForInput(context.Background(), va, req, plugincel.OptionalVariableBindings{}, nil, celconfig.RuntimeCELCostBudget)
		if err != nil || len(results) != 1 || results[0].Error != nil {
			t.Fatalf("evaluate: %v %+v", err, results)
		}
		return results[0].EvalResult == types.True
	}
	for name, e := range edits {
		// The request omits the epoch, as GitOps tools do.
		if !epochOf(with(0, e.new), with(2, e.old), 2) {
			t.Errorf("%s: the policy does not keep epoch 2", name)
		}
		// A binding stored before the policy existed keeps its generation.
		if !epochOf(with(0, e.new), with(0, e.old), 7) {
			t.Errorf("%s: the policy does not initialize the epoch from the generation", name)
		}
	}
	// Control: an enforcement change in the same request does bump it.
	if !epochOf(with(0, `{"spec": {"mode": "Deny", "assessment": {"scan": {"mode": "Disabled"}}}}`), with(2, `{}`), 3) {
		t.Error("a mode change with a scan edit does not bump the epoch")
	}
}

// Only konstapel-compliance-admin writes bindings, so only it can set the
// scan block: the requester, provider and exception roles, the operator and
// the viewers cannot create, update or patch bindings, and no shipped role
// that touches the API group aggregates into the built-in admin, edit or
// view roles (TestComplianceRolesAreNotAggregatedIntoNamespaceRoles). Only
// the controller writes binding status (the scan reservation) and run
// status (status.scan). TestLiveBindingScanAPI checks the same with real
// requests and SubjectAccessReviews, built-in roles included.
func TestOnlyComplianceAdministratorsAuthorizeScans(t *testing.T) {
	denied := []string{teamRequesterRole, providerAdmin, providerViewer, platformRunRole, "konstapel-exception-editor", "konstapel-compliance-viewer"}
	found := map[string]bool{}
	for _, r := range loadRoles(t) {
		found[r.name] = true
		for _, verb := range []string{"create", "update", "patch"} {
			allowed := grants(r.rules, verb, "compliancebindings")
			switch {
			case r.kind == "ClusterRole" && r.name == platformAdminRole:
				if !allowed {
					t.Errorf("%s must %s compliancebindings", r.name, verb)
				}
			case allowed:
				t.Errorf("%s %s may %s compliancebindings and so set their scan block", r.kind, r.name, verb)
			}
			for _, res := range []string{"compliancebindings/status", "assessmentruns/status"} {
				if grants(r.rules, verb, res) && !strings.HasPrefix(r.name, controllerRole) {
					t.Errorf("%s %s may %s %s; scan reservations and run scan status are controller-owned", r.kind, r.name, verb, res)
				}
			}
		}
		if r.name == platformAdminRole {
			for _, l := range namespaceAggregation {
				if _, has := r.labels[l]; has {
					t.Errorf("%s carries %s", r.name, l)
				}
			}
		}
	}
	for _, name := range append(denied, platformAdminRole, controllerRole) {
		if !found[name] {
			t.Errorf("role %s not shipped", name)
		}
	}
}

// The walkthrough's binding (docs/examples/scan-walkthrough, task 4.4) is a
// valid Enabled authorization with no unknown field, so strict field
// validation accepts it as written; TestLiveReferenceProviderScans applies
// it to a real API server.
func TestScanWalkthroughBindingExample(t *testing.T) {
	crds := crdtest.Load(t, "../../config/crd/bases")
	raw, err := os.ReadFile("../../docs/examples/scan-walkthrough/binding.yaml")
	if err != nil {
		t.Fatal(err)
	}
	o := obj(t, string(raw))
	if unknown := crds["ComplianceBinding"].UnknownFields(o); len(unknown) > 0 {
		t.Fatalf("strict field validation would reject %v", unknown)
	}
	if errs := crds["ComplianceBinding"].Validate(o); len(errs) > 0 {
		t.Fatalf("example rejected: %v", errs.ToAggregate())
	}
	want := map[string]any{"mode": "Enabled", "contract": "example-reporting/v1", "targets": map[string]any{"namespaceSelector": map[string]any{}},
		"triggers": []any{"Scheduled", "Manual"}, "checks": []any{"workload-owner"},
		"limits": map[string]any{"timeout": "30m", "minInterval": "1h", "maxAttempts": int64(2)}}
	if s := scanBlock(t, o); !reflect.DeepEqual(s, want) {
		t.Fatalf("scan block %v, want %v", s, want)
	}
}
