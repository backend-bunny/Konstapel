package controller

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// applicabilityFixture is one reporting-only binding's applicability
// input: the binding, its profile, the cluster's namespaces and what a
// plan froze.
type applicabilityFixture struct {
	b          *v1alpha1.ComplianceBinding
	profile    *v1alpha1.ComplianceProfile
	namespaces []targeting.Namespace
	src        applicabilitySource
}

func newApplicabilityFixture(inTree bool) *applicabilityFixture {
	b := bindingObj("rep", "rep", v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{"team": "yes"})
	b.UID = "uid-binding"
	b.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", MaxEvidenceAge: "2h", CollectionTimeout: "5m", Retention: "2160h",
		Scan: &v1alpha1.ScanAuthorization{Mode: v1alpha1.ScanModeEnabled, Contract: "example.com/reporting/v1",
			Targets:  &v1alpha1.ScanTargets{NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"scan": "yes"}}},
			Triggers: []v1alpha1.TriggerType{v1alpha1.TriggerScheduled, v1alpha1.TriggerManual}, Checks: []v1alpha1.ScanCheckName{"posture", "images"},
			Limits: &v1alpha1.ScanLimits{Timeout: "10m"}}}
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "rep", UID: "uid-rep", Generation: 3},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: "reporting", Digest: "sha256:" + strings.Repeat("1", 64)},
			Policies: []v1alpha1.ProfilePolicy{
				{Name: "posture", Parameters: &apiextensionsv1.JSON{Raw: []byte(`{"severity":"high","maxEvidenceAge":"1h"}`)}},
				{Name: "images"},
			}}}
	namespaces := []targeting.Namespace{
		{Name: "team-a", UID: "uid-team-a", Labels: map[string]string{"team": "yes", "scan": "yes"}},
		{Name: "team-b", UID: "uid-team-b", Labels: map[string]string{"team": "yes"}},
		{Name: "other", UID: "uid-other", Labels: map[string]string{"scan": "yes"}},
	}
	inv := external.Inventory{
		Scope: provider.Scope{Cluster: "kube-system:test", Namespaces: []provider.Namespace{{Name: "team-a", UID: "uid-team-a"}, {Name: "team-b", UID: "uid-team-b"}}},
		Subjects: []external.Subject{
			{UID: "uid-dep-a", NamespaceUID: "uid-team-a", Resource: "apps/v1/deployments", Name: "web", Revision: "state-a", Checks: []string{"images", "posture"}},
			{UID: "uid-dep-b", NamespaceUID: "uid-team-b", Resource: "apps/v1/deployments", Name: "web", Revision: "state-b", Checks: []string{"posture"}},
		},
		CheckKinds: []string{"example.com/v1/Posture"},
	}
	src := applicabilitySource{Bundle: profile.Spec.Bundle, Inventory: inv, Checks: []applicabilityCheck{
		{Name: "images", Revision: "sha256:images-1"},
		{Name: "posture", Revision: "sha256:posture-1", Parameters: json.RawMessage(`{"maxEvidenceAge":"1h","severity":"high"}`)},
	}}
	if inTree {
		src.InTree = &external.InTreeProvider{Contract: "example.com/reporting/v1", PayloadVersion: 1, EvaluatorVersion: 1,
			InventoryShape: external.InventoryShapeContainers, ContainerInventoryVersion: 1}
		src.Containers = json.RawMessage(`{"version":1,"uses":[{"image":"sha256:aa"}]}`)
	} else {
		src.Registered = &external.Frozen{Registration: "reporting", UID: "uid-reporting", Revision: 4, Provider: "example.com/reporting", ContractVersion: 1,
			ReleaseDigest: "sha256:" + strings.Repeat("e", 64), Protocol: "v1", ProtocolRevision: 2, EvaluatorVersion: 1, PayloadVersion: 1,
			Capabilities: []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect},
			Endpoint:     &external.Endpoint{Namespace: "providers", Service: "reporting", Port: 8443}}
	}
	return &applicabilityFixture{b: b, profile: profile, namespaces: namespaces, src: src}
}

func (f *applicabilityFixture) digest(t *testing.T) string {
	t.Helper()
	in, err := reportingApplicability(f.b, f.profile, f.namespaces, f.src)
	if err != nil {
		t.Fatal(err)
	}
	d, err := in.digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// add-reporting-current-status 2.1: the digest is deterministic and does
// not depend on the order of any list, of map keys or of JSON members.
func TestApplicabilityDigestIsDeterministicAndOrderIndependent(t *testing.T) {
	for _, inTree := range []bool{false, true} {
		base := newApplicabilityFixture(inTree).digest(t)
		if again := newApplicabilityFixture(inTree).digest(t); again != base || len(base) != 64 {
			t.Fatalf("inTree=%v: digest %q then %q", inTree, base, again)
		}
		f := newApplicabilityFixture(inTree)
		slices.Reverse(f.namespaces)
		slices.Reverse(f.profile.Spec.Policies)
		f.profile.Spec.Policies[1].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{ "maxEvidenceAge" : "1h",
			"severity": "high" }`)}
		slices.Reverse(f.src.Checks)
		f.src.Checks[0].Parameters = json.RawMessage(`{"severity":"high", "maxEvidenceAge":"1h"}`)
		slices.Reverse(f.src.Inventory.Subjects)
		slices.Reverse(f.src.Inventory.Subjects[1].Checks)
		slices.Reverse(f.src.Inventory.Scope.Namespaces)
		slices.Reverse(f.b.Spec.Assessment.Scan.Triggers)
		slices.Reverse(f.b.Spec.Assessment.Scan.Checks)
		if got := f.digest(t); got != base {
			t.Errorf("inTree=%v: reordered inputs give another digest", inTree)
		}
		// Absent, null and {} parameters are the same canonical input.
		g := newApplicabilityFixture(inTree)
		g.profile.Spec.Policies[1].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{}`)}
		g.src.Checks[0].Parameters = json.RawMessage(`null`)
		if got := g.digest(t); got != base {
			t.Errorf("inTree=%v: empty parameters change the digest", inTree)
		}
	}
}

// add-reporting-current-status 2.1: each input of design Decision 3
// changes the digest.
func TestApplicabilityDigestChangesWithEachInput(t *testing.T) {
	common := map[string]func(f *applicabilityFixture){
		"binding UID": func(f *applicabilityFixture) { f.b.UID = "uid-binding-2" },
		"scope namespace in": func(f *applicabilityFixture) {
			f.src.Inventory.Scope.Namespaces = append(f.src.Inventory.Scope.Namespaces, provider.Namespace{Name: "c", UID: "uid-c"})
		},
		"scope namespace out": func(f *applicabilityFixture) { f.src.Inventory.Scope.Namespaces = f.src.Inventory.Scope.Namespaces[:1] },
		"scope namespace UID": func(f *applicabilityFixture) { f.src.Inventory.Scope.Namespaces[1].UID = "uid-team-b-2" },
		"profile bundle":      func(f *applicabilityFixture) { f.profile.Spec.Bundle.Digest = "sha256:" + strings.Repeat("2", 64) },
		"profile policy added": func(f *applicabilityFixture) {
			f.profile.Spec.Policies = append(f.profile.Spec.Policies, v1alpha1.ProfilePolicy{Name: "extra"})
		},
		"profile policy removed": func(f *applicabilityFixture) { f.profile.Spec.Policies = f.profile.Spec.Policies[:1] },
		"profile parameters": func(f *applicabilityFixture) {
			f.profile.Spec.Policies[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"severity":"low","maxEvidenceAge":"1h"}`)}
		},
		"bundle name":                      func(f *applicabilityFixture) { f.src.Bundle.Name = "reporting-2" },
		"bundle digest":                    func(f *applicabilityFixture) { f.src.Bundle.Digest = "sha256:" + strings.Repeat("3", 64) },
		"check revision":                   func(f *applicabilityFixture) { f.src.Checks[1].Revision = "sha256:posture-2" },
		"check name":                       func(f *applicabilityFixture) { f.src.Checks[0].Name = "images-2" },
		"check removed":                    func(f *applicabilityFixture) { f.src.Checks = f.src.Checks[1:] },
		"check parameters":                 func(f *applicabilityFixture) { f.src.Checks[1].Parameters = json.RawMessage(`{"severity":"low"}`) },
		"subject UID (recreated)":          func(f *applicabilityFixture) { f.src.Inventory.Subjects[0].UID = "uid-dep-a-2" },
		"subject namespace UID":            func(f *applicabilityFixture) { f.src.Inventory.Subjects[0].NamespaceUID = "uid-team-b" },
		"subject resource":                 func(f *applicabilityFixture) { f.src.Inventory.Subjects[0].Resource = "apps/v1/statefulsets" },
		"subject name":                     func(f *applicabilityFixture) { f.src.Inventory.Subjects[0].Name = "api" },
		"subject state revision (rollout)": func(f *applicabilityFixture) { f.src.Inventory.Subjects[1].Revision = "state-b-2" },
		"subject expected checks":          func(f *applicabilityFixture) { f.src.Inventory.Subjects[0].Checks = []string{"posture"} },
		"subject added": func(f *applicabilityFixture) {
			f.src.Inventory.Subjects = append(f.src.Inventory.Subjects, external.Subject{UID: "uid-new", NamespaceUID: "uid-team-a", Resource: "apps/v1/deployments",
				Name: "new", Revision: "s", Checks: []string{"posture"}})
		},
		"subject removed": func(f *applicabilityFixture) { f.src.Inventory.Subjects = f.src.Inventory.Subjects[:1] },
		"supplements":     func(f *applicabilityFixture) { f.src.Inventory.Supplements = true },
		// Scan-derived contributions: withdrawal and narrowing change the
		// digest, as they revoke a scan.
		"scan removed":  func(f *applicabilityFixture) { f.b.Spec.Assessment.Scan = nil },
		"scan disabled": func(f *applicabilityFixture) { f.b.Spec.Assessment.Scan.Mode = v1alpha1.ScanModeDisabled },
		"scan contract": func(f *applicabilityFixture) { f.b.Spec.Assessment.Scan.Contract = "example.com/reporting/v2" },
		"scan trigger removed": func(f *applicabilityFixture) {
			f.b.Spec.Assessment.Scan.Triggers = []v1alpha1.TriggerType{v1alpha1.TriggerManual}
		},
		"scan triggers defaulted": func(f *applicabilityFixture) { f.b.Spec.Assessment.Scan.Triggers = nil },
		"scan check removed":      func(f *applicabilityFixture) { f.b.Spec.Assessment.Scan.Checks = []v1alpha1.ScanCheckName{"posture"} },
		"scan targets removed":    func(f *applicabilityFixture) { f.b.Spec.Assessment.Scan.Targets = nil },
		"scan selector": func(f *applicabilityFixture) {
			f.b.Spec.Assessment.Scan.Targets.NamespaceSelector.MatchLabels = map[string]v1alpha1.LabelValue{"scan": "always"}
		},
		"scan scope narrowed by a namespace label": func(f *applicabilityFixture) { delete(f.namespaces[0].Labels, "scan") },
		"scan scope widened by a namespace label":  func(f *applicabilityFixture) { f.namespaces[1].Labels["scan"] = "yes" },
	}
	registered := map[string]func(f *applicabilityFixture){
		"registration UID (replaced)": func(f *applicabilityFixture) { f.src.Registered.UID = "uid-reporting-2" },
		"contract":                    func(f *applicabilityFixture) { f.src.Registered.Provider = "example.com/other" },
		"contract version":            func(f *applicabilityFixture) { f.src.Registered.ContractVersion = 2 },
		"release digest":              func(f *applicabilityFixture) { f.src.Registered.ReleaseDigest = "sha256:" + strings.Repeat("f", 64) },
		"protocol":                    func(f *applicabilityFixture) { f.src.Registered.Protocol = "v2" },
		"protocol revision":           func(f *applicabilityFixture) { f.src.Registered.ProtocolRevision = 3 },
		"evaluator version":           func(f *applicabilityFixture) { f.src.Registered.EvaluatorVersion = 2 },
		"payload version":             func(f *applicabilityFixture) { f.src.Registered.PayloadVersion = 2 },
	}
	inTree := map[string]func(f *applicabilityFixture){
		"contract":                    func(f *applicabilityFixture) { f.src.InTree.Contract = "example.com/other/v1" },
		"payload version":             func(f *applicabilityFixture) { f.src.InTree.PayloadVersion = 2 },
		"evaluator version":           func(f *applicabilityFixture) { f.src.InTree.EvaluatorVersion = 2 },
		"inventory shape":             func(f *applicabilityFixture) { f.src.InTree.InventoryShape = external.InventoryShapeWorkloads },
		"container inventory version": func(f *applicabilityFixture) { f.src.InTree.ContainerInventoryVersion = 2 },
		"container image digest": func(f *applicabilityFixture) {
			f.src.Containers = json.RawMessage(`{"version":1,"uses":[{"image":"sha256:bb"}]}`)
		},
	}
	for _, c := range []struct {
		inTree bool
		cases  []map[string]func(*applicabilityFixture)
	}{{false, []map[string]func(*applicabilityFixture){common, registered}}, {true, []map[string]func(*applicabilityFixture){common, inTree}}} {
		base := newApplicabilityFixture(c.inTree).digest(t)
		for _, set := range c.cases {
			for name, mutate := range set {
				f := newApplicabilityFixture(c.inTree)
				mutate(f)
				if f.digest(t) == base {
					t.Errorf("inTree=%v: %s does not change the digest", c.inTree, name)
				}
			}
		}
	}
	// A registered and an in-tree provider never give the same inputs.
	if newApplicabilityFixture(false).digest(t) == newApplicabilityFixture(true).digest(t) {
		t.Error("registered and in-tree identities give the same digest")
	}
}

// add-reporting-current-status 2.1: settings that do not change what a
// run assessed do not change the digest: interval, collection timeout,
// retention, destination and maxEvidenceAge, the scan limits and
// acknowledgements, and a registration's name, configuration revision,
// capabilities and endpoints.
func TestApplicabilityDigestIgnoresNonAssessmentSettings(t *testing.T) {
	common := map[string]func(f *applicabilityFixture){
		"interval":           func(f *applicabilityFixture) { f.b.Spec.Assessment.Interval = "1h" },
		"collection timeout": func(f *applicabilityFixture) { f.b.Spec.Assessment.CollectionTimeout = "15m" },
		"retention":          func(f *applicabilityFixture) { f.b.Spec.Assessment.Retention = "720h" },
		"destination": func(f *applicabilityFixture) {
			f.b.Spec.Assessment.DestinationRef = &v1alpha1.DestinationReference{Name: "archive", UID: "uid-archive"}
		},
		"maxEvidenceAge":     func(f *applicabilityFixture) { f.b.Spec.Assessment.MaxEvidenceAge = "30m" },
		"binding generation": func(f *applicabilityFixture) { f.b.Generation = 9 },
		"scan limits": func(f *applicabilityFixture) {
			f.b.Spec.Assessment.Scan.Limits = &v1alpha1.ScanLimits{Timeout: "1h", MinInterval: "2h", MaxAttempts: ptr(int32(5))}
		},
		"scan acknowledgement": func(f *applicabilityFixture) {
			f.b.Spec.Assessment.Scan.AcknowledgedUnconfirmedScan = &v1alpha1.UnconfirmedScanAcknowledgement{RunUID: "uid-run"}
		},
		"inventory check kinds":    func(f *applicabilityFixture) { f.src.Inventory.CheckKinds = nil },
		"scope namespace name":     func(f *applicabilityFixture) { f.src.Inventory.Scope.Namespaces[0].Name = "renamed" },
		"unscoped namespace label": func(f *applicabilityFixture) { f.namespaces[2].Labels["scan"] = "no" },
	}
	registered := map[string]func(f *applicabilityFixture){
		"registration name":     func(f *applicabilityFixture) { f.src.Registered.Registration = "reporting-renamed" },
		"registration revision": func(f *applicabilityFixture) { f.src.Registered.Revision = 5 },
		"capabilities": func(f *applicabilityFixture) {
			f.src.Registered.Capabilities = append(f.src.Registered.Capabilities, v1alpha1.ProviderCapabilityEvaluate)
		},
		"endpoint": func(f *applicabilityFixture) { f.src.Registered.Endpoint.Port = 9443 },
	}
	for _, inTree := range []bool{false, true} {
		base := newApplicabilityFixture(inTree).digest(t)
		sets := []map[string]func(*applicabilityFixture){common}
		if !inTree {
			sets = append(sets, registered)
		}
		for _, set := range sets {
			for name, mutate := range set {
				f := newApplicabilityFixture(inTree)
				mutate(f)
				if f.digest(t) != base {
					t.Errorf("inTree=%v: %s changes the digest", inTree, name)
				}
			}
		}
	}
}

// add-reporting-current-status 2.1: a record of another version, or none,
// is reported and never compared; the same version compares digests.
func TestApplicabilityVersionMismatchIsReported(t *testing.T) {
	f := newApplicabilityFixture(false)
	in, err := reportingApplicability(f.b, f.profile, f.namespaces, f.src)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := in.record("2h0m0s")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Version != applicabilityVersion || rec.MaxEvidenceAge != "2h0m0s" || len(rec.SHA256) != 64 {
		t.Fatalf("record %+v", rec)
	}
	if same, err := sameApplicability(rec, in); !same || err != nil {
		t.Fatalf("same inputs: %v %v", same, err)
	}
	g := newApplicabilityFixture(false)
	g.src.Inventory.Subjects[0].Revision = "rolled-out"
	other, _ := reportingApplicability(g.b, g.profile, g.namespaces, g.src)
	if same, err := sameApplicability(rec, other); same || err != nil {
		t.Fatalf("changed inputs: %v %v", same, err)
	}
	future := *rec
	future.Version = applicabilityVersion + 1
	if same, err := sameApplicability(&future, in); same || !errors.Is(err, errApplicabilityVersion) {
		t.Fatalf("another version: %v %v", same, err)
	}
	if same, err := sameApplicability(nil, in); same || !errors.Is(err, errApplicabilityAbsent) {
		t.Fatalf("no record: %v %v", same, err)
	}
	// Exactly one provider identity, and the profile, are required.
	h := newApplicabilityFixture(false)
	h.src.InTree = &external.InTreeProvider{Contract: "x/v1"}
	if _, err := reportingApplicability(h.b, h.profile, h.namespaces, h.src); err == nil {
		t.Error("two provider identities accepted")
	}
	h.src.InTree, h.src.Registered = nil, nil
	if _, err := reportingApplicability(h.b, h.profile, h.namespaces, h.src); err == nil {
		t.Error("no provider identity accepted")
	}
	if _, err := reportingApplicability(f.b, nil, f.namespaces, f.src); err == nil {
		t.Error("no profile accepted")
	}
}
