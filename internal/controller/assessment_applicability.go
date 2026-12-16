package controller

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/labels"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/coverage"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Applicability basis of reporting-only runs (add-reporting-current-status
// tasks 2.1 and 2.2, design Decision 3).
//
// At start every reporting-only run, registered (startExternal) or in-tree
// (startInTree), records status.applicability: the version and SHA-256 of
// the canonical inputs its frozen plan was resolved from, and the
// binding's effective maxEvidenceAge. The current status of a
// reporting-only binding (a later change) uses the run's results only
// while the binding's present inputs, computed by the same function, give
// the same digest under the same version.
//
// The canonical version 1 inputs are the binding UID; the scope namespace
// UIDs; the profile selection as coverage.SelectionOf sees it (bundle,
// policies and their canonical parameters); the binding's scan
// authorization with its effective namespace scope, so that a scan
// revocation or a narrower scan scope changes the digest as it revokes a
// scan; the provider identity (external.Frozen identity fields for a
// registered provider, external.InTreeProvider for an in-tree one); the
// bundle; each check's name, revision (its CheckRevision, or the
// EnforcementRevision a registered selection keeps) and canonical
// parameters; and the target inventory (external.Inventory subjects and
// supplements, and the digest of the frozen container inventory for the
// Containers shape).
//
// The schedule interval, collection timeout, retention, destination,
// scan limits and maxEvidenceAge are not inputs: they never change what a
// run assessed. maxEvidenceAge is recorded beside the digest instead.
// Everything is read from Kubernetes objects, the installed registry and
// the content source through the run's planners (ExternalCollection.plan,
// AssessmentReconciler.planInTree); nothing contacts a provider.

// applicabilityVersion is the version of the canonical inputs. A change of
// their form or meaning must increase it: a record of another version is
// reported (errApplicabilityVersion), never compared.
const applicabilityVersion = 1

// errApplicabilityVersion reports a recorded basis whose version this
// controller does not compute.
var errApplicabilityVersion = errors.New("unsupported applicability version")

// errApplicabilityAbsent reports a run without a recorded basis (a
// policy-engine run, or one that started before the field existed).
var errApplicabilityAbsent = errors.New("the run recorded no applicability basis")

// applicabilitySource is what a reporting-only plan froze that the
// canonical inputs read.
type applicabilitySource struct {
	// Registered or InTree is the frozen provider identity.
	Registered *external.Frozen
	InTree     *external.InTreeProvider
	Bundle     v1alpha1.BundleReference
	Checks     []applicabilityCheck
	Inventory  external.Inventory
	// Containers is the frozen container inventory (Containers shape).
	Containers json.RawMessage
}

// applicabilityInputs is the canonical version 1 input document.
type applicabilityInputs struct {
	Version    int                      `json:"version"`
	BindingUID string                   `json:"bindingUID"`
	Namespaces []string                 `json:"namespaces"`
	Selection  coverage.Selection       `json:"selection"`
	Scan       *applicabilityScan       `json:"scan,omitempty"`
	Provider   applicabilityProvider    `json:"provider"`
	Bundle     v1alpha1.BundleReference `json:"bundle"`
	Checks     []applicabilityCheck     `json:"checks"`
	Subjects   []external.Subject       `json:"subjects"`
	// Supplements is the inventory's supplements setting.
	Supplements bool `json:"supplements"`
	// ContainersSHA256 is the digest of the frozen container inventory.
	ContainersSHA256 string `json:"containersSha256,omitempty"`
}

// applicabilityProvider is the frozen provider identity.
type applicabilityProvider struct {
	Registered *registeredIdentity      `json:"registered,omitempty"`
	InTree     *external.InTreeProvider `json:"inTree,omitempty"`
}

// registeredIdentity is the identity of a frozen registration: not its
// name, configuration revision, capabilities or endpoints, which do not
// change what it assesses.
type registeredIdentity struct {
	UID              string                    `json:"uid"`
	Provider         string                    `json:"provider"`
	ContractVersion  int32                     `json:"contractVersion"`
	ReleaseDigest    string                    `json:"releaseDigest"`
	Protocol         v1alpha1.ProviderProtocol `json:"protocol"`
	ProtocolRevision int32                     `json:"protocolRevision"`
	EvaluatorVersion int32                     `json:"evaluatorVersion"`
	PayloadVersion   int32                     `json:"payloadVersion"`
}

// applicabilityCheck is one frozen check.
type applicabilityCheck struct {
	Name     string `json:"name"`
	Revision string `json:"revision"`
	// Parameters are canonical JSON; absent when none are set.
	Parameters json.RawMessage `json:"parameters,omitempty"`
}

// applicabilityScan is the binding's scan authorization as far as it
// decides which scan-derived contributions are valid: its mode, contract,
// triggers, checks, selector and the scope namespaces the selector
// matches now. Its limits and acknowledgements are not inputs.
type applicabilityScan struct {
	Mode     v1alpha1.ScanMode `json:"mode"`
	Contract string            `json:"contract,omitempty"`
	Triggers []string          `json:"triggers"`
	Checks   []string          `json:"checks"`
	// Selector is the canonical label selector, or why it is invalid.
	Selector string `json:"selector,omitempty"`
	// Namespaces are the UIDs of the scope namespaces the selector
	// matches.
	Namespaces []string `json:"namespaces"`
}

// reportingApplicability computes the canonical version 1 inputs of a
// reporting-only binding b from what its plan froze (src), b's profile
// and the cluster's namespaces (their labels decide the effective scan
// scope). It is the only computation of the inputs: run start and the
// current derivation both use it, so equal digests mean equal inputs.
func reportingApplicability(b *v1alpha1.ComplianceBinding, profile *v1alpha1.ComplianceProfile, namespaces []targeting.Namespace, src applicabilitySource) (applicabilityInputs, error) {
	if b == nil || profile == nil {
		return applicabilityInputs{}, errors.New("applicability needs the binding and its profile")
	}
	if (src.Registered == nil) == (src.InTree == nil) {
		return applicabilityInputs{}, errors.New("applicability needs exactly one provider identity")
	}
	in := applicabilityInputs{Version: applicabilityVersion, BindingUID: string(b.UID), Namespaces: []string{}, Bundle: src.Bundle,
		Checks: []applicabilityCheck{}, Subjects: []external.Subject{}, Supplements: src.Inventory.Supplements}
	for _, ns := range src.Inventory.Scope.Namespaces {
		in.Namespaces = append(in.Namespaces, ns.UID)
	}
	slices.Sort(in.Namespaces)
	in.Namespaces = slices.Compact(in.Namespaces)

	in.Selection = coverage.SelectionOf(profile.Spec)
	for i, p := range profile.Spec.Policies {
		params, err := targeting.CanonicalParameters(p)
		if err != nil {
			return applicabilityInputs{}, err
		}
		in.Selection.Policies[i].Parameters = params
	}
	slices.SortFunc(in.Selection.Policies, func(a, b coverage.SelectedPolicy) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return bytes.Compare(a.Parameters, b.Parameters)
	})

	in.Scan = applicabilityScanOf(scanBlock(b), in.Namespaces, namespaces)

	if f := src.Registered; f != nil {
		in.Provider.Registered = &registeredIdentity{UID: f.UID, Provider: f.Provider, ContractVersion: f.ContractVersion, ReleaseDigest: f.ReleaseDigest,
			Protocol: f.Protocol, ProtocolRevision: f.ProtocolRevision, EvaluatorVersion: f.EvaluatorVersion, PayloadVersion: f.PayloadVersion}
	} else {
		p := *src.InTree
		in.Provider.InTree = &p
	}

	for _, c := range src.Checks {
		params, err := canonicalJSON(c.Parameters)
		if err != nil {
			return applicabilityInputs{}, fmt.Errorf("check %s: parameters: %w", c.Name, err)
		}
		in.Checks = append(in.Checks, applicabilityCheck{Name: c.Name, Revision: c.Revision, Parameters: params})
	}
	slices.SortFunc(in.Checks, func(a, b applicabilityCheck) int {
		return strings.Compare(a.Name+"\x00"+a.Revision+"\x00"+string(a.Parameters), b.Name+"\x00"+b.Revision+"\x00"+string(b.Parameters))
	})

	for _, s := range src.Inventory.Subjects {
		s.Checks = slices.Clone(s.Checks)
		if s.Checks == nil {
			s.Checks = []string{}
		}
		slices.Sort(s.Checks)
		in.Subjects = append(in.Subjects, s)
	}
	slices.SortFunc(in.Subjects, func(a, b external.Subject) int {
		return strings.Compare(a.NamespaceUID+"\x00"+a.Resource+"\x00"+a.Name+"\x00"+a.UID+"\x00"+a.Revision,
			b.NamespaceUID+"\x00"+b.Resource+"\x00"+b.Name+"\x00"+b.UID+"\x00"+b.Revision)
	})

	if len(src.Containers) > 0 {
		sum := sha256.Sum256(src.Containers)
		in.ContainersSHA256 = hex.EncodeToString(sum[:])
	}
	return in, nil
}

// applicabilityScanOf is the scan input of block within the scope
// namespaces scope (UIDs), nil when the binding has no scan block.
func applicabilityScanOf(block *v1alpha1.ScanAuthorization, scope []string, namespaces []targeting.Namespace) *applicabilityScan {
	if block == nil {
		return nil
	}
	s := &applicabilityScan{Mode: block.Mode, Contract: string(block.Contract), Triggers: []string{}, Checks: []string{}, Namespaces: []string{}}
	for _, t := range scanTriggers(block) {
		s.Triggers = append(s.Triggers, string(t))
	}
	slices.Sort(s.Triggers)
	s.Triggers = slices.Compact(s.Triggers)
	for _, c := range block.Checks {
		s.Checks = append(s.Checks, string(c))
	}
	slices.Sort(s.Checks)
	s.Checks = slices.Compact(s.Checks)
	if block.Targets == nil {
		return s
	}
	sel, err := block.Targets.NamespaceSelector.AsSelector()
	if err != nil {
		s.Selector = "invalid: " + err.Error()
		return s
	}
	s.Selector = sel.String()
	for _, ns := range namespaces {
		if slices.Contains(scope, string(ns.UID)) && sel.Matches(labels.Set(ns.Labels)) {
			s.Namespaces = append(s.Namespaces, string(ns.UID))
		}
	}
	slices.Sort(s.Namespaces)
	s.Namespaces = slices.Compact(s.Namespaces)
	return s
}

// canonicalJSON is raw with sorted keys and no insignificant whitespace;
// nil for absent, null and {} (targeting.CanonicalParameters).
func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	if m, ok := v.(map[string]any); v == nil || ok && len(m) == 0 {
		return nil, nil
	}
	return json.Marshal(v)
}

// digest is the hex SHA-256 of the canonical inputs.
func (in applicabilityInputs) digest() (string, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// record is the run's status.applicability for these inputs and the
// binding's effective maxEvidenceAge at start.
func (in applicabilityInputs) record(maxEvidenceAge string) (*v1alpha1.RunApplicability, error) {
	d, err := in.digest()
	if err != nil {
		return nil, err
	}
	return &v1alpha1.RunApplicability{Version: int32(in.Version), SHA256: d, MaxEvidenceAge: v1alpha1.Duration(maxEvidenceAge)}, nil
}

// sameApplicability reports whether the recorded basis has present's
// digest. A record of another version is errApplicabilityVersion and an
// absent one errApplicabilityAbsent: neither is compared.
func sameApplicability(recorded *v1alpha1.RunApplicability, present applicabilityInputs) (bool, error) {
	switch {
	case recorded == nil:
		return false, errApplicabilityAbsent
	case int(recorded.Version) != present.Version:
		return false, fmt.Errorf("%w %d (this controller computes version %d)", errApplicabilityVersion, recorded.Version, present.Version)
	}
	d, err := present.digest()
	if err != nil {
		return false, err
	}
	return d == recorded.SHA256, nil
}

// applicabilitySource is what the registered plan froze. Its checks are
// the frozen definitions with the revision each contribution resolved.
func (p *externalPlan) applicabilitySource() applicabilitySource {
	f := p.Frozen
	src := applicabilitySource{Registered: &f, Bundle: p.Bundle, Inventory: p.Inventory}
	for _, c := range p.Checks {
		src.Checks = append(src.Checks, applicabilityCheck{Name: c.Name, Revision: p.CheckRevisions[c.Name]})
	}
	return src
}

// applicabilitySource is what the in-tree plan froze.
func (p *inTreePlan) applicabilitySource() applicabilitySource {
	prov := p.Provider
	src := applicabilitySource{InTree: &prov, Bundle: p.Bundle, Inventory: p.Inventory, Containers: p.Containers}
	for _, c := range p.Checks {
		src.Checks = append(src.Checks, applicabilityCheck{Name: c.Name, Revision: c.CheckRevision, Parameters: c.Parameters})
	}
	return src
}

// applicabilityRecord is the run's status.applicability: the plan's
// canonical inputs with b's effective maxEvidenceAge at start.
func (p *externalPlan) applicabilityRecord(b *v1alpha1.ComplianceBinding) (*v1alpha1.RunApplicability, error) {
	if p.applicability == nil {
		return nil, errors.New("the plan has no applicability inputs")
	}
	age, err := bindingMaxEvidenceAge(b)
	if err != nil {
		return nil, err
	}
	return p.applicability.record(age.String())
}

// applicabilityRecord is the run's status.applicability: the plan's
// canonical inputs with the maxEvidenceAge the plan froze.
func (p *inTreePlan) applicabilityRecord() (*v1alpha1.RunApplicability, error) {
	if p.applicability == nil {
		return nil, errors.New("the plan has no applicability inputs")
	}
	age, err := p.Inputs.Age()
	if err != nil {
		return nil, err
	}
	return p.applicability.record(age.String())
}
