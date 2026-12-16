package external

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// Provider record version 3: the package record of an in-tree
// reporting-only provider (add-trivy-vulnerability-assessment tasks 3.6
// and 3.7, design Decision 5, owner decision 2026-12-11).
//
// In-tree and registered reporting-only providers share the record path:
// the capture envelope, the provider record file, the stored evaluation
// of a host-built scope view, the uncaptured rules, storage validation
// and replay. Their identity and authorization differ, so the record
// version separates them:
//
//   - Versions 1 and 2 (Record, CombinedRecord) identify a registered
//     external provider by its frozen registration, and recompute only
//     through an operator-installed evaluator endpoint. They are unchanged.
//   - Version 3 (InTreeRecord) identifies an in-tree provider by its
//     installed contract and its payload, evaluator and inventory
//     versions only. It has no registration, UID, revision, release
//     digest, protocol, capability or endpoint member, and none is ever
//     synthesized: an in-tree provider has none. Its capture records no
//     registration. It records every frozen input the provider's pure
//     evaluator needs (the inventories, the checks with their canonical
//     parameters and check revisions, maxEvidenceAge and the evaluation
//     time) and that evaluator's results, so a reader recomputes them with
//     the installed evaluator (provider.Registry.Reporting) from the
//     package alone.
//
// Every reader dispatches on the record version (RecordVersionOf) and
// refuses a version it does not read: the registered readers refuse
// version 3, ReadInTreeRecord refuses every other version, and 0.5.0's
// strict version 1 reader refuses version 2 and 3 records at the first
// member version 1 lacks (for version 3, `unknown field "provider"`). No
// record is read as another provider type's, as Kyverno's or as an empty
// assessment.
//
// Readers ship before writers: this release reads version 3 in storage
// validation, offline replay (ReplayInTree, c2p.ReplayPackage and
// `konstapel replay`) and the konstapel-provider plugin, and has no
// production writer, because the production registry installs no in-tree
// reporting implementation (internal/provider/installed). Its only in-tree
// reporting-only provider is the Trivy package reader (task 3.14), which
// reads and never writes.

// RecordVersionInTree is the provider record version of an in-tree
// reporting-only provider's package.
const RecordVersionInTree = collector.InTreeRecordVersion

// The inventory shapes a version 3 record's provider identity records.
const (
	// InventoryShapeWorkloads is the workload-level inventory
	// (provider.InventoryWorkloads).
	InventoryShapeWorkloads = "Workloads"
	// InventoryShapeContainers adds the frozen container and image
	// inventory (provider.InventoryContainers).
	InventoryShapeContainers = "Containers"
)

// ErrRemoteIdentity marks an in-tree provider's package whose record or
// capture carries a registration, endpoint, release digest, protocol or
// other remote identity. An in-tree provider has none, so such a package
// is refused, never read as a registered provider's or with the identity
// ignored.
var ErrRemoteIdentity = errors.New("an in-tree provider's package carries a registered or remote identity")

// InTreeProvider is a version 3 record's provider identity: the installed
// contract, the payload and evaluator versions of its capture, and the
// inventory shape (with the container inventory version for
// InventoryShapeContainers) its evaluation received.
type InTreeProvider struct {
	Contract                  string `json:"contract"`
	PayloadVersion            int    `json:"payloadVersion"`
	EvaluatorVersion          int    `json:"evaluatorVersion"`
	InventoryShape            string `json:"inventoryShape"`
	ContainerInventoryVersion int    `json:"containerInventoryVersion,omitempty"`
}

// Header is the capture header the identity requires: a version 3
// envelope of the contract, payload and evaluator, without a
// registration.
func (p InTreeProvider) Header() collector.CaptureHeader {
	return collector.CaptureHeader{Version: collector.CaptureEnvelopeVersion, Provider: p.Contract, PayloadVersion: p.PayloadVersion,
		EvaluatorVersion: p.EvaluatorVersion}
}

// Shape is the descriptor inventory shape the identity records.
func (p InTreeProvider) Shape() provider.InventoryShape {
	if p.InventoryShape == InventoryShapeContainers {
		return provider.InventoryContainers
	}
	return provider.InventoryWorkloads
}

// InventoryShapeOf is the recorded name of a descriptor inventory shape.
func InventoryShapeOf(s provider.InventoryShape) string {
	if s == provider.InventoryContainers {
		return InventoryShapeContainers
	}
	return InventoryShapeWorkloads
}

func (p InTreeProvider) validate() error {
	name, _, err := provider.ParseContract(p.Contract)
	switch {
	case err != nil:
		return fmt.Errorf("the contract %q must look like name/vN", bound(p.Contract, 80))
	case name != "konstapel" && !strings.HasPrefix(name, "konstapel-"):
		// Built-in names are reserved: a registration can never use one,
		// so no in-tree record names a registrable provider and no
		// registered record names a built-in one (Frozen.CheckRecorded).
		return fmt.Errorf("the contract %s is not a built-in provider's (konstapel, konstapel-*)", p.Contract)
	case p.PayloadVersion < 1 || p.EvaluatorVersion < 1:
		return fmt.Errorf("the payload and evaluator versions start at 1, not %d and %d", p.PayloadVersion, p.EvaluatorVersion)
	}
	switch p.InventoryShape {
	case InventoryShapeWorkloads:
		if p.ContainerInventoryVersion != 0 {
			return fmt.Errorf("a %s inventory has no container inventory version", InventoryShapeWorkloads)
		}
	case InventoryShapeContainers:
		if p.ContainerInventoryVersion != collector.ContainerInventoryVersion {
			return fmt.Errorf("container inventory version %d is not supported (this build reads %d)", p.ContainerInventoryVersion, collector.ContainerInventoryVersion)
		}
	default:
		return fmt.Errorf("the inventory shape %q is not %s or %s", bound(p.InventoryShape, 80), InventoryShapeWorkloads, InventoryShapeContainers)
	}
	return nil
}

// InTreeCheck is one frozen check of an in-tree run: its verified
// definition, the canonical parameters its selection validated (absent
// when the profile sets none) and its check revision
// (targeting.CheckRevision).
type InTreeCheck struct {
	Kind          string          `json:"kind"`
	Name          string          `json:"name"`
	Definition    json.RawMessage `json:"definition"`
	Parameters    json.RawMessage `json:"parameters,omitempty"`
	CheckRevision string          `json:"checkRevision"`
}

// InTreeInputs are the host-frozen evaluation inputs that are neither the
// inventory nor the checks.
type InTreeInputs struct {
	// MaxEvidenceAge is the effective evidence-age bound the evaluation
	// applied, in time.Duration's canonical form (for example "2h0m0s").
	MaxEvidenceAge string `json:"maxEvidenceAge"`
}

// Age is the parsed evidence-age bound.
func (in InTreeInputs) Age() (time.Duration, error) {
	d, err := time.ParseDuration(in.MaxEvidenceAge)
	switch {
	case err != nil || d <= 0:
		return 0, fmt.Errorf("maxEvidenceAge %q is not a positive duration", bound(in.MaxEvidenceAge, 80))
	case d.String() != in.MaxEvidenceAge:
		return 0, fmt.Errorf("maxEvidenceAge %q is not in canonical form (%s)", bound(in.MaxEvidenceAge, 80), d)
	}
	return d, nil
}

// InTreeRecord is the provider record version 3 of an in-tree
// reporting-only provider's package.
type InTreeRecord struct {
	Version  int            `json:"version"`
	Provider InTreeProvider `json:"provider"`
	// Inventory is the frozen workload inventory, the denominator, in the
	// shape version 1 uses; it allows no supplements.
	Inventory Inventory `json:"inventory"`
	// Containers is the frozen container inventory
	// (collector.ContainerInventory), set exactly for
	// InventoryShapeContainers.
	Containers json.RawMessage `json:"containers,omitempty"`
	// View is the host's frozen scope view, as in version 1; its stale
	// scopes are the host's, then the evaluator's.
	View collector.CaptureV2 `json:"view"`
	// EvaluatedAt is the explicit evaluation time, the view's closure.
	EvaluatedAt time.Time     `json:"evaluatedAt"`
	Content     []ContentRef  `json:"content"`
	Checks      []InTreeCheck `json:"checks"`
	Inputs      InTreeInputs  `json:"inputs"`
	// Results are the in-process evaluator's results, one per expectation
	// of the inventory, sorted by subject and check, and StaleScopes its
	// stale scopes.
	Results     []Result `json:"results"`
	StaleScopes int      `json:"staleScopes"`
	// Limitations, Withheld, Diagnostics and Uncaptured have their version
	// 1 meaning.
	Limitations []string     `json:"limitations,omitempty"`
	Withheld    int          `json:"withheld,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	Uncaptured  *Uncaptured  `json:"uncaptured,omitempty"`
}

// remoteIdentity are the members of a registered or remote identity
// (Frozen, Evaluated) that neither a version 3 record nor its provider
// identity has.
var remoteIdentity = []string{"registration", "uid", "revision", "releaseDigest", "protocol", "protocolRevision", "capabilities",
	"endpoint", "evaluatorEndpoint", "implementation"}

// refuseRemoteIdentity names every remote identity member of a version 3
// record, at its top level or in its provider identity, before anything
// else is decoded.
func refuseRemoteIdentity(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	var inner map[string]json.RawMessage
	_ = json.Unmarshal(top["provider"], &inner)
	var found []string
	for _, m := range remoteIdentity {
		if _, ok := top[m]; ok {
			found = append(found, m)
		}
		if _, ok := inner[m]; ok {
			found = append(found, "provider."+m)
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("%w: version %d is an in-tree provider's record, which has no registration, endpoint, release digest or protocol, but it records %s",
			ErrRemoteIdentity, RecordVersionInTree, strings.Join(found, ", "))
	}
	return nil
}

// ReadInTreeRecord strictly decodes a provider record of version 3: no
// unknown member, no data after the record, no remote identity member
// (ErrRemoteIdentity), and a record that is consistent on its own
// (InTreeRecord.Validate). It does not consult the installed providers;
// CheckInstalled does.
func ReadInTreeRecord(raw []byte) (InTreeRecord, error) {
	switch v, err := RecordVersionOf(raw); {
	case err != nil:
		return InTreeRecord{}, err
	case v != RecordVersionInTree:
		return InTreeRecord{}, fmt.Errorf("%s version %d is not %d", collector.RegisteredRecordFile, v, RecordVersionInTree)
	}
	if err := refuseRemoteIdentity(raw); err != nil {
		return InTreeRecord{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	var r InTreeRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return InTreeRecord{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return InTreeRecord{}, fmt.Errorf("%s: data after the record", collector.RegisteredRecordFile)
	}
	if err := r.Validate(); err != nil {
		return InTreeRecord{}, fmt.Errorf("%s: %w", collector.RegisteredRecordFile, err)
	}
	return r, nil
}

// Validate checks that the record is consistent on its own:
//
//   - version 3 and a well-formed provider identity of a built-in
//     contract, whose shape and container inventory version this build
//     reads;
//   - a workload inventory without supplements, each subject once, in
//     the inventory's scope and expecting only recorded checks, on the
//     view's cluster; the container inventory exactly for the
//     Containers shape, valid (collector.ReadContainerInventory), of the
//     recorded version and inside the scope;
//   - checks named once, each with a kind, a JSON object definition,
//     canonical parameters or none and a check revision, which is the
//     revision of every contribution the view expects it under;
//   - content, a canonical positive maxEvidenceAge, and the evaluation
//     time at the view's closure;
//   - exactly one result per expectation, in order (checkResults), the
//     evaluator's stale scopes those the view records, and for a record
//     without a capture the uncaptured results and no evaluator stale
//     scopes.
func (r InTreeRecord) Validate() error {
	if r.Version != RecordVersionInTree {
		return fmt.Errorf("version %d is not %d", r.Version, RecordVersionInTree)
	}
	if err := r.Provider.validate(); err != nil {
		return fmt.Errorf("provider: %w", err)
	}
	checks := map[string]InTreeCheck{}
	kinds := map[string]bool{}
	for i, c := range r.Checks {
		if err := c.validate(); err != nil {
			return fmt.Errorf("checks[%d]: %w", i, err)
		}
		if _, dup := checks[c.Name]; dup {
			return fmt.Errorf("checks[%d]: check %q is recorded twice", i, c.Name)
		}
		checks[c.Name], kinds[c.Kind] = c, true
	}
	if err := r.validateInventory(checks, kinds); err != nil {
		return err
	}
	if r.View.Cluster != r.Inventory.Scope.Cluster {
		return fmt.Errorf("the view's cluster %q is not the inventory's %q", r.View.Cluster, r.Inventory.Scope.Cluster)
	}
	if err := r.View.Validate(); err != nil {
		return fmt.Errorf("view: %w", err)
	}
	for i, e := range r.View.Expected {
		c, ok := checks[e.Contribution.LogicalPolicy]
		switch {
		case !ok:
			return fmt.Errorf("view: expected[%d] is of check %q, which the record does not record", i, e.Contribution.LogicalPolicy)
		case e.Contribution.Revision != c.CheckRevision:
			return fmt.Errorf("view: expected[%d] is of check %q under revision %s, not its recorded check revision %s",
				i, c.Name, e.Contribution.Revision, c.CheckRevision)
		}
	}
	if r.EvaluatedAt.IsZero() || !r.EvaluatedAt.Equal(r.View.Window.Closed) {
		return fmt.Errorf("the evaluation time %s is not the view's closure %s", r.EvaluatedAt.Format(time.RFC3339Nano), r.View.Window.Closed.Format(time.RFC3339Nano))
	}
	if len(r.Content) == 0 {
		return errors.New("the record names no content")
	}
	for i, c := range r.Content {
		if c.Bundle == "" || !resultDigest.MatchString(c.ManifestDigest) {
			return fmt.Errorf("content[%d] must name a bundle and its sha256 manifest digest", i)
		}
	}
	if _, err := r.Inputs.Age(); err != nil {
		return fmt.Errorf("inputs: %w", err)
	}
	if r.Withheld < 0 {
		return fmt.Errorf("withheld %d is negative", r.Withheld)
	}
	if err := checkResults(r.Inventory, r.EvaluatedAt, r.Results); err != nil {
		return fmt.Errorf("results: %w", err)
	}
	if n := countStale(r.View); n != r.StaleScopes {
		return fmt.Errorf("the record reports %d evaluator stale scopes, the view records %d", r.StaleScopes, n)
	}
	if u := r.Uncaptured; u != nil {
		if u.Reason == "" || len(u.Reason) > 128 {
			return errors.New("uncaptured: the reason must be set and at most 128 bytes")
		}
		if r.StaleScopes != 0 || !sameJSON(r.Results, UncapturedAssessment(r.Inventory, u.Reason).Results) {
			return errors.New("uncaptured: a record without a capture records every expectation missing for its reason and nothing evaluated")
		}
	}
	return nil
}

func (c InTreeCheck) validate() error {
	switch {
	case c.Name == "" || c.Kind == "":
		return errors.New("a check has a name and a kind")
	case len(c.Definition) == 0 || c.Definition[0] != '{' || !json.Valid(c.Definition):
		return fmt.Errorf("check %q: the definition is not a JSON object", c.Name)
	case !resultDigest.MatchString(c.CheckRevision):
		return fmt.Errorf("check %q: the check revision must be sha256:<64 lowercase hex>", c.Name)
	}
	if c.Parameters == nil {
		return nil
	}
	// Canonical parameters (targeting.CanonicalParameters): a non-empty
	// object, compact with sorted keys, so one value has one encoding.
	var v map[string]any
	if err := json.Unmarshal(c.Parameters, &v); err != nil || len(v) == 0 {
		return fmt.Errorf("check %q: the parameters are not a non-empty JSON object; a check without parameters records none", c.Name)
	}
	again, err := json.Marshal(v)
	if err != nil || !bytes.Equal(again, c.Parameters) {
		return fmt.Errorf("check %q: the parameters are not in canonical form", c.Name)
	}
	return nil
}

func (r InTreeRecord) validateInventory(checks map[string]InTreeCheck, kinds map[string]bool) error {
	inv := r.Inventory
	if inv.Supplements {
		return errors.New("inventory: an in-tree provider's inventory allows no supplements")
	}
	if len(inv.CheckKinds) > 0 {
		want := make([]string, 0, len(kinds))
		for k := range kinds {
			want = append(want, k)
		}
		slices.Sort(want)
		if !slices.Equal(inv.CheckKinds, want) {
			return errors.New("inventory: the check kinds are not the recorded checks' kinds")
		}
	}
	scope := map[string]bool{}
	for _, n := range inv.Scope.Namespaces {
		if n.UID == "" || scope[n.UID] {
			return errors.New("inventory: each scope namespace has a UID and is listed once")
		}
		scope[n.UID] = true
	}
	seen := map[string]bool{}
	for i, s := range inv.Subjects {
		switch {
		case s.UID == "" || seen[s.UID]:
			return fmt.Errorf("inventory: subjects[%d] has no UID or repeats one", i)
		case !scope[s.NamespaceUID]:
			return fmt.Errorf("inventory: subjects[%d] is outside the inventory's scope", i)
		case !slices.IsSorted(s.Checks) || len(slices.Compact(slices.Clone(s.Checks))) != len(s.Checks):
			return fmt.Errorf("inventory: subjects[%d]'s checks are not sorted and unique", i)
		}
		seen[s.UID] = true
		for _, c := range s.Checks {
			if _, ok := checks[c]; !ok {
				return fmt.Errorf("inventory: subjects[%d] expects check %q, which the record does not record", i, c)
			}
		}
	}
	switch {
	case r.Provider.InventoryShape == InventoryShapeContainers && len(r.Containers) == 0:
		return fmt.Errorf("a %s inventory records its container inventory", InventoryShapeContainers)
	case r.Provider.InventoryShape != InventoryShapeContainers && len(r.Containers) > 0:
		return fmt.Errorf("only a %s inventory records a container inventory", InventoryShapeContainers)
	case len(r.Containers) == 0:
		return nil
	}
	ci, err := collector.ReadContainerInventory(r.Containers)
	if err != nil {
		return fmt.Errorf("containers: %w", err)
	}
	for i, u := range ci.Uses {
		if !scope[u.Workload.NamespaceUID] {
			return fmt.Errorf("containers: uses[%d] is outside the inventory's scope", i)
		}
	}
	for i, p := range ci.Unattributed {
		if !scope[p.NamespaceUID] {
			return fmt.Errorf("containers: unattributed[%d] is outside the inventory's scope", i)
		}
	}
	return nil
}

// checkResults checks that results are exactly one per expectation of
// inv, in order (by subject, then check), each well-formed (checkResult).
// It is the shape of every stored in-tree evaluation: an in-tree
// evaluator is host code, so it never leaves an expectation out, repeats
// one or reports anything else.
func checkResults(inv Inventory, at time.Time, results []Result) error {
	var want []Expectation
	for _, s := range inv.Subjects {
		for _, c := range s.Checks {
			want = append(want, Expectation{Subject: s.UID, Check: c})
		}
	}
	slices.SortFunc(want, func(p, q Expectation) int {
		if p.Subject != q.Subject {
			return strings.Compare(p.Subject, q.Subject)
		}
		return strings.Compare(p.Check, q.Check)
	})
	if len(results) != len(want) {
		return fmt.Errorf("%d results for %d expectations of the inventory", len(results), len(want))
	}
	for i, r := range results {
		if r.Expectation != want[i] {
			return fmt.Errorf("results[%d] is not the inventory's expectation %d in order", i, i)
		}
		if err := checkResult(r, at); err != nil {
			return fmt.Errorf("results[%d]: %w", i, err)
		}
	}
	return nil
}

// outcomes are the normalized outcomes a result counts (normalize).
var outcomes = map[string]bool{"pass": true, "fail": true, "error": true, "skip": true, "unknown": true}

// checkResult checks one result: a known state; attributable evidence
// with a known outcome and an evaluation time no later than at; and no
// outcome, raw value, applicability or time for anything else.
func checkResult(r Result, at time.Time) error {
	switch r.State {
	case collector.Attributable:
		switch {
		case !outcomes[r.Outcome]:
			return fmt.Errorf("attributable evidence has outcome %q", bound(r.Outcome, 40))
		case r.Evaluated == nil || r.Evaluated.After(at):
			return errors.New("attributable evidence has no evaluation time or one after the evaluation time")
		}
	case collector.Missing, collector.Rejected, collector.Unresolved:
		if r.Outcome != "" || r.Raw != "" || r.NotApplicable || r.Evaluated != nil {
			return fmt.Errorf("%s evidence has an outcome, raw value, applicability or evaluation time", r.State)
		}
	default:
		return fmt.Errorf("evidence state %q is unknown", bound(string(r.State), 40))
	}
	return nil
}

// Derive is the stored evaluation the record determines: its results as
// the evaluation of its view, as for every record version
// (Assessed.Evaluation).
func (r InTreeRecord) Derive() (collector.Evaluation, error) {
	return Assessed{Results: r.Results, StaleScopes: r.StaleScopes}.Evaluation(r.View)
}

// CheckInstalled checks the record's provider identity against the
// installed providers: the contract is installed (an unknown contract,
// another version of an installed one, or a test-only contract under the
// production registry is refused), it reads the payload version, it
// evaluates with the evaluator version, every check kind of it is
// reporting-only, its descriptor's inventory shape is the recorded one,
// and every recorded check is of one of its kinds. Every refusal wraps
// collector.ErrUnsupportedCapture. Nothing falls back to another
// provider, version or shape.
//
// The readers decide what "installed" means (owner decision B, task
// 3.12): the in-tree run passes its registry, so only a runtime
// registration is installed for it; storage validation, offline replay
// and C2P conversion pass the registry's reader set
// (provider.Registry.Readers), which also holds the reader capabilities.
func (r InTreeRecord) CheckInstalled(readers provider.PackageReaders) error {
	return r.checkInstalled(readers, true)
}

// checkInstalled is CheckInstalled; without evaluator it does not check
// the evaluator version, which offline replay reports instead
// (ReplayInTree).
func (r InTreeRecord) checkInstalled(readers provider.PackageReaders, evaluator bool) error {
	p := r.Provider
	fail := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s payload %d evaluator %d: %s", collector.ErrUnsupportedCapture, p.Contract, p.PayloadVersion, p.EvaluatorVersion, fmt.Sprintf(format, a...))
	}
	if provider.NoReaders(readers) {
		return fail("no installed providers to read it with")
	}
	d, serr := readers.Lookup(p.Contract)
	if serr != nil {
		return fail("%s", serr.Error())
	}
	if err := readers.CheckCapture(p.Contract, p.PayloadVersion); err != nil {
		return fail("%s", err.Error())
	}
	if evaluator {
		if err := readers.CheckEvaluator(p.Contract, p.EvaluatorVersion); err != nil {
			return fail("%s", err.Error())
		}
	}
	if only, err := readers.ReportingOnly(p.Contract); err != nil || !only {
		return fail("the installed provider is not reporting-only, so it writes no in-tree provider record")
	}
	if d.Inventory != p.Shape() {
		return fail("the installed provider's inventory shape is %s, not the recorded %s", InventoryShapeOf(d.Inventory), p.InventoryShape)
	}
	for _, c := range r.Checks {
		if !slices.ContainsFunc(d.Checks, func(k provider.CheckKind) bool { return k.Kind == c.Kind }) {
			return fail("check %q is of kind %s, which the installed provider does not evaluate", c.Name, c.Kind)
		}
	}
	return nil
}

// ReadInTreeCapture reads the capture document of a package whose
// version 3 record is r, through the installed providers: a version 3
// envelope (collector.ReadCapture, with the installed provider reading its
// payload version) that records no registration (ErrRemoteIdentity) and
// whose header is exactly the record's provider identity, evaluated with
// an installed evaluator version (CheckEvaluator). Every other capture is
// refused, never read as another provider's or version's.
func ReadInTreeCapture(raw []byte, r InTreeRecord, readers provider.PackageReaders) (collector.CaptureDocument, error) {
	return readInTreeCapture(raw, r, readers, true)
}

// readInTreeCapture is ReadInTreeCapture; without evaluator it does not
// check the evaluator version.
func readInTreeCapture(raw []byte, r InTreeRecord, readers provider.PackageReaders, evaluator bool) (collector.CaptureDocument, error) {
	var probe struct {
		Registration json.RawMessage `json:"registration"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Registration != nil {
		return collector.CaptureDocument{}, fmt.Errorf("%w: %s records a registration; an in-tree provider's capture records none", ErrRemoteIdentity, collector.CaptureFile)
	}
	if provider.NoReaders(readers) {
		return collector.CaptureDocument{}, fmt.Errorf("%w: no installed providers to read it with", collector.ErrUnsupportedCapture)
	}
	doc, err := collector.ReadCapture(raw, readers)
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	if h, want := doc.Header, r.Provider.Header(); h != want {
		return collector.CaptureDocument{}, fmt.Errorf("%w: %s is not the provider record's %s", collector.ErrUnsupportedCapture, h, want)
	}
	if !evaluator {
		return doc, nil
	}
	if err := doc.CheckEvaluator(readers); err != nil {
		return collector.CaptureDocument{}, err
	}
	return doc, nil
}

// Input is the record's frozen evaluation input for the retained payload.
func (r InTreeRecord) Input(payload []byte) provider.ReportingInput {
	age, _ := r.Inputs.Age()
	in := provider.ReportingInput{PayloadVersion: r.Provider.PayloadVersion, EvaluatorVersion: r.Provider.EvaluatorVersion,
		Payload: bytes.Clone(payload), At: r.EvaluatedAt, Containers: bytes.Clone(r.Containers), MaxEvidenceAge: age,
		Subjects: []provider.ReportingSubject{}, Checks: []provider.ReportingCheck{}}
	for _, s := range r.Inventory.Subjects {
		in.Subjects = append(in.Subjects, provider.ReportingSubject{UID: s.UID, NamespaceUID: s.NamespaceUID, Resource: s.Resource, Name: s.Name,
			Revision: s.Revision, Checks: slices.Clone(s.Checks)})
	}
	for _, c := range r.Checks {
		in.Checks = append(in.Checks, provider.ReportingCheck{Name: c.Name, Kind: c.Kind, Definition: bytes.Clone(c.Definition),
			Parameters: bytes.Clone(c.Parameters), CheckRevision: c.CheckRevision})
	}
	return in
}

// AssessInTree is the host's check of an in-tree evaluator's answer
// against the frozen inventory, the counterpart of Assess for registered
// evaluators: exactly one observation per expectation of inv, each
// well-formed and evaluated no later than at (checkResult), and nothing
// else. It returns the results in canonical order. An in-tree evaluator is
// host code, so an answer outside these rules is an error, never a
// diagnostic or a partial result.
func AssessInTree(inv Inventory, at time.Time, ev provider.ReportingEvaluation) (Assessed, error) {
	if ev.StaleScopes < 0 {
		return Assessed{}, fmt.Errorf("the evaluator reports %d stale scopes", ev.StaleScopes)
	}
	a := Assessed{Results: make([]Result, 0, len(ev.Observations)), StaleScopes: ev.StaleScopes}
	for _, o := range ev.Observations {
		r := Result{Expectation: Expectation{Subject: o.Subject, Check: o.Check}, State: collector.ObservationState(o.State),
			Outcome: o.Outcome, Raw: o.Raw, NotApplicable: o.NotApplicable, Reasons: slices.Clone(o.Reasons)}
		if o.Evaluated != nil {
			t := o.Evaluated.UTC()
			r.Evaluated = &t
		}
		a.Results = append(a.Results, r)
	}
	slices.SortFunc(a.Results, func(p, q Result) int {
		if p.Subject != q.Subject {
			return strings.Compare(p.Subject, q.Subject)
		}
		return strings.Compare(p.Check, q.Check)
	})
	if err := checkResults(inv, at, a.Results); err != nil {
		return Assessed{}, fmt.Errorf("the evaluator's answer: %w", err)
	}
	return a, nil
}

// InTreePackage is an in-tree provider's package read through its
// provider record (ReadInTreePackage).
type InTreePackage struct {
	Descriptor publication.Descriptor
	Record     InTreeRecord
	// Capture is the retained capture; for a package without one, only
	// its header, taken from the record.
	Capture collector.CaptureDocument
	// Stored is the evaluation retrieved from evaluation.json, checked
	// against the view and the record's results. It is never recomputed.
	Stored collector.Evaluation
}

// ReadInTreePackage reads the in-tree provider's package in dir through
// the installed providers. Its files must be exactly those its descriptor
// inventories; its provider record must be version 3 (ReadInTreeRecord)
// of a provider installed as recorded (CheckInstalled); it retains the
// record's capture (ReadInTreeCapture) and no other, whose payload agrees
// with the record where it repeats a frozen input (package consistency,
// checkPackageConsistency), or none under the uncaptured rules every
// record version shares; and its stored
// evaluation must be one evaluation of the record's view and exactly the
// derivation of the recorded results (Derive). It evaluates nothing:
// Recompute does.
func ReadInTreePackage(dir string, readers provider.PackageReaders) (InTreePackage, error) {
	return readInTreePackage(dir, readers, true)
}

// readInTreePackage is ReadInTreePackage; without evaluator it does not
// check the evaluator version (ReplayInTree reports it instead).
func readInTreePackage(dir string, readers provider.PackageReaders, evaluator bool) (InTreePackage, error) {
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		return InTreePackage{}, err
	}
	if err := publication.VerifyDir(dir, d); err != nil {
		return InTreePackage{}, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		return InTreePackage{}, err
	}
	rec, err := ReadInTreeRecord(raw)
	if err != nil {
		return InTreePackage{}, err
	}
	if err := rec.checkInstalled(readers, evaluator); err != nil {
		return InTreePackage{}, err
	}
	if err := checkOneCapture(d, RecordVersionInTree); err != nil {
		return InTreePackage{}, err
	}
	out := InTreePackage{Descriptor: d, Record: rec}
	if u := rec.Uncaptured; u != nil {
		if err := checkUncapturedPackage(d, "an in-tree", *u, rec.Inventory); err != nil {
			return InTreePackage{}, err
		}
		out.Capture.Header = rec.Provider.Header()
	} else {
		capture, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
		if err != nil {
			return InTreePackage{}, err
		}
		if out.Capture, err = readInTreeCapture(capture, rec, readers, evaluator); err != nil {
			return InTreePackage{}, err
		}
		if err := checkPackageConsistency(rec, out.Capture, readers); err != nil {
			return InTreePackage{}, err
		}
	}
	if out.Stored, err = readStoredEvaluation(dir, rec.View); err != nil {
		return InTreePackage{}, err
	}
	derived, err := rec.Derive()
	if err != nil {
		return InTreePackage{}, fmt.Errorf("stored evaluation: %w", err)
	}
	if !collector.SameEvaluation(derived, out.Stored) {
		return InTreePackage{}, fmt.Errorf("stored evaluation: %s is not the evaluation of the provider record's results", collector.EvaluationFile)
	}
	return out, nil
}

// checkPackageConsistency is the package consistency validation of a
// retained capture against its provider record: when the provider's
// in-tree implementation repeats a frozen input of the record in its
// payload (provider.PackageConsistency), the two must agree. It runs
// whether or not the evaluator version is installed, so a replay that
// recomputes nothing still refuses a package whose files disagree. The
// package reader is the readers' (a runtime registration's in-tree
// implementation or a reader capability's reader, task 3.12). A
// contract without a package reader is left to the callers,
// which refuse it (Recompute, ReplayInTree). This is not cryptographic
// verification: values that agree prove neither origin nor integrity.
func checkPackageConsistency(rec InTreeRecord, capture collector.CaptureDocument, readers provider.PackageReaders) error {
	impl, err := readers.ReportingReader(rec.Provider.Contract)
	if err != nil {
		return nil
	}
	c, ok := impl.(provider.PackageConsistency)
	if !ok {
		return nil
	}
	if err := c.CheckPackageConsistency(rec.Input(capture.Payload)); err != nil {
		return fmt.Errorf("package consistency: %s and %s disagree: %w", collector.RegisteredRecordFile, collector.CaptureFile, err)
	}
	return nil
}

// Recompute evaluates the package's retained payload again with the
// installed pure evaluator of its contract (provider.Registry.Reporting),
// with the record's frozen inputs only and at its evaluation time, and
// requires the host's assessment of the answer (AssessInTree) to be
// exactly the recorded results and stale scopes. It returns that
// evaluation of the view. A package without a capture has nothing to
// evaluate (collector.ErrReevaluationUnavailable), and one whose
// evaluator is not installed is refused (collector.ErrUnsupportedCapture).
func (p InTreePackage) Recompute(readers provider.PackageReaders) (collector.Evaluation, error) {
	rec := p.Record
	if u := rec.Uncaptured; u != nil {
		return collector.Evaluation{}, fmt.Errorf("%w: the collection closed without a capture (%s), so there is nothing to evaluate", collector.ErrReevaluationUnavailable, u.Reason)
	}
	if err := p.Capture.CheckEvaluator(readers); err != nil {
		return collector.Evaluation{}, err
	}
	impl, err := readers.ReportingReader(rec.Provider.Contract)
	if err != nil {
		return collector.Evaluation{}, fmt.Errorf("%w: %s: %w", collector.ErrUnsupportedCapture, p.Capture.Header, err)
	}
	ev, err := impl.Evaluate(rec.Input(p.Capture.Payload))
	if err != nil {
		return collector.Evaluation{}, fmt.Errorf("recomputation: %s: %w", p.Capture.Header, err)
	}
	a, err := AssessInTree(rec.Inventory, rec.EvaluatedAt, ev)
	if err != nil {
		return collector.Evaluation{}, fmt.Errorf("recomputation: %w", err)
	}
	if a.StaleScopes != rec.StaleScopes || !sameJSON(a.Results, rec.Results) {
		return collector.Evaluation{}, errors.New("recomputation: the installed evaluator's results are not the provider record's results")
	}
	again, err := a.Evaluation(rec.View)
	if err != nil {
		return collector.Evaluation{}, fmt.Errorf("recomputation: %w", err)
	}
	if !collector.SameEvaluation(again, p.Stored) {
		return collector.Evaluation{}, fmt.Errorf("recomputation: the evaluation is not the stored %s", collector.EvaluationFile)
	}
	return again, nil
}

// CheckNamespace is the namespace check of a version 3 namespace package,
// shared by storage validation and offline replay: the checks of the view,
// withheld items, inventory and diagnostic every single-source record
// shares (NamespaceRecordScope and NamespaceRecordInventory); a frozen
// scope and container inventory of this namespace only; and a retained
// capture that discloses only this namespace, read back by the provider's
// namespace extractor (provider.Reporting.Extractor) and checked by
// projection.Check. A provider without an extractor for the payload has no
// namespace packages. It reads only the package and evaluates nothing.
func (p InTreePackage) CheckNamespace(readers provider.PackageReaders) error {
	rec, d := p.Record, p.Descriptor
	ns, err := NamespaceRecordScope(d, rec.View, rec.Withheld, rec.Diagnostics)
	if err != nil {
		return err
	}
	for _, n := range rec.Inventory.Scope.Namespaces {
		if n.UID != ns.UID {
			return errors.New("namespace scope: the inventory's scope names another namespace")
		}
	}
	if len(rec.Containers) > 0 {
		ci, err := collector.ReadContainerInventory(rec.Containers)
		if err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
		for _, u := range ci.Uses {
			if u.Workload.NamespaceUID != ns.UID {
				return errors.New("namespace scope: the container inventory names another namespace")
			}
		}
		for _, u := range ci.Unattributed {
			if u.NamespaceUID != ns.UID {
				return errors.New("namespace scope: the container inventory names another namespace")
			}
		}
	}
	if rec.Uncaptured == nil {
		if provider.NoReaders(readers) {
			return fmt.Errorf("namespace scope: %w: no installed providers to read it with", collector.ErrUnsupportedCapture)
		}
		impl, err := readers.ReportingReader(rec.Provider.Contract)
		if err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
		h := p.Capture.Header
		extractors := collector.NamespaceExtractors{}
		if x := impl.Extractor(h.PayloadVersion); x != nil {
			extractors[collector.PayloadRef{Provider: h.Provider, Version: h.PayloadVersion}] = x
		}
		if err := p.Capture.ValidateNamespace(ns, extractors); err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
	}
	return NamespaceRecordInventory(d, ns, rec.Inventory)
}

// InTreeReplay is an in-tree provider's package replayed offline
// (ReplayInTree).
type InTreeReplay struct {
	// Package is the package as read: its record, its capture and its
	// stored evaluation, verified against each other. The stored
	// evaluation is never recomputed in place.
	Package InTreePackage
	// Recomputed is the installed pure evaluator's evaluation of the
	// retained payload with the record's frozen inputs, at its evaluation
	// time, and equal to Package.Stored; nil when Reason is set.
	Recomputed *collector.Evaluation
	// Reason says why nothing was recomputed. It wraps
	// collector.ErrReevaluationUnavailable.
	Reason error
}

// ReplayInTree replays the in-tree reporting-only provider's package in
// dir (provider record version 3; add-trivy-vulnerability-assessment task
// 3.8, design Decision 5) from the package's files alone, with the
// installed providers. It reads no cluster, binding, profile, content
// cache, registry or scanner, and takes the evaluation time from the
// record, never from a clock.
//
// The package is read as storage validation reads it (ReadInTreePackage:
// a strict record without a remote identity, a capture without a
// registration whose header is the record's provider identity, the
// uncaptured rules and the stored evaluation derived from the recorded
// results), except that the evaluator version is not required. A
// namespace package must disclose only its namespace (CheckNamespace,
// through the provider's extractor). Then:
//
//   - The installed provider reads the payload and evaluator versions:
//     its pure evaluator recomputes the retained payload and must
//     reproduce the stored evaluation exactly (Recompute); Recomputed is
//     set.
//   - The installed provider reads the payload but does not evaluate with
//     the recorded evaluator version: the verified stored evaluation is
//     returned with Reason, and nothing is evaluated with another
//     evaluator version.
//   - The collection closed without a capture: there is nothing to
//     evaluate, and Reason says so.
//
// Every other incompatibility is an error that wraps
// collector.ErrUnsupportedCapture: a contract that is not installed, or
// not as recorded (payload version, reporting-only, inventory shape,
// check kinds), and a captured package whose provider has no in-tree
// implementation. Nothing falls back to Kyverno, to another provider or
// to another version.
func ReplayInTree(dir string, readers provider.PackageReaders) (InTreeReplay, error) {
	p, err := readInTreePackage(dir, readers, false)
	if err != nil {
		return InTreeReplay{}, err
	}
	rec := p.Record
	if rec.Uncaptured == nil {
		// A captured package is read with its provider's in-tree
		// implementation: its extractor discloses, its evaluator recomputes.
		if _, err := readers.ReportingReader(rec.Provider.Contract); err != nil {
			return InTreeReplay{}, fmt.Errorf("%w: %s: %w", collector.ErrUnsupportedCapture, p.Capture.Header, err)
		}
	}
	if p.Descriptor.Scope.Kind == publication.ScopeNamespace {
		if err := p.CheckNamespace(readers); err != nil {
			return InTreeReplay{}, err
		}
	}
	out := InTreeReplay{Package: p}
	if u := rec.Uncaptured; u != nil {
		out.Reason = fmt.Errorf("%w: the collection closed without a capture (%s), so there is nothing to evaluate", collector.ErrReevaluationUnavailable, u.Reason)
		return out, nil
	}
	if err := readers.CheckEvaluator(rec.Provider.Contract, rec.Provider.EvaluatorVersion); err != nil {
		out.Reason = fmt.Errorf("%w: %s: %w; the stored evaluation is verified and returned, and is never evaluated with another evaluator version",
			collector.ErrReevaluationUnavailable, p.Capture.Header, err)
		return out, nil
	}
	again, err := p.Recompute(readers)
	if err != nil {
		return InTreeReplay{}, err
	}
	out.Recomputed = &again
	return out, nil
}
