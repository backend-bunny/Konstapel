package trivy_test

// Task 3.4: trivy.Reporting, Trivy's in-tree implementation of the shared
// record path (collection, evaluation and namespace extraction), checked
// here without a cluster. The shared in-tree run with Trivy in a test
// registry is in internal/controller (assessment_trivy_test.go). Trivy
// stays unregistered: only test registries install Reporting.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

const (
	coverageName = "trivy-image-scan-coverage"
	exposureName = "trivy-image-vulnerability-exposure"
)

// reportingInput is the frozen evaluation input of a collection: the
// container inventory as recorded, its subjects with both checks, and
// the two checks.
func reportingInput(t *testing.T, inv collector.ContainerInventory, scope provider.Scope, payload json.RawMessage) provider.ReportingInput {
	t.Helper()
	c := collectionOf(t, inv, scope)
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	payload, err := trivy.WithAssessedAt(payload, at)
	if err != nil {
		t.Fatal(err)
	}
	in := provider.ReportingInput{PayloadVersion: trivy.CaptureVersion, EvaluatorVersion: trivy.EvaluatorVersion, Payload: payload,
		At: at, Containers: c.Containers, MaxEvidenceAge: 2 * time.Hour,
		Checks: []provider.ReportingCheck{{Name: coverageName, Kind: trivy.CoverageKind}, {Name: exposureName, Kind: trivy.ExposureKind, Parameters: json.RawMessage(`{"minimumSeverity":"Medium"}`)}}}
	for _, s := range c.Subjects {
		s.Checks = []string{coverageName, exposureName}
		in.Subjects = append(in.Subjects, s)
	}
	return in
}

// The collection of the in-tree implementation is task 3.2's Collect,
// encoded as task 3.3's payload: it reads back through ReadCapture as
// exactly that collection, and a host stop is returned unchanged so the
// host discards what was read.
func TestReportingCollectsThePayload(t *testing.T) {
	ps := mixedPhases()
	inv := freeze(t, ps...)
	in := collectionOf(t, inv, scopeOf(ps...))
	src := stubSources{lists: mixedReports(), errs: map[string]error{"gone": errors.New("vulnerabilityreports is forbidden")}}
	payload, limits, err := trivy.Reporting{}.Collect(context.Background(), in, src)
	if err != nil {
		t.Fatal(err)
	}
	want, wantLimits, err := trivy.Collect(context.Background(), in, src)
	if err != nil || !slices.Equal(limits, wantLimits) {
		t.Fatalf("limitations %v, want %v (%v)", limits, wantLimits, err)
	}
	// The collected payload lacks its evidence-age reference time, so no
	// reader accepts it until the in-tree run freezes the closure into it
	// (owner decision O3), once.
	if _, err := trivy.DecodePayload(trivy.CaptureVersion, payload); err == nil || !strings.Contains(err.Error(), "freshnessAssessedAt is required") {
		t.Fatalf("the decoder accepts a collected payload without its reference time: %v", err)
	}
	if _, err := (trivy.Reporting{}).FreezeReferenceTime(payload, time.Time{}); err == nil {
		t.Fatal("the zero time was frozen")
	}
	frozen, err := trivy.Reporting{}.FreezeReferenceTime(payload, goldenAssessedAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (trivy.Reporting{}).FreezeReferenceTime(frozen, goldenAssessedAt.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "frozen once") {
		t.Fatalf("the reference time was frozen twice: %v", err)
	}
	_, p, err := trivy.ReadCapture(envelope(t, trivyHeader(), frozen), trivyRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Collection, want) || !bytes.Equal(frozen, encode(t, want)) || p.FreshnessAssessedAt != "2026-12-15T12:00:00.000000000Z" {
		t.Fatal("the in-tree collection is not task 3.2's collection in task 3.3's payload")
	}
	if err := p.CheckInventory(inv); err != nil {
		t.Fatal(err)
	}
	stop := stubSources{errs: map[string]error{"shop": provider.ErrCollectionStopped}}
	if _, _, err := (trivy.Reporting{}).Collect(context.Background(), in, stop); !errors.Is(err, provider.ErrCollectionStopped) {
		t.Fatalf("a host stop: %v", err)
	}
}

// The in-tree implementation evaluates with the pure evaluator of task
// 4.1 and nothing else: its answer is trivy.Evaluate's, and its refusals
// are trivy.Evaluate's. On the mixed collection nothing passes and, under
// owner decision A, nothing fails: payload version 1 proves no evaluation
// time, so no report is usable evidence (design open point O1). Shop's
// app report lists a finding at or above Medium; it stays named in the
// reasons and fails nothing. Coverage is never attributable.
func TestReportingEvaluatesWithEvaluate(t *testing.T) {
	ps := append(mixedPhases(), shopPhase("quiet", "registry.example/init@"+digestInit))
	inv := freeze(t, ps...)
	src := stubSources{lists: mixedReports(), errs: map[string]error{"gone": errors.New("vulnerabilityreports is forbidden")}}
	payload, _, err := trivy.Reporting{}.Collect(context.Background(), collectionOf(t, inv, scopeOf(ps...)), src)
	if err != nil {
		t.Fatal(err)
	}
	in := reportingInput(t, inv, scopeOf(ps...), payload)
	ev, err := trivy.Reporting{}.Evaluate(in)
	if err != nil {
		t.Fatal(err)
	}
	want, err := trivy.Evaluate(in)
	if err != nil || !reflect.DeepEqual(ev, want) {
		t.Fatalf("the in-tree evaluation is not trivy.Evaluate's: %v", err)
	}
	if len(ev.Observations) != 2*len(in.Subjects) {
		t.Fatalf("%d observations for %d subjects", len(ev.Observations), len(in.Subjects))
	}
	ns := map[string]string{}
	for _, s := range in.Subjects {
		ns[s.UID] = s.NamespaceUID
	}
	reported := map[string]bool{}
	for _, o := range ev.Observations {
		switch {
		case o.Outcome != "" || o.State == string(collector.Attributable):
			t.Errorf("%s/%s decided %+v", o.Subject, o.Check, o)
		case strings.Contains(strings.Join(o.Reasons, "\n"), trivy.UnverifiedFindingLabel):
			reported[ns[o.Subject]] = true
		}
	}
	if !reported["ns-shop"] || reported["ns-quiet"] || reported["ns-cart"] {
		t.Fatalf("kept findings %v", reported)
	}
	in.EvaluatorVersion = 2
	_, got := trivy.Reporting{}.Evaluate(in)
	_, exp := trivy.Evaluate(in)
	if got == nil || exp == nil || got.Error() != exp.Error() {
		t.Fatalf("refusal %v, want %v", got, exp)
	}
}

// trivyCapture is a capture document of the payload, read through the
// shared reader with a registry that installs the Trivy descriptor.
func trivyCapture(t *testing.T, payload json.RawMessage) collector.CaptureDocument {
	t.Helper()
	doc, err := collector.ReadCapture(envelope(t, trivyHeader(), payload), trivyRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func extractors() collector.NamespaceExtractors {
	return collector.NamespaceExtractors{{Provider: trivy.Contract, Version: trivy.CaptureVersion}: trivy.Reporting{}.Extractor(trivy.CaptureVersion)}
}

// Namespace isolation. shop and cart run the same image digest, so their
// reports describe the same image; each has its own reports in its own
// namespace. The extract for one namespace keeps that namespace's read,
// reports and uses only: nothing of a sibling namespace's workloads,
// containers or reports, whatever digest they share. The extract keeps
// the payload's attribution for its uses, and the shared check accepts
// it.
func TestExtractorDisclosesOnlyItsNamespace(t *testing.T) {
	inv, c, _ := mixedCollection(t, mixedReports())
	payload := encode(t, c)
	doc := trivyCapture(t, payload)
	for _, p := range mixedPhases() {
		ns := projection.Scope{Name: p.Namespace.Name, UID: p.Namespace.UID}
		t.Run(ns.Name, func(t *testing.T) {
			projected, err := doc.ProjectNamespace(ns, extractors())
			if err != nil {
				t.Fatal(err)
			}
			if err := projected.ValidateNamespace(ns, extractors()); err != nil {
				t.Fatal(err)
			}
			for _, sib := range mixedPhases() {
				if sib.Namespace.UID == ns.UID {
					continue
				}
				for _, leak := range []string{`"` + sib.Namespace.Name + `"`, sib.Namespace.UID, sib.Namespace.Name + "-pod", sib.Namespace.Name + "-rs"} {
					if bytes.Contains(projected.Payload, []byte(leak)) {
						t.Errorf("the extract for %s discloses %s", ns.Name, leak)
					}
				}
			}
			got, err := trivy.DecodePayload(trivy.CaptureVersion, projected.Payload)
			if err != nil {
				t.Fatal(err)
			}
			var want []trivy.UseAttribution
			for _, u := range c.Uses {
				if u.NamespaceUID == ns.UID {
					want = append(want, u)
				}
			}
			if !reflect.DeepEqual(got.Uses, want) {
				t.Fatalf("the extract's uses are not the payload's uses of %s", ns.Name)
			}
			// The extract's attribution is the one its namespace's frozen
			// uses get from its own reports.
			if err := got.CheckInventory(freeze(t, p)); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := (trivy.Payload{}).CheckInventory(inv); err == nil {
		t.Fatal("an empty payload belongs to the mixed inventory")
	}
}

// Shared image evidence never reveals a sibling namespace's data and
// unknown scope never passes:
//   - an unprojected payload (the binding's) is refused for a namespace
//     package: it names sibling namespaces' reads, reports and uses;
//   - a report label that names another namespace is a disclosure of that
//     namespace; the extractor withholds it, and an extract that keeps it
//     is refused;
//   - an extract the strict decoder refuses, or a scope without a
//     namespace instance, is refused, never read as nothing to disclose.
func TestExtractorFailsClosed(t *testing.T) {
	_, c, _ := mixedCollection(t, mixedReports())
	shop := projection.Scope{Name: "shop", UID: "ns-shop"}
	x := trivy.Reporting{}.Extractor(trivy.CaptureVersion)

	full := trivyCapture(t, encode(t, c))
	err := full.ValidateNamespace(shop, extractors())
	if !errors.Is(err, projection.ErrDisclosure) || !strings.Contains(err.Error(), "another namespace") {
		t.Fatalf("the binding payload in a namespace package: %v", err)
	}

	labelled := c
	labelled.Reports = slices.Clone(c.Reports)
	i := slices.IndexFunc(labelled.Reports, func(r trivy.Report) bool { return r.Namespace == "shop" })
	labelled.Reports[i].Resource.Namespace = "cart"
	kept := trivy.Collection{Namespaces: []trivy.NamespaceRead{}, Reports: []trivy.Report{}, Uses: []trivy.UseAttribution{}}
	for _, n := range labelled.Namespaces {
		if n.UID == shop.UID {
			kept.Namespaces = append(kept.Namespaces, n)
		}
	}
	for _, r := range labelled.Reports {
		if r.NamespaceUID == shop.UID {
			kept.Reports = append(kept.Reports, r)
		}
	}
	for _, u := range labelled.Uses {
		if u.NamespaceUID == shop.UID {
			kept.Uses = append(kept.Uses, u)
		}
	}
	err = trivyCapture(t, encode(t, kept)).ValidateNamespace(shop, extractors())
	if !errors.Is(err, projection.ErrDisclosure) || !strings.Contains(err.Error(), ".resource: another namespace") {
		t.Fatalf("an extract that keeps a label naming another namespace: %v", err)
	}
	projected, err := trivyCapture(t, encode(t, labelled)).ProjectNamespace(shop, extractors())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(projected.Payload, []byte(`"cart"`)) {
		t.Fatal("the extractor kept a label that names another namespace")
	}

	if _, err := x.Extract(encode(t, c), projection.Scope{Name: "shop"}); err == nil {
		t.Fatal("an extract for a scope without a namespace instance")
	}
	for name, raw := range map[string]json.RawMessage{
		"unknown member":    json.RawMessage(strings.Replace(string(projected.Payload), `"payloadVersion":1`, `"payloadVersion":1,"secret":"x"`, 1)),
		"another version":   json.RawMessage(strings.Replace(string(projected.Payload), `"payloadVersion":1`, `"payloadVersion":2`, 1)),
		"no namespace read": json.RawMessage(strings.Replace(string(projected.Payload), `"namespaces":[{"name":"shop","uid":"ns-shop"}]`, `"namespaces":[]`, 1)),
		"not a payload":     json.RawMessage(`[]`),
	} {
		if bytes.Equal(raw, projected.Payload) {
			t.Fatalf("%s: the mutation did not apply", name)
		}
		if _, err := x.Disclosures(raw); err == nil {
			t.Errorf("%s: an extract the extractor could not have produced is read", name)
		}
	}
	if (trivy.Reporting{}).Extractor(trivy.CaptureVersion+1) != nil {
		t.Fatal("an extractor for a payload version this build does not read")
	}
}

// The Trivy extractor is reachable only through a registry that installs
// Trivy's in-tree implementation; production installs none, so its
// namespace extractors never include it. Beside another provider's
// extractor it changes nothing: extractors are looked up by provider and
// payload version, and a test-only provider's capture projects to the
// same bytes with or without it.
func TestTrivyExtractorChangesNoOtherProvider(t *testing.T) {
	if _, err := installed.Registry().Reporting(trivy.Contract); err == nil {
		t.Fatal("the production registry installs Trivy's in-tree implementation")
	}
	if got := installed.Registry().ReportingContracts(); len(got) != 0 {
		t.Fatalf("production installs in-tree implementations %v", got)
	}
	reg, err := trivyRegistry(t, trivy.Descriptor(), reporttest.Descriptor()).WithReporting(map[string]provider.Reporting{trivy.Contract: trivy.Reporting{}})
	if err != nil {
		t.Fatal(err)
	}
	if impl, err := reg.Reporting(trivy.Contract); err != nil || impl.Extractor(trivy.CaptureVersion) == nil {
		t.Fatalf("a test registry with Trivy: %v", err)
	}
	payload, err := reporttest.Payload(reporttest.Input{MaxEvidenceAge: "2h0m0s", Checks: []string{"posture"},
		Subjects: []reporttest.Subject{{NamespaceUID: "ns-shop", WorkloadUID: "w1", Container: "app", Image: "image@" + digestApp},
			{NamespaceUID: "ns-cart", WorkloadUID: "w2", Container: "app", Image: "image@" + digestApp}},
		Reports: []reporttest.Report{}})
	if err != nil {
		t.Fatal(err)
	}
	h := collector.CaptureHeader{Version: collector.CaptureEnvelopeVersion, Provider: reporttest.Contract, PayloadVersion: reporttest.PayloadVersion, EvaluatorVersion: 1}
	doc, err := collector.ReadCapture(envelope(t, h, payload), reg)
	if err != nil {
		t.Fatal(err)
	}
	ref := collector.PayloadRef{Provider: reporttest.Contract, Version: reporttest.PayloadVersion}
	alone := collector.NamespaceExtractors{ref: reporttest.Extractor{}}
	with := extractors()
	with[ref] = reporttest.Extractor{}
	ns := projection.Scope{Name: "shop", UID: "ns-shop"}
	a, errA := doc.ProjectNamespace(ns, alone)
	b, errB := doc.ProjectNamespace(ns, with)
	if errA != nil || errB != nil || !bytes.Equal(a.Payload, b.Payload) {
		t.Fatalf("the Trivy extractor changed another provider's projection: %v %v", errA, errB)
	}
	if _, err := doc.ProjectNamespace(ns, extractors()); !errors.Is(err, collector.ErrNamespaceProjection) {
		t.Fatalf("the Trivy extractor projected another provider's capture: %v", err)
	}
}
