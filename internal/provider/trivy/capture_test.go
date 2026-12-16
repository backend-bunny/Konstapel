package trivy_test

// Task 3.3: the konstapel-trivy/v1 capture payload in a version 3 capture
// envelope with no registration, read only through collector.ReadCapture
// and CheckEvaluator and decoded strictly. No production code writes it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// trivyRegistry is a test registry that installs the unregistered Trivy
// descriptor beside Kyverno, as a release that registers Trivy would.
func trivyRegistry(t *testing.T, ds ...provider.Descriptor) *provider.Registry {
	t.Helper()
	if len(ds) == 0 {
		ds = []provider.Descriptor{trivy.Descriptor()}
	}
	r, err := provider.New(kyverno.Contract, append([]provider.Descriptor{kyverno.Descriptor()}, ds...)...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func trivyHeader() collector.CaptureHeader {
	return collector.CaptureHeader{Version: collector.CaptureEnvelopeVersion, Provider: trivy.Contract, PayloadVersion: trivy.CaptureVersion, EvaluatorVersion: trivy.EvaluatorVersion}
}

func envelope(t *testing.T, h collector.CaptureHeader, payload json.RawMessage) []byte {
	t.Helper()
	raw, err := collector.EncodeEnvelope(h, payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// frozenAge is the effective maxEvidenceAge the test runs freeze: the
// default of 2 hours, which every test input's record also states.
const frozenAge = 2 * time.Hour

// goldenAssessedAt is the frozen evidence-age reference time (owner
// decision O3) of payloads that tests encode directly, as in the golden.
// Evaluation inputs replace it with their own evaluation time
// (inputOf, trivy.WithAssessedAt), as a run that closes then freezes it.
var goldenAssessedAt = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func encode(t *testing.T, c trivy.Collection) json.RawMessage {
	t.Helper()
	p, err := trivy.EncodePayload(c, frozenAge, goldenAssessedAt)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ---- A collection with every attribution status ----

// mixedPhases are namespaces whose uses end in every attribution status:
//   - shop: app Correlated (a High finding), init Competing;
//   - cart: app Rejected (another digest), init Missing;
//   - edge: init Unresolved (no kubelet digest), its report rejected;
//   - noisy: a listed object without identity, so nothing is Correlated;
//   - gone: the list fails, so every use is Unresolved.
func mixedPhases() []phase {
	return []phase{
		shopPhase("shop", "registry.example/init@"+digestInit),
		shopPhase("cart", "registry.example/init@"+digestInit),
		shopPhase("edge", "registry.example/init:1"),
		shopPhase("noisy", "registry.example/init@"+digestInit),
		shopPhase("gone", "registry.example/init@"+digestInit),
	}
}

func mixedReports() map[string][]object {
	high := vuln{"CVE-1", "openssl", "HIGH", ""}
	low := vuln{"CVE-2", "zlib", "LOW", "1.2"}
	unidentified := vulnerabilityReport("noisy", "replicaset-web-1-other", "app", digestApp)
	delete(unidentified["metadata"].(object), "uid")
	return map[string][]object{
		"shop": {
			vulnerabilityReport("shop", "replicaset-web-1-app", "app", digestApp, high, low),
			vulnerabilityReport("shop", "replicaset-web-1-init", "init", digestInit),
			vulnerabilityReport("shop", "replicaset-web-1-init-copy", "init", digestInit, low),
			vulnerabilityReport("shop", "replicaset-web-1-sidecar", "sidecar", digestApp, high),
		},
		"cart": {
			vulnerabilityReport("cart", "replicaset-web-1-app", "app", digestInit, high),
		},
		"edge": {
			vulnerabilityReport("edge", "replicaset-web-1-app", "app", digestApp),
			vulnerabilityReport("edge", "replicaset-web-1-init", "init", digestInit),
		},
		"noisy": {
			vulnerabilityReport("noisy", "replicaset-web-1-app", "app", digestApp),
			unidentified,
		},
	}
}

func mixedCollection(t *testing.T, lists map[string][]object) (collector.ContainerInventory, trivy.Collection, []string) {
	t.Helper()
	ps := mixedPhases()
	inv := freeze(t, ps...)
	src := stubSources{lists: lists, errs: map[string]error{"gone": errors.New("vulnerabilityreports is forbidden")}}
	got, limits, err := trivy.Collect(context.Background(), collectionOf(t, inv, scopeOf(ps...)), src)
	if err != nil {
		t.Fatal(err)
	}
	return inv, got, limits
}

func attributionStatuses(c trivy.Collection) map[string]trivy.AttributionStatus {
	out := map[string]trivy.AttributionStatus{}
	for _, u := range c.Uses {
		out[u.Namespace+"/"+u.Container.Name] = u.Status
	}
	return out
}

// The mixed collection covers every status; the golden and the
// determinism test depend on that.
func TestMixedCollectionCoversEveryStatus(t *testing.T) {
	_, got, _ := mixedCollection(t, mixedReports())
	want := map[string]trivy.AttributionStatus{
		"shop/app": trivy.Correlated, "shop/init": trivy.Competing,
		"cart/app": trivy.Rejected, "cart/init": trivy.Missing,
		"edge/app": trivy.Correlated, "edge/init": trivy.Unresolved,
		"noisy/app": trivy.Unresolved, "noisy/init": trivy.Unresolved,
		"gone/app": trivy.Unresolved, "gone/init": trivy.Unresolved,
	}
	if s := attributionStatuses(got); !reflect.DeepEqual(s, want) {
		t.Fatalf("statuses %v, want %v", s, want)
	}
}

// ---- Reading back ----

// A Trivy capture reads back through collector.ReadCapture and
// CheckEvaluator with a registry that installs the descriptor: the header
// is the in-tree identity without a registration, the payload is the
// collection exactly, and it belongs to the frozen container inventory.
// The unknown provenance stays explicit after the round trip.
func TestCaptureReadsBack(t *testing.T) {
	type tc struct {
		inv collector.ContainerInventory
		c   trivy.Collection
	}
	cases := map[string]tc{}
	inv, mixed, _ := mixedCollection(t, mixedReports())
	cases["every status"] = tc{inv, mixed}
	p := rolloutPhase(t)
	rollout := freeze(t, p)
	real, _ := mustCollect(t, reportCluster(t, append(operatorWritten(t, rawReports(t, "vulnerabilityreports.json")),
		rawReports(t, "vulnerabilityreports-before-rollout.json")...)), collectionOf(t, rollout, scopeOf(p)))
	cases["real 1.1 rollout reports"] = tc{rollout, real}
	empty := freeze(t)
	cases["no included use"] = tc{empty, trivy.Collection{Namespaces: []trivy.NamespaceRead{}, Reports: []trivy.Report{}, Uses: []trivy.UseAttribution{}}}

	r := trivyRegistry(t)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			raw := envelope(t, trivyHeader(), encode(t, c.c))
			h, got, err := trivy.ReadCapture(raw, r)
			if err != nil {
				t.Fatal(err)
			}
			if h != trivyHeader() || h.Registration != nil {
				t.Errorf("header %s", h)
			}
			if got.PayloadVersion != trivy.CaptureVersion || !reflect.DeepEqual(got.Collection, c.c) {
				t.Fatalf("the payload does not read back as the collection")
			}
			if err := got.CheckInventory(c.inv); err != nil {
				t.Fatal(err)
			}
			for _, rep := range got.Reports {
				pv := rep.Provenance
				if pv.ScanTime.State != trivy.ProvenanceUnknown || pv.Database.State != trivy.ProvenanceUnknown ||
					pv.Scanner.Attribution != trivy.ProvenanceUnattributed || pv.Configuration.Attribution != trivy.ProvenanceUnattributed {
					t.Errorf("%s: provenance %+v", rep.Name, pv)
				}
			}
		})
	}
	if len(real.Reports) != 3 || len(real.Uses) != 3 {
		t.Fatalf("the rollout collection retains %d reports and %d uses", len(real.Reports), len(real.Uses))
	}
}

// The payload format is pinned by a golden capture: the current encoder
// reproduces it byte for byte, and the decoder reads it. Regenerate it
// with KONSTAPEL_UPDATE_GOLDEN=1 only for an intended change, which needs
// a new payload version once any release has written payload 1.
func TestCaptureGolden(t *testing.T) {
	_, c, _ := mixedCollection(t, mixedReports())
	got := envelope(t, trivyHeader(), encode(t, c))
	path := filepath.Join("testdata", "capture-v1-mixed.json")
	if os.Getenv("KONSTAPEL_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(slices.Clone(got), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (regenerate with KONSTAPEL_UPDATE_GOLDEN=1)", err)
	}
	want = bytes.TrimSuffix(want, []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Fatalf("the payload encoding drifted from %s (regenerate with KONSTAPEL_UPDATE_GOLDEN=1 only for an intended change)", path)
	}
	_, p, err := trivy.ReadCapture(want, trivyRegistry(t))
	if err != nil || !reflect.DeepEqual(p.Collection, c) {
		t.Fatalf("the golden does not read back: %v", err)
	}
	// The golden freezes the effective maxEvidenceAge (owner decision C,
	// task 3.13) and not the reference time, which is the provider
	// record's evaluatedAt (design open point O3).
	if !bytes.Contains(want, []byte(`"payload":{"payloadVersion":1,"maxEvidenceAge":"2h0m0s",`)) || p.MaxEvidenceAge != "2h0m0s" {
		t.Errorf("the golden does not freeze maxEvidenceAge 2h0m0s")
	}
	for _, claim := range []string{"evaluatedAt", "referenceTime"} {
		if bytes.Contains(want, []byte(claim)) {
			t.Errorf("the golden payload carries %s", claim)
		}
	}
	// The golden states no scan provenance.
	for _, claim := range []string{"configAtScanTime", "atScanTime", `"Attributed"`, `"Known"`, "databaseVersion"} {
		if bytes.Contains(want, []byte(claim)) {
			t.Errorf("the golden claims %s", claim)
		}
	}
}

// Serialization is a function of the frozen inputs and the set of
// reports: every listing order of every namespace, and every order of a
// report's findings, gives the same payload bytes.
func TestCaptureSerializationIsDeterministic(t *testing.T) {
	base := mixedReports()
	_, c, wantLimits := mixedCollection(t, base)
	want := encode(t, c)
	shop := base["shop"]
	runs := 0
	for _, perm := range permutations(len(shop)) {
		lists := map[string][]object{}
		for ns, rs := range base {
			lists[ns] = slices.Clone(rs)
			slices.Reverse(lists[ns])
		}
		lists["shop"] = nil
		for _, i := range perm {
			r := deepCopy(t, shop[i])
			slices.Reverse(r["report"].(object)["vulnerabilities"].([]any))
			lists["shop"] = append(lists["shop"], r)
		}
		_, got, limits := mixedCollection(t, lists)
		if b := encode(t, got); !bytes.Equal(b, want) {
			t.Fatalf("listing order %v changes the payload", perm)
		}
		slices.Sort(limits)
		sorted := slices.Sorted(slices.Values(wantLimits))
		if !slices.Equal(limits, sorted) {
			t.Fatalf("listing order %v changes the limitations: %v", perm, limits)
		}
		runs++
	}
	if runs != 24 {
		t.Fatalf("%d orders", runs)
	}
}

func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{{}}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for i := 0; i <= len(p); i++ {
			q := append(append(slices.Clone(p[:i]), n-1), p[i:]...)
			out = append(out, q)
		}
	}
	return out
}

// ---- Refusals ----

// registrationReaders accept every registration: they show that the
// Trivy reader refuses a registration itself, not only because the
// built-in registry does.
type registrationReaders struct{ *provider.Registry }

func (registrationReaders) CheckRegistration(string, *collector.CaptureRegistration) error {
	return nil
}

// Unsupported payload and evaluator versions, another provider, a legacy
// document, the production registry and a registration are each refused
// explicitly, as an unsupported capture; nothing reads as an empty
// capture.
func TestCaptureRefusesWhatItCannotRead(t *testing.T) {
	_, c, _ := mixedCollection(t, mixedReports())
	payload := encode(t, c)
	r := trivyRegistry(t)
	reads12 := trivy.Descriptor()
	reads12.Capture.Read = []int{1, 2}
	reg := &collector.CaptureRegistration{Name: "trivy", UID: "uid", Revision: 1, ReleaseDigest: "sha256:" + strings.Repeat("1", 64),
		Protocol: "konstapel.provider.v1", ProtocolRevision: 1}
	with := func(change func(*collector.CaptureHeader)) []byte {
		h := trivyHeader()
		change(&h)
		return envelope(t, h, payload)
	}
	kyvernoCapture, err := os.ReadFile("../../../testdata/assessments/kyverno-1.19.2-background/capture.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		raw     []byte
		readers collector.CaptureReaders
		want    string
	}{
		"production registry":                   {envelope(t, trivyHeader(), payload), installed.Registry(), "konstapel-trivy/v1 is not installed"},
		"payload version not in capture.read":   {with(func(h *collector.CaptureHeader) { h.PayloadVersion = 2 }), r, "reads capture versions [1], not 2"},
		"payload version the decoder lacks":     {with(func(h *collector.CaptureHeader) { h.PayloadVersion = 2 }), trivyRegistry(t, reads12), "payload version 2 is not read by this build"},
		"evaluator version":                     {with(func(h *collector.CaptureHeader) { h.EvaluatorVersion = 2 }), r, "evaluates with evaluator version 1, not 2"},
		"registration, built-in readers":        {with(func(h *collector.CaptureHeader) { h.Registration = reg }), r, "not by built-in providers' readers"},
		"registration, registration readers":    {with(func(h *collector.CaptureHeader) { h.Registration = reg }), registrationReaders{r}, "is an in-tree provider and has none"},
		"Kyverno legacy capture":                {kyvernoCapture, r, "is not a konstapel-trivy/v1 capture"},
		"Kyverno envelope":                      {envelope(t, collector.CaptureHeader{Provider: kyverno.Contract, PayloadVersion: 2, EvaluatorVersion: 1}, compact(t, kyvernoCapture)), r, "is not a konstapel-trivy/v1 capture"},
		"no readers":                            {envelope(t, trivyHeader(), payload), nil, "no installed providers"},
		"payload version inside the payload":    {envelope(t, trivyHeader(), mutate(t, payload, func(o object) { o["payloadVersion"] = 2 })), r, "payloadVersion 2 is not the header's 1"},
		"payload is not a Trivy payload":        {envelope(t, trivyHeader(), compact(t, kyvernoCapture)), r, "unknown field"},
		"registered provider's capture readers": {mustRead(t, "../../../testdata/providers/replay/package/capture.json"), r, "example-reporting/v1 is not installed"},
	} {
		t.Run(name, func(t *testing.T) {
			_, p, err := trivy.ReadCapture(tc.raw, tc.readers)
			if !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want an unsupported capture naming %q", err, tc.want)
			}
			if !reflect.DeepEqual(p, trivy.Payload{}) {
				t.Errorf("a refused capture returned a payload")
			}
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func compact(t *testing.T, raw []byte) json.RawMessage {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func mutate(t *testing.T, payload json.RawMessage, change func(object)) json.RawMessage {
	t.Helper()
	var o object
	if err := json.Unmarshal(payload, &o); err != nil {
		t.Fatal(err)
	}
	change(o)
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func at(o object, path ...any) object {
	var cur any = o
	for _, p := range path {
		switch k := p.(type) {
		case string:
			cur = cur.(object)[k]
		case int:
			cur = cur.([]any)[k]
		}
	}
	return cur.(object)
}

// findUse is the index of the use of namespace ns and container name in a
// decoded payload.
func findUse(o object, ns, name string) int {
	for i, u := range o["uses"].([]any) {
		if u.(object)["namespace"] == ns && u.(object)["container"].(object)["name"] == name {
			return i
		}
	}
	panic(ns + "/" + name)
}

func findReport(o object, ns, name string) int {
	for i, r := range o["reports"].([]any) {
		if r.(object)["namespace"] == ns && r.(object)["name"] == name {
			return i
		}
	}
	panic(ns + "/" + name)
}

// The decoder is strict: an unknown or missing member, data after the
// payload, a list out of canonical order, a report no use names, evidence
// that is not evidence for its use, a status its reasons or reports
// contradict, and any provenance stated as known are refused. Payload 1
// cannot state scan provenance (design seam row 13).
func TestCaptureDecoderIsStrict(t *testing.T) {
	_, c, _ := mixedCollection(t, mixedReports())
	payload := encode(t, c)
	if _, err := trivy.DecodePayload(trivy.CaptureVersion, payload); err != nil {
		t.Fatal(err)
	}
	var o object
	if err := json.Unmarshal(payload, &o); err != nil {
		t.Fatal(err)
	}
	shopApp, shopInit, cartApp, cartInit := findUse(o, "shop", "app"), findUse(o, "shop", "init"), findUse(o, "cart", "app"), findUse(o, "cart", "init")
	shopAppReport := findReport(o, "shop", "replicaset-web-1-app")
	for name, change := range map[string]func(object){
		"unknown top-level member":  func(o object) { o["limitations"] = []any{} },
		"unknown report member":     func(o object) { at(o, "reports", 0)["configAtScanTime"] = "x" },
		"unknown provenance member": func(o object) { at(o, "reports", 0, "provenance")["scanID"] = "x" },
		"unknown use member":        func(o object) { at(o, "uses", 0)["decided"] = true },
		"unknown finding member":    func(o object) { at(o, "reports", shopAppReport, "findings", 0)["score"] = 9.8 },
		"no uses":                   func(o object) { delete(o, "uses") },
		"null reports":              func(o object) { o["reports"] = nil },
		"no findings":               func(o object) { delete(at(o, "reports", 0), "findings") },
		"scan time stated":          func(o object) { at(o, "reports", 0, "provenance", "scanTime")["state"] = "Known" },
		"database stated":           func(o object) { at(o, "reports", 0, "provenance", "database")["reason"] = "" },
		"scanner attributed":        func(o object) { at(o, "reports", 0, "provenance", "scanner")["attribution"] = "Attributed" },
		"configuration attributed":  func(o object) { at(o, "reports", 0, "provenance", "configuration")["attribution"] = "Attributed" },
		"configuration reason": func(o object) {
			at(o, "reports", 0, "provenance", "configuration")["reason"] = "ScannerConfigurationAtScanTime"
		},
		"processing time problem": func(o object) {
			at(o, "reports", 0, "provenance")["processedAtProblem"] = trivy.ReasonEvaluationTimeMissing
		},
		"unknown writer problem":        func(o object) { at(o, "reports", 0, "provenance")["writerProblem"] = "Someone" },
		"reports out of order":          func(o object) { slices.Reverse(o["reports"].([]any)) },
		"uses out of order":             func(o object) { slices.Reverse(o["uses"].([]any)) },
		"use listed twice":              func(o object) { o["uses"] = append(o["uses"].([]any), o["uses"].([]any)[0]) },
		"findings out of order":         func(o object) { slices.Reverse(at(o, "reports", shopAppReport)["findings"].([]any)) },
		"report no use names":           func(o object) { at(o, "uses", cartApp)["rejected"] = []any{} },
		"report of an unread namespace": func(o object) { at(o, "reports", 0)["namespaceUID"] = "ns-other" },
		"namespace listed twice":        func(o object) { o["namespaces"] = append(o["namespaces"].([]any), o["namespaces"].([]any)[0]) },
		"evidence for another digest":   func(o object) { at(o, "uses", shopApp)["digest"] = digestInit },
		"evidence of another subject":   func(o object) { at(o, "uses", shopApp, "subject")["uid"] = "other-rs" },
		"correlated with reasons":       func(o object) { at(o, "uses", shopApp)["reasons"] = []any{trivy.ReasonReportMissing} },
		"competing turned correlated":   func(o object) { u := at(o, "uses", shopInit); u["status"] = "Correlated"; delete(u, "reasons") },
		"missing with a report":         func(o object) { at(o, "uses", cartInit)["reports"] = at(o, "uses", shopApp)["reports"] },
		"missing with a rejected report": func(o object) {
			at(o, "uses", cartInit)["rejected"] = []any{object{"namespace": "cart", "name": "replicaset-web-1-app", "uid": "uid-replicaset-web-1-app", "reason": trivy.ReasonReportDigestMismatch}}
		},
		"rejected with another reason":  func(o object) { at(o, "uses", cartApp)["reasons"] = []any{trivy.ReasonReportMissing} },
		"competing without its reason":  func(o object) { delete(at(o, "uses", shopInit), "reasons") },
		"unresolved without a reason":   func(o object) { delete(at(o, "uses", findUse(o, "gone", "app")), "reasons") },
		"evidence of another container": func(o object) { at(o, "reports", shopAppReport)["container"] = "sidecar" },
		"missing turned correlated":     func(o object) { u := at(o, "uses", cartInit); u["status"] = "Correlated"; delete(u, "reasons") },
		"rejected without reports":      func(o object) { delete(at(o, "uses", cartApp), "rejected") },
		"unknown status":                func(o object) { at(o, "uses", 0)["status"] = "Passed" },
		"unknown reason": func(o object) {
			at(o, "uses", cartInit)["status"] = "Unresolved"
			at(o, "uses", cartInit)["reasons"] = []any{"Guessed"}
		},
		"unknown rejection reason": func(o object) { at(o, "uses", cartApp, "rejected", 0)["reason"] = "Old" },
		"ephemeral container":      func(o object) { at(o, "uses", cartInit, "container")["kind"] = "Ephemeral" },
		"pod and workload":         func(o object) { at(o, "uses", cartInit)["workloadUID"] = "x" },
		"no pod and no workload":   func(o object) { delete(at(o, "uses", cartInit), "podUID") },
		"payload version 0":        func(o object) { o["payloadVersion"] = 0 },
		// The frozen effective maxEvidenceAge (owner decision C, task
		// 3.13) is required, positive and canonical.
		"maxEvidenceAge absent":        func(o object) { delete(o, "maxEvidenceAge") },
		"maxEvidenceAge empty":         func(o object) { o["maxEvidenceAge"] = "" },
		"maxEvidenceAge invalid":       func(o object) { o["maxEvidenceAge"] = "two hours" },
		"maxEvidenceAge zero":          func(o object) { o["maxEvidenceAge"] = "0s" },
		"maxEvidenceAge negative":      func(o object) { o["maxEvidenceAge"] = "-2h0m0s" },
		"maxEvidenceAge not canonical": func(o object) { o["maxEvidenceAge"] = "2h" },
		"maxEvidenceAge a number":      func(o object) { o["maxEvidenceAge"] = 7200 },
		"maxEvidenceAge null":          func(o object) { o["maxEvidenceAge"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			raw := mutate(t, payload, change)
			if _, err := trivy.DecodePayload(trivy.CaptureVersion, raw); err == nil {
				t.Fatal("the decoder accepted the payload")
			}
			if _, _, err := trivy.ReadCapture(envelope(t, trivyHeader(), raw), trivyRegistry(t)); !errors.Is(err, collector.ErrUnsupportedCapture) {
				t.Fatalf("ReadCapture: %v", err)
			}
			if _, err := trivy.EncodePayload(decodeLoose(t, raw), frozenAge, goldenAssessedAt); err == nil && !strings.HasPrefix(name, "unknown") &&
				!strings.HasPrefix(name, "maxEvidenceAge") && !strings.HasPrefix(name, "freshnessAssessedAt") && name != "payload version 0" {
				t.Errorf("the encoder writes a payload the decoder refuses")
			}
		})
	}
	if _, err := trivy.DecodePayload(trivy.CaptureVersion, append(slices.Clone(payload), []byte(" {}")...)); err == nil || !strings.Contains(err.Error(), "data after") {
		t.Errorf("data after the payload: %v", err)
	}
	// The writer refuses a bound the decoder would refuse, and writes the
	// canonical form.
	for _, age := range []time.Duration{0, -time.Hour} {
		if _, err := trivy.EncodePayload(c, age, goldenAssessedAt); err == nil {
			t.Errorf("the encoder wrote maxEvidenceAge %s", age)
		}
	}
	p, err := trivy.DecodePayload(trivy.CaptureVersion, encode(t, c))
	if err != nil || p.MaxEvidenceAge != "2h0m0s" {
		t.Errorf("the encoder wrote maxEvidenceAge %q: %v", p.MaxEvidenceAge, err)
	}
}

// decodeLoose decodes a mutated payload without the strict rules, to
// show that the encoder refuses what the decoder refuses.
func decodeLoose(t *testing.T, raw json.RawMessage) trivy.Collection {
	t.Helper()
	var p trivy.Payload
	_ = json.Unmarshal(raw, &p)
	return p.Collection
}

// A payload that is valid on its own is refused against another frozen
// container inventory: a use missing, added or with another digest, a
// namespace added or missing, and a payload of another run's inventory.
func TestCapturePayloadBelongsToItsInventory(t *testing.T) {
	inv, c, _ := mixedCollection(t, mixedReports())
	p, err := trivy.DecodePayload(trivy.CaptureVersion, encode(t, c))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckInventory(inv); err != nil {
		t.Fatal(err)
	}
	other := freeze(t, shopPhase("shop", "registry.example/init@"+digestInit))
	withDigest := p
	withDigest.Uses = slices.Clone(p.Uses)
	for i, u := range withDigest.Uses {
		if u.Status == trivy.Missing {
			u.Digest = digestApp
			withDigest.Uses[i] = u
		}
	}
	dropped := p
	dropped.Uses = slices.DeleteFunc(slices.Clone(p.Uses), func(u trivy.UseAttribution) bool { return u.Status == trivy.Missing })
	extraNS := p
	extraNS.Namespaces = append(slices.Clone(p.Namespaces), trivy.NamespaceRead{Name: "elsewhere", UID: "ns-elsewhere"})
	for name, tc := range map[string]struct {
		p   trivy.Payload
		inv collector.ContainerInventory
	}{
		"another inventory":  {p, other},
		"another digest":     {withDigest, inv},
		"a use dropped":      {dropped, inv},
		"a namespace added":  {extraNS, inv},
		"an empty inventory": {p, freeze(t)},
		"a status changed":   {changeStatus(p), inv},
	} {
		if err := tc.p.CheckInventory(tc.inv); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// changeStatus turns the Missing use into an Unresolved one, which is
// valid on its own but not the correlation rule's answer.
func changeStatus(p trivy.Payload) trivy.Payload {
	p.Uses = slices.Clone(p.Uses)
	for i, u := range p.Uses {
		if u.Status == trivy.Missing {
			u.Status, u.Reasons = trivy.Unresolved, []string{trivy.ReasonScanSubjectUnknown}
			p.Uses[i] = u
		}
	}
	return p
}

// ---- Other captures are unchanged ----

// Installing the Trivy descriptor changes how no other capture reads:
// the saved legacy captures, Kyverno payload 2 and 3 envelopes and a
// registered provider's capture read (or are refused) exactly as with the
// production registry, and the Trivy reader refuses each of them.
func TestOtherCapturesAreUnchanged(t *testing.T) {
	root := "../../../"
	captures := map[string][]byte{}
	for _, path := range []string{
		"testdata/capture.json",
		"testdata/assessments/kyverno-1.19.2-background/capture.json",
		"testdata/providers/conformance/v1/konstapel-kyverno/windows-not-applicable/capture.json",
		"testdata/providers/replay/package/capture.json",
		"testdata/providers/replay/combined-package/capture.json",
	} {
		captures[path] = mustRead(t, filepath.Join(root, path))
	}
	v2 := captures["testdata/assessments/kyverno-1.19.2-background/capture.json"]
	captures["Kyverno payload 2 envelope"] = envelope(t, collector.CaptureHeader{Provider: kyverno.Contract, PayloadVersion: collector.CaptureV2Version, EvaluatorVersion: 1}, compact(t, v2))
	captures["Kyverno payload 3 envelope"] = kyvernoV3(t, v2)
	production, withTrivy := installed.Registry(), trivyRegistry(t)
	for name, raw := range captures {
		t.Run(name, func(t *testing.T) {
			want, werr := collector.ReadCapture(raw, production)
			got, gerr := collector.ReadCapture(raw, withTrivy)
			if (werr == nil) != (gerr == nil) || !errors.Is(gerr, collector.ErrUnsupportedCapture) && gerr != nil {
				t.Fatalf("production: %v; with Trivy: %v", werr, gerr)
			}
			if werr == nil {
				if got.Header != want.Header || !bytes.Equal(got.Payload, want.Payload) {
					t.Fatalf("header %s and payload differ from production's %s", got.Header, want.Header)
				}
				if err := got.CheckEvaluator(withTrivy); err != nil {
					t.Fatal(err)
				}
				wk, werr := want.KyvernoCapture()
				gk, gerr := got.KyvernoCapture()
				if !reflect.DeepEqual(wk, gk) || (werr == nil) != (gerr == nil) {
					t.Fatalf("the Kyverno capture reads differently: %v / %v", werr, gerr)
				}
			} else {
				var ws, gs *provider.SelectionError
				if errors.As(werr, &ws) != errors.As(gerr, &gs) || ws != nil && ws.Reason != gs.Reason {
					t.Fatalf("refused differently: %v / %v", werr, gerr)
				}
			}
			if _, _, err := trivy.ReadCapture(raw, withTrivy); !errors.Is(err, collector.ErrUnsupportedCapture) {
				t.Fatalf("the Trivy reader read another capture: %v", err)
			}
		})
	}
	if _, err := collector.ReadCapture(captures["testdata/assessments/kyverno-1.19.2-background/capture.json"], production); err != nil {
		t.Fatal(err)
	}
}

// kyvernoV3 is a Kyverno payload 3 envelope of the saved version 2
// capture, as the controller writes it.
func kyvernoV3(t *testing.T, v2 []byte) []byte {
	t.Helper()
	var c collector.CaptureV2
	if err := json.Unmarshal(v2, &c); err != nil {
		t.Fatal(err)
	}
	var bs []collector.Boundary
	for _, w := range c.Workloads {
		bs = append(bs, collector.Boundary{WorkloadUID: w.UID, StateSHA256: w.StateSHA256, Since: c.Window.Started.Add(-time.Hour)})
	}
	raw, err := collector.EncodeCaptureV3(collector.CaptureV3{Version: collector.CaptureV3Version, Capture: c,
		EvaluationInputs: collector.FreezeEvaluationInputs(2*time.Hour, bs)}, collector.LegacyEvaluatorVersion)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---- Readers before writers ----

// The production writer of Trivy captures is the shared in-tree run,
// through Trivy's in-tree implementation (task 3.4): the payload encoder
// is called only by Reporting.FreezeReferenceTime, the in-tree run's
// freezing of its closure into what Reporting.Collect collected (owner
// decision O3), and by the namespace extractor (Extractor.Extract). The production registry installs the descriptor
// only as a package reader (owner decision B, task 3.14), with
// PackageReader, which has no Collect. Its runtime registration, which
// the in-tree run reads its own captures back with, knows no Trivy
// contract and installs no writer, so no production run writes a
// konstapel-trivy/v1 capture. Only the reader set reads one.
func TestNoProductionWriterOfTrivyCaptures(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	var callers []string
	for _, pkg := range pkgs {
		for name, f := range pkg.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				owner := fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					if id, ok := fn.Recv.List[0].Type.(*ast.Ident); ok {
						owner = id.Name + "." + owner
					}
				}
				ast.Inspect(fn, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "encodePayload" {
							callers = append(callers, name+":"+owner)
						}
					}
					return true
				})
			}
		}
	}
	slices.Sort(callers)
	if want := []string{"reporting.go:Extractor.Extract", "reporting.go:Reporting.FreezeReferenceTime"}; !slices.Equal(callers, want) {
		t.Fatalf("production callers of the Trivy payload writer %v, want %v", callers, want)
	}
	r := installed.Registry()
	if err := r.CheckCapture(trivy.Contract, trivy.CaptureVersion); err == nil {
		t.Error("the production runtime registry reads Trivy captures: Trivy is registered")
	}
	if err := r.Readers().CheckCapture(trivy.Contract, trivy.CaptureVersion); err != nil {
		t.Errorf("the production reader set does not read Trivy captures: %v", err)
	}
	if impl, err := r.Readers().ReportingReader(trivy.Contract); err != nil {
		t.Error(err)
	} else if _, collects := impl.(provider.Reporting); collects {
		t.Error("the production Trivy reader is a writer")
	}
	if _, err := r.Reporting(trivy.Contract); err == nil || slices.Contains(r.ReportingContracts(), trivy.Contract) {
		t.Error("the production registry installs a Trivy in-tree implementation (a writer)")
	}
	var impl any = trivy.Payload{}
	if _, ok := impl.(provider.Reporting); ok {
		t.Error("the payload type is an in-tree reporting implementation")
	}
}
