package external_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
)

// Provider record version 3, the in-tree reporting-only provider's record
// (add-trivy-vulnerability-assessment task 3.6, design Decision 5): a
// strict record whose provider identity is the installed contract and its
// payload, evaluator and inventory versions, and nothing of a registered
// or remote identity.

const (
	registeredFixture = "../../../testdata/providers/replay/package"
	combinedFixture   = "../../../testdata/providers/replay/combined-package"
)

func inTreePackage(t *testing.T, o intreetest.PackageOptions) intreetest.InTreePackage {
	t.Helper()
	o.Root = "../../.."
	return intreetest.WritePackage(t, o)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// editJSON decodes raw into a generic document, applies f and encodes it
// indented, as writers write a record.
func editJSON(t *testing.T, raw []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestInTreeRecordReadsBack(t *testing.T) {
	for name, o := range map[string]intreetest.PackageOptions{"binding": {}, "namespace": {Namespace: true},
		"uncaptured": {Uncaptured: "Deadline"}, "no subjects": {Uncaptured: external.ReasonNoSubjects}} {
		t.Run(name, func(t *testing.T) {
			p := inTreePackage(t, o)
			raw := readFile(t, filepath.Join(p.Dir, collector.RegisteredRecordFile))
			rec, err := external.ReadInTreeRecord(raw)
			if err != nil {
				t.Fatal(err)
			}
			again, err := json.MarshalIndent(rec, "", "  ")
			if err != nil || !bytes.Equal(append(again, '\n'), raw) {
				t.Fatalf("the record does not re-encode to its bytes: %v", err)
			}
			if v, err := external.RecordVersionOf(raw); err != nil || v != external.RecordVersionInTree {
				t.Fatalf("version %d: %v", v, err)
			}
			for _, m := range []string{`"registration"`, `"releaseDigest"`, `"protocol"`, `"endpoint"`, `"implementation"`} {
				if bytes.Contains(raw, []byte(m)) {
					t.Errorf("the record carries %s", m)
				}
			}
			if o.Uncaptured == "" {
				capture := readFile(t, filepath.Join(p.Dir, collector.CaptureFile))
				doc, err := external.ReadInTreeCapture(capture, rec, intreetest.InTreeRegistry(t))
				if err != nil || doc.Header != rec.Provider.Header() || doc.Header.Registration != nil {
					t.Fatalf("capture %+v: %v", doc.Header, err)
				}
			}
		})
	}
}

// A version 3 record never carries a registered or remote identity, at
// its top level or in its provider identity, and is refused by name.
func TestInTreeRecordRefusesARemoteIdentity(t *testing.T) {
	p := inTreePackage(t, intreetest.PackageOptions{})
	raw := readFile(t, filepath.Join(p.Dir, collector.RegisteredRecordFile))
	var registered map[string]any
	if err := json.Unmarshal(readFile(t, filepath.Join(registeredFixture, collector.RegisteredRecordFile)), &registered); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(m map[string]any){
		"a registration":        func(m map[string]any) { m["registration"] = registered["registration"] },
		"an empty registration": func(m map[string]any) { m["registration"] = map[string]any{} },
		"an endpoint": func(m map[string]any) {
			m["endpoint"] = map[string]any{"namespace": "p", "service": "s", "port": 443, "serverName": "s.p.svc", "trustConfigMap": "ca", "trustKey": "ca.crt"}
		},
		"an evaluator endpoint":        func(m map[string]any) { m["evaluatorEndpoint"] = map[string]any{} },
		"a release digest":             func(m map[string]any) { m["releaseDigest"] = "sha256:" + strings.Repeat("1", 64) },
		"a protocol":                   func(m map[string]any) { m["protocol"] = "konstapel.provider.v1" },
		"an evaluator implementation":  func(m map[string]any) { m["implementation"] = "sha256:" + strings.Repeat("1", 64) },
		"capabilities":                 func(m map[string]any) { m["capabilities"] = []string{"Collect"} },
		"a provider registration name": func(m map[string]any) { m["provider"].(map[string]any)["registration"] = "example" },
		"a provider uid and revision": func(m map[string]any) {
			m["provider"].(map[string]any)["uid"] = "u"
			m["provider"].(map[string]any)["revision"] = 1
		},
		"a provider release digest": func(m map[string]any) {
			m["provider"].(map[string]any)["releaseDigest"] = "sha256:" + strings.Repeat("1", 64)
		},
		"a provider protocol":           func(m map[string]any) { m["provider"].(map[string]any)["protocolRevision"] = 1 },
		"a provider evaluator endpoint": func(m map[string]any) { m["provider"].(map[string]any)["evaluatorEndpoint"] = map[string]any{} },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := external.ReadInTreeRecord(editJSON(t, raw, f)); !errors.Is(err, external.ErrRemoteIdentity) {
				t.Fatalf("got %v, want %v", err, external.ErrRemoteIdentity)
			}
		})
	}
}

// The record is decoded strictly: no unknown member, no data after it,
// no other version, and no member of a registered record's evaluation.
func TestInTreeRecordIsStrict(t *testing.T) {
	p := inTreePackage(t, intreetest.PackageOptions{})
	raw := readFile(t, filepath.Join(p.Dir, collector.RegisteredRecordFile))
	for name, b := range map[string][]byte{
		"data after the record":      append(bytes.Clone(raw), []byte(`{}`)...),
		"garbage after the record":   append(bytes.Clone(raw), 'x'),
		"an unknown member":          editJSON(t, raw, func(m map[string]any) { m["extra"] = true }),
		"a registered evaluation":    editJSON(t, raw, func(m map[string]any) { m["evaluation"] = map[string]any{"observations": []any{}} }),
		"a registered assessment":    editJSON(t, raw, func(m map[string]any) { m["assessed"] = map[string]any{"results": []any{}} }),
		"a transferred result":       editJSON(t, raw, func(m map[string]any) { m["resultSha256"] = "sha256:" + strings.Repeat("1", 64) }),
		"a projection flag":          editJSON(t, raw, func(m map[string]any) { m["projected"] = true }),
		"an unknown provider member": editJSON(t, raw, func(m map[string]any) { m["provider"].(map[string]any)["name"] = "x" }),
		"no version":                 editJSON(t, raw, func(m map[string]any) { delete(m, "version") }),
		"version 1":                  editJSON(t, raw, func(m map[string]any) { m["version"] = 1 }),
		"version 2":                  editJSON(t, raw, func(m map[string]any) { m["version"] = 2 }),
		"version 4":                  editJSON(t, raw, func(m map[string]any) { m["version"] = 4 }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := external.ReadInTreeRecord(b); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	for name, path := range map[string]string{"version 1": registeredFixture, "version 2": combinedFixture} {
		if _, err := external.ReadInTreeRecord(readFile(t, filepath.Join(path, collector.RegisteredRecordFile))); err == nil ||
			!strings.Contains(err.Error(), "is not 3") {
			t.Errorf("%s record read as version 3: %v", name, err)
		}
	}
}

// A version 3 record is never read as a registered one: the version 1
// and 2 decoders refuse it, and registered replay names it.
func TestRegisteredReadersRefuseVersion3(t *testing.T) {
	p := inTreePackage(t, intreetest.PackageOptions{})
	raw := readFile(t, filepath.Join(p.Dir, collector.RegisteredRecordFile))
	if _, err := external.ReadRecord(raw); err == nil {
		t.Error("the version 1 decoder reads a version 3 record")
	}
	if _, err := external.ReadCombinedRecord(raw); err == nil {
		t.Error("the version 2 decoder reads a version 3 record")
	}
	// Without the in-tree members (so the strict decoders reach the
	// version), the refusal is by version.
	bare := editJSON(t, raw, func(m map[string]any) {
		for k := range m {
			if k != "version" {
				delete(m, k)
			}
		}
	})
	if _, err := external.ReadRecord(bare); err == nil || !strings.Contains(err.Error(), "version 3 is not 1") {
		t.Errorf("version 1 decoder: %v", err)
	}
	if _, err := external.ReadCombinedRecord(bare); err == nil || !strings.Contains(err.Error(), "version 3 is not 2") {
		t.Errorf("version 2 decoder: %v", err)
	}
	if _, err := external.ReplayPackage(context.Background(), p.Dir, nil); err == nil || !strings.Contains(err.Error(), "in-tree provider's record") {
		t.Errorf("registered replay: %v", err)
	}
}

// The record is consistent on its own: each rule refuses a record that
// breaks it.
func TestInTreeRecordValidates(t *testing.T) {
	p := inTreePackage(t, intreetest.PackageOptions{})
	raw := readFile(t, filepath.Join(p.Dir, collector.RegisteredRecordFile))
	prov := func(f func(p map[string]any)) func(m map[string]any) {
		return func(m map[string]any) { f(m["provider"].(map[string]any)) }
	}
	result := func(i int, f func(r map[string]any)) func(m map[string]any) {
		return func(m map[string]any) { f(m["results"].([]any)[i].(map[string]any)) }
	}
	check := func(f func(c map[string]any)) func(m map[string]any) {
		return func(m map[string]any) { f(m["checks"].([]any)[0].(map[string]any)) }
	}
	cases := map[string]func(m map[string]any){
		"a registrable contract":            prov(func(p map[string]any) { p["contract"] = "example-reporting/v1" }),
		"a malformed contract":              prov(func(p map[string]any) { p["contract"] = "konstapel-reporttest" }),
		"payload version 0":                 prov(func(p map[string]any) { p["payloadVersion"] = 0 }),
		"evaluator version 0":               prov(func(p map[string]any) { p["evaluatorVersion"] = 0 }),
		"an unknown inventory shape":        prov(func(p map[string]any) { p["inventoryShape"] = "Images" }),
		"no inventory shape":                prov(func(p map[string]any) { delete(p, "inventoryShape") }),
		"a container version for workloads": prov(func(p map[string]any) { p["containerInventoryVersion"] = 2 }),
		"containers without the inventory": prov(func(p map[string]any) {
			p["inventoryShape"], p["containerInventoryVersion"] = external.InventoryShapeContainers, collector.ContainerInventoryVersion
		}),
		"an unsupported container inventory version": prov(func(p map[string]any) {
			p["inventoryShape"], p["containerInventoryVersion"] = external.InventoryShapeContainers, 1
		}),
		"a container inventory for workloads": func(m map[string]any) {
			m["containers"] = map[string]any{"version": collector.ContainerInventoryVersion, "uses": []any{}, "unattributed": []any{}}
		},
		"supplements": func(m map[string]any) { m["inventory"].(map[string]any)["supplements"] = true },
		"other check kinds": func(m map[string]any) {
			m["inventory"].(map[string]any)["checkKinds"] = []string{"example.io/v1/Other"}
		},
		"a subject out of scope": func(m map[string]any) {
			m["inventory"].(map[string]any)["subjects"].([]any)[0].(map[string]any)["namespaceUID"] = "uid-x"
		},
		"an unrecorded check": func(m map[string]any) {
			m["inventory"].(map[string]any)["subjects"].([]any)[0].(map[string]any)["checks"] = []string{"other", "posture"}
		},
		"another cluster": func(m map[string]any) {
			m["inventory"].(map[string]any)["scope"].(map[string]any)["cluster"] = "kube-system:other"
		},
		"no checks":                      func(m map[string]any) { m["checks"] = []any{} },
		"a check twice":                  func(m map[string]any) { m["checks"] = append(m["checks"].([]any), m["checks"].([]any)[0]) },
		"another check revision":         check(func(c map[string]any) { c["checkRevision"] = "sha256:" + strings.Repeat("0", 64) }),
		"a malformed check revision":     check(func(c map[string]any) { c["checkRevision"] = "rev-1" }),
		"no definition":                  check(func(c map[string]any) { delete(c, "definition") }),
		"empty parameters":               check(func(c map[string]any) { c["parameters"] = map[string]any{} }),
		"non-canonical parameters":       check(func(c map[string]any) { c["parameters"] = json.RawMessage(`{"b":1, "a":2}`) }),
		"no content":                     func(m map[string]any) { m["content"] = []any{} },
		"a malformed content digest":     func(m map[string]any) { m["content"].([]any)[0].(map[string]any)["manifestDigest"] = "latest" },
		"no maxEvidenceAge":              func(m map[string]any) { m["inputs"] = map[string]any{} },
		"a non-canonical age":            func(m map[string]any) { m["inputs"] = map[string]any{"maxEvidenceAge": "2h"} },
		"a negative age":                 func(m map[string]any) { m["inputs"] = map[string]any{"maxEvidenceAge": "-2h0m0s"} },
		"an evaluation time not closure": func(m map[string]any) { m["evaluatedAt"] = "2026-12-11T09:59:00Z" },
		"a missing result":               func(m map[string]any) { m["results"] = m["results"].([]any)[:1] },
		"an extra result":                func(m map[string]any) { m["results"] = append(m["results"].([]any), m["results"].([]any)[0]) },
		"results out of order": func(m map[string]any) {
			r := m["results"].([]any)
			r[0], r[1] = r[1], r[0]
		},
		"an unknown state":             result(0, func(r map[string]any) { r["state"] = "Passed" }),
		"an unknown outcome":           result(0, func(r map[string]any) { r["outcome"] = "ok" }),
		"evidence after the closure":   result(0, func(r map[string]any) { r["evaluated"] = "2026-12-11T10:00:01Z" }),
		"attributable without a time":  result(0, func(r map[string]any) { delete(r, "evaluated") }),
		"missing evidence with a pass": result(0, func(r map[string]any) { r["state"] = "Missing" }),
		"evaluator stale scopes":       func(m map[string]any) { m["staleScopes"] = 1 },
		"uncaptured with results":      func(m map[string]any) { m["uncaptured"] = map[string]any{"reason": "Deadline"} },
		"a negative withheld count":    func(m map[string]any) { m["withheld"] = -1 },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := external.ReadInTreeRecord(editJSON(t, raw, f)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	u := inTreePackage(t, intreetest.PackageOptions{Uncaptured: "Deadline"})
	raw = readFile(t, filepath.Join(u.Dir, collector.RegisteredRecordFile))
	for name, f := range map[string]func(m map[string]any){
		"no reason":      func(m map[string]any) { m["uncaptured"] = map[string]any{"reason": ""} },
		"another reason": func(m map[string]any) { m["uncaptured"] = map[string]any{"reason": "Unavailable"} },
		"an evaluated result": result(0, func(r map[string]any) {
			r["state"], r["outcome"], r["evaluated"] = "Attributable", "pass", "2026-12-11T09:00:00Z"
		}),
	} {
		t.Run("uncaptured "+name, func(t *testing.T) {
			if _, err := external.ReadInTreeRecord(editJSON(t, raw, f)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// The capture is a version 3 envelope that records no registration and
// whose header is exactly the record's provider identity.
func TestInTreeCaptureIsTheRecordsProvider(t *testing.T) {
	p := inTreePackage(t, intreetest.PackageOptions{})
	rec := p.Record
	// A registry that reads payload versions 1 and 2 and the synthetic
	// provider under another name, so only the header check can refuse.
	d := reporttest.Descriptor()
	d.Capture.Read = []int{1, 2}
	other := reporttest.Descriptor()
	other.Name, other.Checks[0].Kind = "konstapel-reporttest-other", "reporttest.konstapel.io/v1/Other"
	reg, err := provider.New(kyverno.Contract, kyverno.Descriptor(), d, other)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func(h collector.CaptureHeader) []byte {
		b, err := collector.EncodeEnvelope(h, p.Payload)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, err := external.ReadInTreeCapture(envelope(rec.Provider.Header()), rec, reg); err != nil {
		t.Fatalf("the record's own header: %v", err)
	}
	h := rec.Provider.Header()
	h.PayloadVersion = 2
	payload2 := envelope(h)
	h = rec.Provider.Header()
	h.Provider = other.Contract()
	another := envelope(h)
	registration := envelope(rec.Provider.Header())
	registration = bytes.Replace(registration, []byte(`"evaluatorVersion":1,`), []byte(`"evaluatorVersion":1,"registration":{"name":"example","uid":"u","revision":1,"releaseDigest":"sha256:`+strings.Repeat("1", 64)+`","protocol":"konstapel.provider.v1","protocolRevision":1},`), 1)
	legacy := readFile(t, "../../../testdata/assessments/kyverno-1.19.2-background/capture.json")
	for name, tc := range map[string]struct {
		raw  []byte
		want error
	}{
		"another payload version": {payload2, collector.ErrUnsupportedCapture},
		"another provider":        {another, collector.ErrUnsupportedCapture},
		"a registration":          {registration, external.ErrRemoteIdentity},
		"a registered capture":    {readFile(t, filepath.Join(registeredFixture, collector.CaptureFile)), external.ErrRemoteIdentity},
		"a Kyverno capture":       {legacy, collector.ErrUnsupportedCapture},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := external.ReadInTreeCapture(tc.raw, rec, reg); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// The record's evaluator version must be installed.
	d.EvaluatorVersion = 2
	reg, err = provider.New(kyverno.Contract, kyverno.Descriptor(), d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := external.ReadInTreeCapture(envelope(rec.Provider.Header()), rec, reg); !errors.Is(err, collector.ErrUnsupportedCapture) {
		t.Fatalf("another evaluator: %v", err)
	}
}
