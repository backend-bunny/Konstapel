package c2p_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
)

// kyvernoConversionGolden pins Kyverno's C2P conversion and snapshot path
// byte for byte (add-trivy-vulnerability-assessment task 5.1): what the
// konstapel-provider plugin's dispatch and the in-process
// collector.SnapshotProvider return for Kyverno payload 2 and payload 3
// packages and for attributable observations that carry reasons, the
// OSCAL assessment results continuous export packages for them, and what
// the snapshot path (collector.ReadSnapshot, c2p.ReplayPackage) reads
// back. Large values are pinned by the sha256 digest of their JSON. It was recorded on main before the Trivy conversion of task 5.1
// changed the shared conversion code. Only generated identifiers and the
// export's own validation time are normalized; everything else is
// compared byte for byte. Regenerate only for an intended, versioned
// change with KONSTAPEL_UPDATE_GOLDEN=1.
const kyvernoConversionGolden = "../../../testdata/providers/replay/kyverno-conversion.golden.json"

type kyvernoConversion struct {
	// Direct is SnapshotProvider.GetResults over the frozen snapshot, and
	// Dispatched the plugin dispatch's GetResults over the package; both
	// through the C2P framework, as export and the plugin serve them.
	Direct     string `json:"direct"`
	Dispatched string `json:"dispatched,omitempty"`
	// Generate is the dispatch's refusal to regenerate the package.
	Generate string `json:"generate,omitempty"`
	// Results is the package's assessment-results.json, canonical
	// (canonicalOSCAL).
	Results string `json:"results,omitempty"`
	// Files are the digests of the package's capture and evaluation.
	Files map[string]string `json:"files,omitempty"`
	// Snapshot is collector.ReadSnapshot over the package's files, and
	// Replay c2p.ReplayPackage's report.
	Snapshot string          `json:"snapshot,omitempty"`
	Replay   json.RawMessage `json:"replay,omitempty"`
}

func TestKyvernoConversionIsUnchanged(t *testing.T) {
	ctx := context.Background()
	got := map[string]kyvernoConversion{}

	payload2 := exportSaved(t)
	c, boundaries := backgroundRun(t)
	payload3, _ := exportFrozen(t, c, boundaries, maxEvidenceAge)
	for name, e := range map[string]exported{"payload 2": payload2, "payload 3": payload3} {
		var out kyvernoConversion
		direct := &collector.SnapshotProvider{Snapshot: e.snap}
		if err := direct.Configure(ctx, nil); err != nil {
			t.Fatal(err)
		}
		out.Direct = digestGolden(t, aggregate(t, e.input, direct))
		p := &c2p.Provider{}
		if err := p.Configure(ctx, config(t, filepath.Join(e.dir, collector.CaptureFile))); err != nil {
			t.Fatal(err)
		}
		out.Dispatched = digestGolden(t, aggregate(t, e.input, p))
		if err := p.Generate(ctx, policy.Policy{}); err != nil {
			out.Generate = err.Error()
		}
		out.Results = digestGolden(t, canonicalOSCAL(t, filepath.Join(e.dir, "assessment-results.json")))
		out.Files = map[string]string{}
		for _, f := range []string{collector.CaptureFile, collector.EvaluationFile} {
			raw, err := os.ReadFile(filepath.Join(e.dir, f))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			out.Files[f] = hex.EncodeToString(sum[:])
		}
		raw, err := os.ReadFile(filepath.Join(e.dir, collector.CaptureFile))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := collector.ReadCapture(raw, installed.Registry())
		if err != nil {
			t.Fatal(err)
		}
		ev, err := os.ReadFile(filepath.Join(e.dir, collector.EvaluationFile))
		if err != nil {
			t.Fatal(err)
		}
		s, err := collector.ReadSnapshot(doc, installed.Registry(), ev)
		if err != nil {
			t.Fatal(err)
		}
		out.Snapshot = digestGolden(t, struct {
			Capture    collector.CaptureV2  `json:"capture"`
			Evaluation collector.Evaluation `json:"evaluation"`
		}{s.Capture, s.Evaluation})
		r, err := c2p.ReplayPackage(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		out.Replay = marshalGolden(t, r.Report())
		got[name] = out
	}

	// Attributable Kyverno observations can carry reasons (a usable
	// result beside a malformed one). Their conversion keeps its source
	// outcome reason and properties exactly.
	s := payload2.snap
	s.Evaluation.Observations = slices.Clone(s.Evaluation.Observations)
	n := 0
	for i, o := range s.Evaluation.Observations {
		o.Reasons = append(slices.Clone(o.Reasons), fmt.Sprintf("report r-%d result 0: missing outcome", i))
		s.Evaluation.Observations[i] = o
		if o.State == collector.Attributable {
			n++
		}
	}
	if n == 0 {
		t.Fatal("the saved capture has no attributable observation")
	}
	direct := &collector.SnapshotProvider{Snapshot: s}
	if err := direct.Configure(ctx, nil); err != nil {
		t.Fatal(err)
	}
	got["attributable with reasons"] = kyvernoConversion{Direct: digestGolden(t, aggregate(t, payload2.input, direct))}

	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if os.Getenv("KONSTAPEL_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(kyvernoConversionGolden, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(kyvernoConversionGolden)
	if err != nil {
		t.Fatalf("%v (regenerate with KONSTAPEL_UPDATE_GOLDEN=1)", err)
	}
	if !bytes.Equal(want, b) {
		t.Fatalf("Kyverno's conversion or snapshot path changed (golden %s)", kyvernoConversionGolden)
	}
}

func marshalGolden(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func digestGolden(t *testing.T, v any) string {
	t.Helper()
	sum := sha256.Sum256(marshalGolden(t, v))
	return hex.EncodeToString(sum[:])
}

var goldenUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// canonicalOSCAL is an OSCAL document in a form that does not depend on
// generated identifiers, the clock or the C2P framework's map order:
// every generated UUID, where it is defined and wherever it is
// referenced, is replaced by the digest of the object that defines it
// (with its UUIDs blanked), so references between objects are kept; the
// times the export and the framework take from the clock
// ("last-modified", "start") are removed; and every array is sorted by
// its members' JSON.
func canonicalOSCAL(t *testing.T, path string) any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// blank replaces every UUID and clock time in a copy of v and sorts
	// its arrays.
	var blank func(v any) any
	blank = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			out := map[string]any{}
			for k, e := range x {
				if k == "last-modified" || k == "start" {
					continue
				}
				out[k] = blank(e)
			}
			return out
		case []any:
			out := make([]any, len(x))
			for i := range x {
				out[i] = blank(x[i])
			}
			slices.SortFunc(out, func(a, b any) int { return bytes.Compare(marshalGolden(t, a), marshalGolden(t, b)) })
			return out
		case string:
			if goldenUUID.MatchString(x) {
				return "uuid"
			}
		}
		return v
	}
	ids := map[string]string{}
	var define func(v any)
	define = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if id, ok := x["uuid"].(string); ok && goldenUUID.MatchString(id) {
				ids[id] = "uuid:" + digestGolden(t, blank(x))[:16]
			}
			for _, e := range x {
				define(e)
			}
		case []any:
			for _, e := range x {
				define(e)
			}
		}
	}
	define(doc)
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			out := map[string]any{}
			for k, e := range x {
				if k == "last-modified" || k == "start" {
					continue
				}
				out[k] = walk(e)
			}
			return out
		case []any:
			out := make([]any, len(x))
			for i := range x {
				out[i] = walk(x[i])
			}
			slices.SortFunc(out, func(a, b any) int { return bytes.Compare(marshalGolden(t, a), marshalGolden(t, b)) })
			return out
		case string:
			if goldenUUID.MatchString(x) {
				if id, ok := ids[x]; ok {
					return id
				}
				return "uuid"
			}
		}
		return v
	}
	return walk(doc)
}
