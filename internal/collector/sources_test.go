package collector

import (
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/publication"
)

// A combined package's evidence sources (add-narrow-scan-combined-evidence
// design Decision 5): one known source per expected observation, an
// operation identity only for the scan source of a binding package, and
// only in a registered package. Without sources nothing is checked.
func TestExportChecksEvidenceSources(t *testing.T) {
	capture := CaptureV2{Expected: []Expected{
		{Workload: Workload{UID: "w1"}, Check: Check{EnginePolicy: "p"}},
		{Workload: Workload{UID: "w2"}, Check: Check{EnginePolicy: "p"}},
	}}
	k1, k2 := capture.Expected[0].Key(), capture.Expected[1].Key()
	scan := EvidenceSource{Source: "Scan", OperationID: "op-1", ResultSHA256: "sha256:" + strings.Repeat("a", 64)}
	existing := EvidenceSource{Source: "Existing", ResultSHA256: "sha256:" + strings.Repeat("b", 64)}
	reg := &RegisteredCapture{Capture: []byte("{}"), Record: []byte("{}")}
	for name, c := range map[string]struct {
		req  ExportRequest
		want string
	}{
		"none":                      {ExportRequest{Capture: capture}, ""},
		"both sources":              {ExportRequest{Capture: capture, Registered: reg, Sources: map[string]EvidenceSource{k1: scan, k2: existing}}, ""},
		"not registered":            {ExportRequest{Capture: capture, Sources: map[string]EvidenceSource{k1: scan, k2: existing}}, "only a registered"},
		"an observation unsourced":  {ExportRequest{Capture: capture, Registered: reg, Sources: map[string]EvidenceSource{k1: scan}}, "1 sources for 2"},
		"an unknown source":         {ExportRequest{Capture: capture, Registered: reg, Sources: map[string]EvidenceSource{k1: scan, k2: {Source: "Merged"}}}, "unknown source"},
		"an operation of existing":  {ExportRequest{Capture: capture, Registered: reg, Sources: map[string]EvidenceSource{k1: scan, k2: {Source: "Existing", OperationID: "op-1"}}}, "operation identity"},
		"an operation in namespace": {ExportRequest{Capture: capture, Registered: reg, Scope: publication.Scope{Kind: publication.ScopeNamespace}, Sources: map[string]EvidenceSource{k1: scan, k2: existing}}, "operation identity"},
	} {
		t.Run(name, func(t *testing.T) {
			err := checkSources(c.req)
			if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	props := sourceProps(scan)
	if len(props) != 3 || props[0].Name != "evidence-source" || props[0].Ns != ns || props[0].Remarks == "" || props[1].Value != "op-1" {
		t.Fatalf("props %+v", props)
	}
	if props := sourceProps(EvidenceSource{Source: "Existing"}); len(props) != 1 {
		t.Fatalf("an uncaptured source's props %+v", props)
	}
}
