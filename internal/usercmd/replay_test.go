package usercmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
)

// konstapel replay reads an in-tree reporting-only provider's package
// (provider record version 3, add-trivy-vulnerability-assessment task 3.8)
// with the installed providers: recomputed (0) when they read its payload
// and evaluator versions, unavailable (2) without a capture or without its
// evaluator version, and failed (1) otherwise. The production providers
// install no test-only provider (their only in-tree reporting-only reader
// is Trivy's, task 3.14), so the command refuses the test-only provider's
// packages.
func TestReplayCommandReadsInTreePackages(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	captured := intreetest.WritePackage(t, intreetest.PackageOptions{Root: root})
	uncaptured := intreetest.WritePackage(t, intreetest.PackageOptions{Root: root, Namespace: true, Uncaptured: "Deadline"})
	reg := intreetest.InTreeRegistry(t)
	newer := intreetest.RegistryWith(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{})
	// A reader capability without a runtime registration (owner decision
	// B, task 3.12) replays as the runtime registration does.
	keep := func(*provider.Descriptor) {}
	reader := intreetest.ReaderRegistry(t, keep, reporttest.Reporting{})
	newerReader := intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, reporttest.Reporting{})
	otherPayload := intreetest.ReaderRegistry(t, func(d *provider.Descriptor) { d.Capture = provider.CaptureCompatibility{Write: 2, Read: []int{2}} }, reporttest.Reporting{})
	for name, tc := range map[string]struct {
		dir     string
		readers *provider.Registry
		code    int
		status  string
		reason  string
	}{
		"recomputed":                 {captured.Dir, reg, ExitReplayRecomputed, "Recomputed", ""},
		"without a capture":          {uncaptured.Dir, reg, ExitReplayUnavailable, "Unavailable", "closed without a capture (Deadline)"},
		"without the evaluator":      {captured.Dir, newer, ExitReplayUnavailable, "Unavailable", "evaluates with evaluator version 2, not 1"},
		"reader only, recomputed":    {captured.Dir, reader, ExitReplayRecomputed, "Recomputed", ""},
		"reader only, uncaptured":    {uncaptured.Dir, reader, ExitReplayUnavailable, "Unavailable", "closed without a capture (Deadline)"},
		"reader only, no evaluator":  {captured.Dir, newerReader, ExitReplayUnavailable, "Unavailable", "evaluates with evaluator version 2, not 1"},
		"reader only, other payload": {captured.Dir, otherPayload, ExitReplayFailed, "", "reads capture versions [2], not 1"},
		"the production providers":   {captured.Dir, installed.Registry(), ExitReplayFailed, "", "provider konstapel-reporttest/v1 is not installed"},
		"the production, uncaptured": {uncaptured.Dir, installed.Registry(), ExitReplayFailed, "", "provider konstapel-reporttest/v1 is not installed"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := replayWith([]string{"--package", tc.dir}, &stdout, &stderr, tc.readers)
			if code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, stderr.String())
			}
			if tc.code == ExitReplayFailed {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.reason) {
					t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
				}
				return
			}
			var report struct {
				Capture struct {
					Provider string `json:"provider"`
				} `json:"capture"`
				Stored struct {
					Evidence json.RawMessage `json:"evidence"`
				} `json:"stored"`
				Reevaluation struct {
					Status         string          `json:"status"`
					Reason         string          `json:"reason"`
					MaxEvidenceAge string          `json:"maxEvidenceAge"`
					Equivalent     *bool           `json:"equivalent"`
					Evidence       json.RawMessage `json:"evidence"`
				} `json:"reevaluation"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			e := report.Reevaluation
			if report.Capture.Provider != reporttest.Contract || report.Stored.Evidence == nil || e.Status != tc.status || !strings.Contains(e.Reason, tc.reason) {
				t.Fatalf("report %s", stdout.String())
			}
			if tc.code == ExitReplayRecomputed && (e.Equivalent == nil || !*e.Equivalent || e.MaxEvidenceAge != captured.Record.Inputs.MaxEvidenceAge ||
				!bytes.Equal(e.Evidence, report.Stored.Evidence)) {
				t.Fatalf("not equivalent: %s", stdout.String())
			}
			if tc.code == ExitReplayUnavailable && (e.Evidence != nil || e.Equivalent != nil || e.MaxEvidenceAge != "") {
				t.Fatalf("an unavailable re-evaluation reports results: %s", stdout.String())
			}
		})
	}
	// The command itself uses the production providers.
	var stdout, stderr bytes.Buffer
	if code := Replay(context.Background(), Env{Stdout: &stdout, Stderr: &stderr}, []string{"--package", captured.Dir}); code != ExitReplayFailed ||
		!strings.Contains(stderr.String(), "is not installed") {
		t.Fatalf("konstapel replay of a test-only package: exit %d %s", code, stderr.String())
	}
}
