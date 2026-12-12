package controller

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The synthetic scan walkthrough (add-external-assessment-providers task
// 4.4): TestLiveReferenceProviderScans runs every marked command block of
// the page as written (scan_walkthrough_live_test.go); this test keeps the
// page and that run in step without a cluster.
const (
	scanWalkthroughDoc     = "../../docs/integration/scan-walkthrough.md"
	scanWalkthroughBinding = "../../docs/examples/scan-walkthrough/binding.yaml"
)

// scanWalkthroughSteps are the marked command blocks, in page order. The
// live test runs each one exactly once, in this order.
var scanWalkthroughSteps = []string{
	"namespace", "apply", "scheduled", "request-scan-field", "request", "request-run", "scan-run", "scan-status",
	"reservation", "narrow-namespace", "narrow-binding", "narrow-run", "narrow-status", "combined-run", "combined-status",
	"second-run", "second-run-state", "revoke", "revoked-status", "cleanup",
}

// walkthroughBlock is a marked command block: `<!-- scan-walkthrough: NAME -->`
// (with ` fails` when the command must fail) before a ```sh fence, and its
// expected standard output, `<!-- scan-walkthrough-output: NAME -->` before a
// ```text fence, if the page shows one.
type walkthroughBlock struct {
	name, script, output string
	fails                bool
}

var (
	walkthroughCommand = regexp.MustCompile("(?s)<!-- scan-walkthrough: ([a-z-]+)( fails)? -->\n```sh\n(.*?)```\n")
	walkthroughOutput  = regexp.MustCompile("(?s)<!-- scan-walkthrough-output: ([a-z-]+) -->\n```text\n(.*?)```\n")
	walkthroughMarker  = regexp.MustCompile(`<!-- scan-walkthrough(-output)?:`)
)

// readScanWalkthrough parses the page: its marked blocks in page order and
// the page text.
func readScanWalkthrough(t testing.TB) ([]walkthroughBlock, string) {
	t.Helper()
	raw, err := os.ReadFile(scanWalkthroughDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	var blocks []walkthroughBlock
	index := map[string]int{}
	for _, m := range walkthroughCommand.FindAllStringSubmatch(doc, -1) {
		if _, dup := index[m[1]]; dup {
			t.Fatalf("%s: two command blocks are named %q", scanWalkthroughDoc, m[1])
		}
		index[m[1]] = len(blocks)
		blocks = append(blocks, walkthroughBlock{name: m[1], script: m[3], fails: m[2] != ""})
	}
	outputs := walkthroughOutput.FindAllStringSubmatch(doc, -1)
	for _, m := range outputs {
		i, ok := index[m[1]]
		if !ok || blocks[i].output != "" || blocks[i].fails {
			t.Fatalf("%s: output block %q has no single, succeeding command block", scanWalkthroughDoc, m[1])
		}
		blocks[i].output = m[2]
	}
	// A marker that is not followed by its fence is not run: refuse it.
	if n := len(walkthroughMarker.FindAllString(doc, -1)); n != len(blocks)+len(outputs) {
		t.Fatalf("%s: %d markers, but only %d command and %d output blocks parse", scanWalkthroughDoc, n, len(blocks), len(outputs))
	}
	return blocks, doc
}

func TestScanWalkthroughDocumentIsRunnable(t *testing.T) {
	blocks, doc := readScanWalkthrough(t)
	var names []string
	for _, b := range blocks {
		names = append(names, b.name)
	}
	if !slices.Equal(names, scanWalkthroughSteps) {
		t.Fatalf("marked blocks %v, want %v: change the page and the live run together", names, scanWalkthroughSteps)
	}
	// The page quotes the applied binding verbatim.
	raw, err := os.ReadFile(scanWalkthroughBinding)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc, "```yaml\n"+string(raw)+"```\n") {
		t.Errorf("%s does not quote %s verbatim", scanWalkthroughDoc, scanWalkthroughBinding)
	}
	// The page's prose, with line breaks and block quote markers as spaces.
	prose := strings.Join(strings.Fields(strings.ReplaceAll(doc, "\n> ", "\n")), " ")
	// What the walkthrough must say (task 4.4 and the owner's conditions;
	// 4.3.a removed the dispatch gate, owner decision 2026-12-08).
	for _, want := range []string{
		"Only a binding authorizes a scan", "A binding without `spec.assessment.scan`, or with `mode: Disabled`, never scans",
		"No controller setting enables a scan", "no Konstapel release has it", "`TriggerNotAuthorized`",
		"no provider parameters", "Namespace selection never implies a cloud scope", "`ScanScopeNarrower`",
		"**Revocation is asynchronous.** It cannot undo source access or scanning", "`spec.assessment.scan.acknowledgedUnconfirmedScan`",
		"assessment-contract.md#unconfirmed-termination", "`Requested`", "`Started`", "`Completed`", "`NotPerformed`",
		"`--combined-scan-evidence`", "The flag is off by default", "This is the behavior of release 0.6.0", "`ResultAssessedWithExistingEvidence`", "`CrossesSourcePartition`",
		"never falls back to existing evidence", "**AWS scope**", "**IAM**", "**Report compatibility**", "**Live Prowler acceptance**",
	} {
		if !strings.Contains(prose, want) {
			t.Errorf("%s does not say %q", scanWalkthroughDoc, want)
		}
	}
	// The removed gate is gone from the page and its example: no flag, no
	// experimental step, no gate-off disposition.
	for _, gone := range []string{"experimental-scan-dispatch", "DispatchUnavailable", "Experimental", "dispatch off"} {
		if strings.Contains(doc, gone) || strings.Contains(string(raw), gone) {
			t.Errorf("%s or %s still says %q", scanWalkthroughDoc, scanWalkthroughBinding, gone)
		}
	}
}
