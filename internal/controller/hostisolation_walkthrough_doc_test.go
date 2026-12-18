package controller

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The host-isolation Audit-to-Deny walkthrough (expand-workload-policy-bundles
// task 2.4): TestLiveBundlesHostIsolationWalkthrough runs every marked
// command block of the page as written
// (bundles_hostisolation_walkthrough_live_test.go); this test keeps the page
// and that run in step without a cluster.
const (
	hostWalkthroughDoc    = "../../docs/integration/host-isolation-walkthrough.md"
	hostWalkthroughMarker = "host-isolation-walkthrough"
)

// hostWalkthroughSteps are the marked command blocks, in page order. The
// live test runs each one exactly once, in this order, each after the
// variables block.
var hostWalkthroughSteps = []string{
	"variables", "namespaces", "audit", "audit-admits", "audit-run", "platform", "platform-remove",
	"remediate", "deny", "deny-check", "rollback", "rollback-check", "remove", "cleanup",
}

func TestHostIsolationWalkthroughDocumentIsRunnable(t *testing.T) {
	blocks, doc := readMarkedBlocks(t, hostWalkthroughDoc, hostWalkthroughMarker)
	var names []string
	byName := map[string]walkthroughBlock{}
	for _, b := range blocks {
		names = append(names, b.name)
		byName[b.name] = b
		if b.fails {
			t.Errorf("block %s is marked to fail: the walkthrough prints outcomes instead", b.name)
		}
	}
	if !slices.Equal(names, hostWalkthroughSteps) {
		t.Fatalf("marked blocks %v, want %v: change the page and the live run together", names, hostWalkthroughSteps)
	}

	// The profile selects exactly the checks of the bundle definition, by
	// digest, and configures no parameters and no exceptions.
	raw, err := os.ReadFile("../../bundles/konstapel-host-isolation/definition.json")
	if err != nil {
		t.Fatal(err)
	}
	var def struct {
		Policies []struct {
			Name string `json:"name"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(raw, &def); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, p := range def.Policies {
		want = append(want, p.Name)
	}
	audit := byName["audit"].script
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^    - name: (\S+)$`).FindAllStringSubmatch(audit, -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, want) {
		t.Errorf("the walkthrough profile selects %v; the bundle ships %v", got, want)
	}
	for _, s := range []string{"bundle: {name: $BUNDLE, digest: $DIGEST}", "mode: Audit", "matchLabels: {$LABEL: enforce}"} {
		if !strings.Contains(audit, s) {
			t.Errorf("the audit block does not contain %q", s)
		}
	}
	for _, b := range blocks {
		for _, s := range []string{"exceptions:", "eligibility:", "parameters:", "ComplianceException", "PolicyException", "namespaceSelector: {}"} {
			if strings.Contains(b.script, s) {
				t.Errorf("block %s contains %q: the walkthrough must not enable exceptions, set parameters or select every namespace", b.name, s)
			}
		}
	}
	// Each check keeps Forbidden, in the documented output.
	for _, c := range want {
		if !strings.Contains(byName["audit"].output, c+" Forbidden\n") {
			t.Errorf("the audit output does not show %s Forbidden", c)
		}
	}
	// The mode changes are the only edits of the binding.
	if !strings.Contains(byName["deny"].script, `{"spec":{"mode":"Deny"}}`) || !strings.Contains(byName["rollback"].script, `{"spec":{"mode":"Audit"}}`) {
		t.Error("the deny and rollback blocks do not patch only the mode")
	}

	prose := strings.Join(strings.Fields(strings.ReplaceAll(doc, "\n> ", "\n")), " ")
	for _, s := range []string{
		"The bundle `konstapel-host-isolation` has no release", "After a release, set `DIGEST` to the verified digest",
		"The bundle has no namespace exclusion, and Konstapel adds none", "This page does not enable exceptions",
		"Konstapel does not create native exception grants for these checks", "A missing result keeps the run incomplete. It is never a pass",
		"`Audit` does not remove or change the existing Pods", "The bundle does not exclude system or platform namespaces",
		"Do not change to `Deny` mode while a run is incomplete or a check fails", "It keeps the previous policies until the new policies are ready",
		"`Deny` mode does not remove the existing Pods", "To roll back, set `mode: Audit` again", "To remove the checks fully, remove the binding",
		"`TestLiveBundlesHostIsolationWalkthrough`",
	} {
		if !strings.Contains(prose, s) {
			t.Errorf("%s does not say %q", hostWalkthroughDoc, s)
		}
	}
}
