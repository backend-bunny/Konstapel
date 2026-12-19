package controller

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The image-source walkthrough (expand-workload-policy-bundles task 3.5):
// TestLiveBundlesImageSourcesWalkthrough runs every marked command block of
// the page as written (bundles_imagesources_walkthrough_live_test.go); this
// test keeps the page and that run in step without a cluster.
const (
	imageWalkthroughDoc    = "../../docs/integration/image-sources-walkthrough.md"
	imageWalkthroughMarker = "image-sources-walkthrough"
)

// imageWalkthroughSteps are the marked command blocks, in page order. The
// live test runs each one exactly once, in this order, each after the
// variables block.
var imageWalkthroughSteps = []string{
	"variables", "namespaces", "audit", "audit-run", "remediate", "allowlist", "deny", "deny-check",
	"rollback", "rollback-check", "rollback-run", "remove", "cleanup",
}

func TestImageSourcesWalkthroughDocumentIsRunnable(t *testing.T) {
	blocks, doc := readMarkedBlocks(t, imageWalkthroughDoc, imageWalkthroughMarker)
	var names []string
	byName := map[string]walkthroughBlock{}
	for _, b := range blocks {
		names = append(names, b.name)
		byName[b.name] = b
		if b.fails {
			t.Errorf("block %s is marked to fail: the walkthrough prints outcomes instead", b.name)
		}
	}
	if !slices.Equal(names, imageWalkthroughSteps) {
		t.Fatalf("marked blocks %v, want %v: change the page and the live run together", names, imageWalkthroughSteps)
	}

	// The profile selects exactly the checks of the bundle definition, by
	// digest; only the registry check has a parameter, and no block
	// configures exceptions or selects every namespace.
	raw, err := os.ReadFile(imgDefinitionPath)
	if err != nil {
		t.Fatal(err)
	}
	var def struct {
		Policies []struct {
			Name string `json:"name"`
		} `json:"policies"`
		Compatibility struct {
			Konstapel string `json:"konstapel"`
		} `json:"compatibility"`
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
	for _, s := range []string{"bundle: {name: $BUNDLE, digest: $DIGEST}", "mode: Audit", "matchLabels: {$LABEL: enforce}",
		"    - name: restrict-image-registries\n      parameters:\n        allowedRegistries: [registry.example]\n    - name: require-image-digest\n"} {
		if !strings.Contains(audit, s) {
			t.Errorf("the audit block does not contain %q", s)
		}
	}
	for _, b := range blocks {
		for _, s := range []string{"exceptions:", "eligibility:", "ComplianceException", "PolicyException", "namespaceSelector: {}"} {
			if strings.Contains(b.script, s) {
				t.Errorf("block %s contains %q: the walkthrough must not enable exceptions or select every namespace", b.name, s)
			}
		}
	}
	for _, c := range want {
		if !strings.Contains(byName["audit"].output, c+" Forbidden\n") {
			t.Errorf("the audit output does not show %s Forbidden", c)
		}
	}
	// The allowlist change and its rollback edit only the allowlist; the
	// mode change edits only the mode. The rollback restores the first
	// allowlist.
	path := `"path": "/spec/policies/0/parameters/allowedRegistries"`
	for name, value := range map[string]string{"allowlist": `["registry.example", "mirror.example"]`, "rollback": `["registry.example"]`} {
		if !strings.Contains(byName[name].script, `-p '[{"op": "replace", `+path+`, "value": `+value+`}]'`) {
			t.Errorf("the %s block does not replace only the allowlist with %s", name, value)
		}
	}
	if !strings.Contains(byName["deny"].script, `{"spec":{"mode":"Deny"}}`) {
		t.Error("the deny block does not patch only the mode")
	}
	if def.Compatibility.Konstapel != "0.7.0" {
		t.Errorf("the bundle declares the minimum controller %q; the page requires 0.7.0", def.Compatibility.Konstapel)
	}

	prose := strings.Join(strings.Fields(strings.ReplaceAll(doc, "\n> ", "\n")), " ")
	for _, s := range []string{
		"The bundle `konstapel-image-sources` has no release", "After a release, set `DIGEST` to the verified digest",
		"The bundle has no namespace exclusion, and Konstapel adds none", "The bundle has no default registry", "This page does not enable exceptions",
		"Konstapel does not create native exception grants for these checks", "the Konstapel controller `0.7.0` or later",
		"A missing result keeps the run incomplete. It is never a pass", "`Audit` does not remove or change the existing Pods",
		"A change of the profile gives a new revision of each check of the profile",
		"Exception acceptances of an earlier revision do not apply to a new revision",
		"The controller keeps the previous policies until the new policies are ready",
		"Do not change to `Deny` mode while a run is incomplete or a check fails",
		"`Deny` mode does not remove the existing Pods", "The rollback is a new change of the profile. Thus it gives new revisions again",
		"no exception acceptance of an earlier revision applies again", "Thus the stricter allowlist applies",
		"The rollback does not change the earlier runs", "To remove the checks fully, remove the binding",
		"The bundle does not ship a `PolicyException`", "`TestLiveBundlesImageSourcesWalkthrough`",
	} {
		if !strings.Contains(prose, s) {
			t.Errorf("%s does not say %q", imageWalkthroughDoc, s)
		}
	}
}

// imgDefinitionPath is the source definition of konstapel-image-sources.
const imgDefinitionPath = "../../bundles/konstapel-image-sources/definition.json"
