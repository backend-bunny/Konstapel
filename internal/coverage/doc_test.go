package coverage

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const coverageDoc = repo + "/docs/control-coverage.md"

// docInventory regenerates the inventory block of docs/control-coverage.md
// from the shipped bundles.
func docInventory(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	priv := official(t, privileged)
	r := Build(Input{Content: priv, Selection: selecting(priv, privPolicy), Options: opts(t)})
	groups := map[string]bool{}
	for _, c := range r.Controls {
		groups[c.Groups[0].ID] = true
	}
	inv := r.Inventory
	fmt.Fprintf(&sb, "profile  %s\n         %s\n         OSCAL %s, %s\n", inv.Profile.Path, inv.Profile.Title, inv.Profile.OSCALVersion, inv.Profile.Digest)
	fmt.Fprintf(&sb, "catalog  %s\n         OSCAL %s, %s\n", inv.Catalog.Path, inv.Catalog.OSCALVersion, inv.Catalog.Digest)
	fmt.Fprintf(&sb, "selected %d controls (%d base controls, %d enhancements) in %d groups, %d statement parts\n",
		inv.Controls, inv.Controls-inv.Enhancements, inv.Enhancements, len(groups), inv.Statements)
	var pe []string
	for _, c := range r.Controls {
		if c.Groups[0].ID == "pe" {
			pe = append(pe, c.ID+"="+c.Automation)
		}
	}
	fmt.Fprintf(&sb, "physical (pe) %d: %s\n", len(pe), strings.Join(pe, " "))
	summary := func(title string, r *Report) {
		fmt.Fprintf(&sb, "\n%s\n", title)
		by := map[string][]string{}
		for _, c := range r.Controls {
			by[c.Automation] = append(by[c.Automation], c.ID)
		}
		for _, s := range []string{AutomationPartial, AutomationUnselected, AutomationUnknown} {
			if len(by[s]) > 0 {
				fmt.Fprintf(&sb, "  %-10s %s\n", s, strings.Join(by[s], ", "))
			}
		}
		fmt.Fprintf(&sb, "  %-10s %d controls\n", AutomationNone, len(by[AutomationNone]))
	}
	summary("konstapel-privileged-containers, profile selects disallow-privileged-containers", r)
	hard := official(t, hardening)
	summary("konstapel-linux-hardening, profile selects disallow-privilege-escalation",
		Build(Input{Content: hard, Selection: selecting(hard, "disallow-privilege-escalation"), Options: opts(t)}))
	return sb.String()
}

// docRow is the ac-6 row of the hardening example, as JSON.
func docRow(t *testing.T) string {
	t.Helper()
	hard := official(t, hardening)
	sel := selecting(hard, "disallow-privilege-escalation")
	r := Build(Input{Content: hard, Selection: sel, Options: opts(t)})
	ac6 := row(t, r, "ac-6")
	// Keep the example short: one selected and one unselected check.
	var checks []CheckCoverage
	for _, ch := range ac6.Checks {
		if ch.RuleID == "disallow-privilege-escalation" || ch.RuleID == "require-run-as-nonroot" {
			ch.PolicyDigest = ch.PolicyDigest[:15] + "..."
			checks = append(checks, ch)
		}
	}
	ac6.Checks = checks
	b, err := json.MarshalIndent(ac6, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// docEvidence is the evidence example: every AC-6 check of the hardening
// bundle selected, and every observation passing.
func docEvidence(t *testing.T) string {
	t.Helper()
	r, policies := ac6AllPass(t)
	var sb strings.Builder
	te := r.TechnicalEvidence
	fmt.Fprintf(&sb, "konstapel-linux-hardening, profile selects the %d AC-6 checks: %s\n", len(policies), strings.Join(policies, ", "))
	fmt.Fprintf(&sb, "capture  1 binding, 2 pods, every expected observation passes\n")
	fmt.Fprintf(&sb, "report   %s: %d expected, %d attributable; pass %d (unique observations)\n\n",
		te.Evidence.Completeness, te.Evidence.Expected, te.Evidence.Attributable, te.Outcomes.Pass)
	sum, none := 0, 0
	for _, x := range r.Controls {
		if x.Evidence == nil {
			if x.Automation == AutomationNone {
				none++
			}
			continue
		}
		selected := 0
		for _, ch := range x.Checks {
			if ch.Selection == CheckSelected {
				selected++
			}
		}
		sum += x.Evidence.Evidence.Expected
		fmt.Fprintf(&sb, "  %-6s %-8s %d of %d checks selected, %s: %d expected, pass %d\n", x.ID, x.Automation, selected, len(x.Checks),
			x.Evidence.Evidence.Completeness, x.Evidence.Evidence.Expected, x.Evidence.Outcomes.Pass)
	}
	fmt.Fprintf(&sb, "  rows sum to %d; the report has %d unique observations\n", sum, te.Evidence.Expected)
	fmt.Fprintf(&sb, "  %-6s %d controls, no automated assessment\n", AutomationNone, none)
	return sb.String()
}

// docEvidenceRow is an excerpt of the ac-6 row of that example: the
// control's evidence view and one check's contributions.
func docEvidenceRow(t *testing.T) string {
	t.Helper()
	r, _ := ac6AllPass(t)
	ac6 := row(t, r, "ac-6")
	ch := ac6.Checks[0]
	for i := range ch.Evidence.Contributions {
		for j, k := range ch.Evidence.Contributions[i].Observations {
			ch.Evidence.Contributions[i].Observations[j] = strings.ReplaceAll(k, "\x00", "|")
		}
	}
	v := struct {
		ID           string                 `json:"id"`
		Automation   string                 `json:"automation"`
		Evidence     *EvidenceView          `json:"evidence"`
		CheckRule    string                 `json:"checks[0].ruleId"`
		CheckContrib []ContributionEvidence `json:"checks[0].evidence.contributions"`
	}{ac6.ID, ac6.Automation, ac6.Evidence, ch.RuleID, ch.Evidence.Contributions}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// docSupporting is the physical-control example: the shared "current"
// fixture (a datacenter audit supporting pe-3 and pe-6 of bind-a and
// bind-b) joined to bind-a's binding package, then to team-a's namespace
// package.
func docSupporting(t *testing.T) string {
	t.Helper()
	in := supportingInput(t)
	in.Supporting = supportingFixture(t, "current")
	r := Build(in)
	pe3 := row(t, r, "pe-3")
	v := struct {
		ID                 string          `json:"id"`
		Title              string          `json:"title"`
		Automation         string          `json:"automation"`
		Checks             []CheckCoverage `json:"checks"`
		Evidence           *EvidenceView   `json:"evidence"`
		SupportingEvidence []SupportingRef `json:"supportingEvidence"`
	}{pe3.ID, pe3.Title, pe3.Automation, pe3.Checks, pe3.Evidence, pe3.SupportingEvidence}
	var sb strings.Builder
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&sb, "binding package, controls[] row pe-3:\n%s\n", b)
	ns := namespaceInput(t)
	e := Build(ns).SupportingEvidence.Entries[0]
	b, err = json.MarshalIndent(e, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&sb, "\nnamespace package, supportingEvidence.entries[0]:\n%s\n", b)
	return sb.String()
}

// docSupportingText is the text of the binding package's entry and row.
func docSupportingText(t *testing.T) string {
	t.Helper()
	in := supportingInput(t)
	in.Supporting = supportingFixture(t, "current")
	text := string(must(Render(Build(in))).Text)
	var sb strings.Builder
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "Supporting evidence:") {
			for _, x := range lines[i:] {
				if strings.Contains(x, "bind-b") {
					break
				}
				sb.WriteString(x + "\n")
			}
		}
		if strings.HasPrefix(l, "  Control pe-3 ") {
			sb.WriteString("...\n")
			for _, x := range lines[i:] {
				if x == "" {
					break
				}
				if strings.Contains(x, "OSCAL parameter:") {
					continue
				}
				sb.WriteString(x + "\n")
			}
		}
	}
	return sb.String()
}

// docQueries are the documented jq queries of a downloaded coverage.json.
var docQueries = [][]string{
	{"-r", ".scope.kind, .asOf, .inventory.resolved, .inventory.controls"},
	{"-r", `.controls[] | [.id, .automation, (.evidence.evidence.completeness // "-")] | @tsv`},
	{"-c", ".technicalEvidence.evidence"},
	{"-r", `.technicalEvidence.observations[] | [.expected.workload.namespace, .expected.workload.name, .observation.state, (.observation.outcome // "-"), (.controls | join(","))] | @tsv`},
	{"-r", `.controls[] | select(.automation == "unselected") | .checks[] | "\(.ruleId) \(.selection) \(.policy)"`},
	{"-c", "[.limitations[] | select(.blocking) | .code]"},
}

// docJQ runs the documented queries with the pinned jq (Devbox) against
// the incomplete golden report and renders them as a shell session.
func docJQ(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	for _, q := range docQueries {
		out, err := exec.Command("jq", append(slices.Clone(q), goldenDir+"/incomplete.json")...).CombinedOutput()
		if err != nil {
			t.Fatalf("jq %v: %v\n%s", q, err, out)
		}
		fmt.Fprintf(&sb, "$ jq %s '%s' pkg/coverage.json\n%s", q[0], q[1], out)
	}
	return sb.String()
}

// block returns the text between <!-- name:begin --> and <!-- name:end -->,
// without the fence lines.
func block(t *testing.T, doc, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(doc, "<!-- "+name+":begin -->\n")
	body, _, ok2 := strings.Cut(rest, "<!-- "+name+":end -->")
	if !ok || !ok2 {
		t.Fatalf("%s has no %s block", coverageDoc, name)
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "```") || lines[len(lines)-1] != "```" {
		t.Fatalf("%s block is not one fenced code block", name)
	}
	return strings.Join(lines[1:len(lines)-1], "\n") + "\n"
}

// The examples in docs/control-coverage.md are regenerated from the pinned
// Moderate inventory and the shipped bundles. Run with
// KONSTAPEL_UPDATE_DOCS=1 to print the current blocks.
func TestControlCoverageDocExamples(t *testing.T) {
	raw, err := os.ReadFile(coverageDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for name, want := range map[string]string{"coverage-inventory": docInventory(t), "coverage-row": docRow(t),
		"coverage-evidence": docEvidence(t), "coverage-evidence-row": docEvidenceRow(t), "coverage-jq": docJQ(t),
		"coverage-supporting": docSupporting(t), "coverage-supporting-text": docSupportingText(t)} {
		if os.Getenv("KONSTAPEL_UPDATE_DOCS") != "" {
			fmt.Printf("<!-- %s:begin -->\n```\n%s```\n<!-- %s:end -->\n", name, want, name)
			continue
		}
		if got := block(t, doc, name); got != want {
			t.Errorf("%s block is stale; want:\n%s", name, want)
		}
	}
	// The documentation keeps policy parameters apart from OSCAL parameters,
	// and the example row shows no policy parameter as an OSCAL value.
	if !strings.Contains(doc, "`policyParameters` hold engine configuration. They never hold values of the\nOSCAL parameters of the control") {
		t.Error("the documentation does not separate policy parameters from OSCAL parameters")
	}
	// Row counts are documented as overlapping, never as a sum.
	if !strings.Contains(doc, "Row counts\ntherefore overlap and are **not additive**") {
		t.Error("the documentation does not state that row counts are not additive")
	}
	// The text excerpt is verbatim from a golden rendering.
	golden, err := os.ReadFile(goldenDir + "/incomplete.txt")
	if err != nil {
		t.Fatal(err)
	}
	if ex := block(t, doc, "coverage-text"); !strings.Contains(string(golden), ex) {
		t.Errorf("the coverage-text excerpt is not part of %s/incomplete.txt", goldenDir)
	}
	if !strings.Contains(doc, "`Report JSON: coverage.json sha256 <hex>`") || !strings.HasPrefix(strings.Split(string(golden), "\n")[2], TextReportLine) {
		t.Error("the documented text binding line does not match the rendering")
	}
	// The supporting example shows no verdict, no automation and no
	// private metadata in the namespace entry.
	sup := block(t, doc, "coverage-supporting")
	ns := sup[strings.Index(sup, "namespace package"):]
	for _, p := range privateMetadata {
		if strings.Contains(ns, p) {
			t.Errorf("the namespace example shows %q", p)
		}
	}
	if !strings.Contains(sup, `"automation": "none"`) || strings.Contains(sup, "satisfied") {
		t.Error("the supporting example claims coverage")
	}
	if strings.Contains(block(t, doc, "coverage-row"), "oscalParameters") {
		t.Error("the example row presents an OSCAL parameter setting the content does not author")
	}
}
