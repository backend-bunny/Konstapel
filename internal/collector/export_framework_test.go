package collector

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// frameworkRoot is a copy of the repository's content tree (so the
// vendored policy, its SHA256SUMS and the schemas verify as before) plus
// one synthetic catalog tree of internal/assessment/testdata/frameworks,
// and the content set of that tree.
func frameworkRoot(t *testing.T, name string) (string, assessment.ContentSet) {
	t.Helper()
	root := t.TempDir()
	cp := func(from, to string) {
		err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(from, p)
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(filepath.Join(to, rel)), 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(to, rel), b, 0o644)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	cp(filepath.Join(repo(t), "content"), filepath.Join(root, "content"))
	cp(filepath.Join(repo(t), "internal/assessment/testdata/frameworks", name), root)
	dir := map[string]string{"custom": "content/org/", "ccm": "content/ccm/"}[name]
	return root, assessment.ContentSet{
		Definitions: []string{dir + "component-definition.json"},
		Policies:    map[string]string{assessment.PolicyName: assessment.SourcePolicy},
		Catalog:     dir + "catalog.json",
		Profile:     dir + "profile.json",
	}
}

// A run whose content maps its check to a custom or a CCM-shaped catalog
// exports plan, results and context from that catalog alone: the plan's
// control source is the content's catalog, the context imports the
// content's profile, the requirements and findings name the catalog's own
// controls and statements, and the descriptions carry the authored
// partial-coverage rationale. No document names the NIST content.
func TestExportOfOtherCatalogs(t *testing.T) {
	nist := regexp.MustCompile(`(?i)nist|800-53|800_53|moderate|\bac-6\b|_smt`)
	cases := map[string]struct {
		framework string
		controls  map[string][]string // control -> statements in the context
		targets   []string            // finding targets
		rationale string
	}{
		"custom": {"example_org_kubernetes", map[string][]string{"KSC-1": {"KSC-1.stmt.b"}}, []string{"KSC-1.stmt.b"}, "Partial KSC-1 item b evidence"},
		"ccm": {"ccm_shaped_synthetic", map[string][]string{"XWS-01": {"XWS-01_stm.1", "XWS-01_stm.2"}, "XWS-02": {"XWS-02_stm"}},
			[]string{"XWS-01_stm", "XWS-02_stm"}, "Partial XWS-01 and XWS-02 evidence"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, set := frameworkRoot(t, name)
			capture := freshCapture(t)
			capture.Reports = reportsAt(capture, capture.Window.Started.Add(time.Minute), failProd)
			req := exportReq(t, capture, evaluate(t, capture, nil, maxAge), root)
			req.vendored = &set
			if _, err := Export(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			docs := map[string]assessment.Object{}
			for _, doc := range []string{"assessment-plan", "assessment-results", "system-security-plan"} {
				raw, err := os.ReadFile(filepath.Join(req.Out, doc+".json"))
				if err != nil {
					t.Fatal(err)
				}
				if loc := nist.FindIndex(raw); loc != nil {
					t.Errorf("%s names NIST content: %s", doc, raw[max(0, loc[0]-100):min(len(raw), loc[1]+100)])
				}
				var o assessment.Object
				if err := assessment.Read(filepath.Join(req.Out, doc+".json"), &o); err != nil {
					t.Fatal(err)
				}
				docs[doc] = assessment.Map(o[doc])
			}

			// The plan's control source: the content's catalog, by the
			// content's framework.
			res, _ := assessment.At(docs["assessment-plan"], "back-matter", "resources").([]any)
			if len(res) != 1 || assessment.Str(assessment.Map(res[0])["title"]) != c.framework {
				t.Fatalf("plan control sources %v", res)
			}
			links, _ := assessment.Map(res[0])["rlinks"].([]any)
			if len(links) != 1 || assessment.Str(assessment.Map(links[0])["href"]) != set.Catalog {
				t.Fatalf("plan control source links %v, want %s", links, set.Catalog)
			}
			if _, err := os.Stat(filepath.Join(req.Out, set.Catalog)); err != nil {
				t.Fatalf("the linked catalog is not in the package: %v", err)
			}

			// The context imports the content's profile and states the
			// authored rationale for each mapped statement.
			ssp := docs["system-security-plan"]
			if href := assessment.Str(assessment.At(ssp, "import-profile", "href")); href != set.Profile {
				t.Fatalf("context imports %q, want %s", href, set.Profile)
			}
			got := map[string][]string{}
			reqs, _ := assessment.At(ssp, "control-implementation", "implemented-requirements").([]any)
			for _, r := range reqs {
				ctl := assessment.Str(assessment.Map(r)["control-id"])
				stmts, _ := assessment.Map(r)["statements"].([]any)
				for _, st := range stmts {
					got[ctl] = append(got[ctl], assessment.Str(assessment.Map(st)["statement-id"]))
					if !strings.HasPrefix(assessment.Str(assessment.Map(st)["remarks"]), c.rationale) {
						t.Errorf("%s statement remarks lack the rationale: %v", ctl, st)
					}
				}
			}
			if len(got) != len(c.controls) {
				t.Fatalf("context requirements %v, want %v", got, c.controls)
			}
			for ctl, want := range c.controls {
				if !slices.Equal(got[ctl], want) {
					t.Errorf("context %s statements %v, want %v", ctl, got[ctl], want)
				}
			}
			if !strings.Contains(assessment.Str(assessment.At(ssp, "control-implementation", "description")), c.rationale) {
				t.Errorf("context description lacks the rationale")
			}

			// Results: the partial-coverage rationale and findings on the
			// catalog's own statements.
			r := firstResult(t, req.Out)
			if !strings.Contains(assessment.Str(r["description"]), c.rationale) {
				t.Errorf("result description %q lacks the rationale", r["description"])
			}
			var targets []string
			findings, _ := r["findings"].([]any)
			for _, f := range findings {
				targets = append(targets, assessment.Str(assessment.At(assessment.Map(f), "target", "target-id")))
			}
			slices.Sort(targets)
			if !slices.Equal(targets, c.targets) {
				t.Errorf("finding targets %v, want %v", targets, c.targets)
			}
			linked := false
			for _, l := range assessment.At(docs["assessment-results"], "metadata", "links").([]any) {
				linked = linked || assessment.Str(assessment.Map(l)["href"]) == set.Definitions[0]
			}
			if !linked {
				t.Errorf("results do not link the authored mapping %s", set.Definitions[0])
			}
		})
	}
}

// One package converts one baseline: parts of a combined package with
// another catalog, profile or framework are refused instead of merged
// into one control source and one profile import.
func TestCombinedPackageRefusesMixedBaselines(t *testing.T) {
	part := func(catalog, profile, framework string) *oscalPart {
		return &oscalPart{set: assessment.ContentSet{Catalog: catalog, Profile: profile}, cov: coverage{framework: framework}}
	}
	same := []*oscalPart{part("c.json", "p.json", "f"), part("c.json", "p.json", "f")}
	if err := sameBaseline(same); err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]*oscalPart{
		"catalog":   part("other.json", "p.json", "f"),
		"profile":   part("c.json", "other.json", "f"),
		"framework": part("c.json", "p.json", "other"),
	} {
		err := sameBaseline([]*oscalPart{same[0], other})
		var cf *ContentFailure
		if err == nil || !errors.As(err, &cf) || cf.Reason != ReasonContentIncompatible || !strings.Contains(err.Error(), "more than one baseline") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// A frozen copy of format v1 content has the fixed closure of that format
// and no named baselines. Format v2 content is read for one named baseline
// only: never without one, never for a baseline it does not declare.
func TestFrozenContentSetClosure(t *testing.T) {
	d := &bundle.Descriptor{Format: bundle.FormatV2, Name: "custom", Version: "1.0.0", Baselines: []bundle.Baseline{{Name: "custom"}}}
	var failure *ContentFailure
	if _, err := FrozenContentSet(&bundle.Frozen{Descriptor: d}, ""); !errors.As(err, &failure) || failure.Reason != ReasonContentIncompatible || !strings.Contains(err.Error(), "for one named baseline") {
		t.Fatalf("format v2 frozen content without a baseline: %v", err)
	}
	if _, err := FrozenContentSet(&bundle.Frozen{Descriptor: d}, "ccm"); !errors.As(err, &failure) || failure.Reason != ReasonContentMismatch || !strings.Contains(err.Error(), `declares no baseline "ccm"`) {
		t.Fatalf("format v2 frozen content for an undeclared baseline: %v", err)
	}
	d = &bundle.Descriptor{Name: "v1", Version: "1.0.0", OSCAL: []bundle.OSCALDocument{{Path: "content/component-definition.json", Version: "1.1.3"}}}
	payload := fstest.MapFS{"content/component-definition.json": {Data: []byte(`{"component-definition":{}}`)}}
	set, err := FrozenContentSet(&bundle.Frozen{Descriptor: d, Payload: payload}, "")
	if err != nil || set.Catalog != assessment.V1Catalog || set.Profile != assessment.V1Profile || set.Named != nil {
		t.Fatalf("format v1 frozen content set %+v: %v", set, err)
	}
	if _, err := FrozenContentSet(&bundle.Frozen{Descriptor: d, Payload: payload}, "custom"); !errors.As(err, &failure) || failure.Reason != ReasonContentMismatch || !strings.Contains(err.Error(), "has no named baselines") {
		t.Fatalf("format v1 frozen content with a recorded baseline: %v", err)
	}
}
