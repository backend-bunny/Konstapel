package controller

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/coverage"
	"github.com/backend-bunny/Konstapel/internal/observability"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// Trivy through the shared coverage model and the framework-neutral
// metrics (add-trivy-vulnerability-assessment task 5.6). Nothing here is
// Trivy-specific code: the in-tree run path packages control coverage as
// every assessment run does, and the metric families carry no provider,
// finding, image or control dimension. The tests use the repository's
// shipped (unreleased) Trivy check bundle in a test registry; production
// installs no Trivy, so no package or metric of a real cluster changes.

func trivyCoverageOf(t *testing.T, dir string) (*coverage.Report, coverage.Files) {
	t.Helper()
	var f coverage.Files
	var err error
	if f.JSON, err = os.ReadFile(filepath.Join(dir, coverage.JSONFile)); err != nil {
		t.Fatal(err)
	}
	if f.Text, err = os.ReadFile(filepath.Join(dir, coverage.TextFile)); err != nil {
		t.Fatal(err)
	}
	if err := coverage.VerifyFiles(f); err != nil {
		t.Fatal(err)
	}
	r, err := coverage.Parse(f.JSON)
	if err != nil {
		t.Fatal(err)
	}
	return r, f
}

// The package of a Trivy run carries the shared coverage report built from
// its frozen shipped bundle. The report separates three things that must
// not blur: completeness (scan coverage is incomplete: nothing is
// attributable), raw violations and the partial mapping (RA-5 automation
// is "partial", bounded by the authored limits). Under owner decision A
// the reported findings of payload version 1 reports are not usable
// evidence (design open point O1), so exposure is unresolved on both
// workloads and the report counts no violation. No control, check or
// total claims a pass or a failure.
func TestTrivyPackageCoverageSeparatesCompletenessViolationsAndPartialMappings(t *testing.T) {
	e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{shipped: true})
	r0, dir := e.published(e.started())
	r, f := trivyCoverageOf(t, dir)
	if !r.Inventory.Resolved || !r.Mappings.Resolved || r.Inventory.Controls != 287 || len(r.Controls) != 287 {
		t.Fatalf("inventory %+v mappings resolved %v", r.Inventory, r.Mappings.Resolved)
	}
	if got := r0.Status.Summary.Coverage; got == nil || got.SHA256 == "" {
		t.Fatalf("run summary coverage %+v", got)
	}
	// Report totals are the owner's: incomplete, no fail, no pass.
	te := r.TechnicalEvidence
	if te.State != coverage.EvidenceResolved || te.Evidence.Completeness != publication.Incomplete || te.Evidence.Expected != 4 ||
		te.Evidence.Attributable != 0 || te.Evidence.Unresolved != 4 || te.Outcomes.Pass != 0 || te.Outcomes.Fail != 0 {
		t.Fatalf("technical evidence %+v %+v", te.Evidence, te.Outcomes)
	}

	partial := 0
	for _, c := range r.Controls {
		switch c.Automation {
		case coverage.AutomationPartial:
			partial++
			if c.ID != "ra-5" {
				t.Errorf("control %s is mapped by the Trivy bundle", c.ID)
			}
		case coverage.AutomationNone:
		default:
			t.Errorf("control %s automation %q", c.ID, c.Automation)
		}
		if c.Evidence != nil && c.Evidence.Outcomes != nil && c.Evidence.Outcomes.Pass != 0 {
			t.Errorf("control %s claims a pass", c.ID)
		}
	}
	if partial != 1 {
		t.Fatalf("%d partially mapped controls, want RA-5 only", partial)
	}

	var ra5 *coverage.ControlCoverage
	for i := range r.Controls {
		if r.Controls[i].ID == "ra-5" {
			ra5 = &r.Controls[i]
		}
	}
	if ra5 == nil || len(ra5.Checks) != 2 {
		t.Fatalf("ra-5 %+v", ra5)
	}
	for _, ch := range ra5.Checks {
		if ch.Selection != coverage.CheckSelected || ch.Evidence == nil || ch.Evidence.Evidence == nil || ch.Evidence.Outcomes == nil {
			t.Fatalf("check %+v", ch)
		}
		// The authored limits stay with the mapping: partial, one statement.
		if !strings.Contains(ch.Description, "Partial RA-5") || !strings.Contains(ch.Description, "Neither check proves full RA-5 implementation") ||
			len(ch.Statements) != 1 || ch.Statements[0].ID != "ra-5_smt.a" {
			t.Errorf("%s mapping limits %q %v", ch.RuleID, ch.Description, ch.Statements)
		}
		ev, out := ch.Evidence.Evidence, ch.Evidence.Outcomes
		switch ch.RuleID {
		case trivyCoverage: // completeness: nothing attributable, never a pass
			if ev.Completeness != publication.Incomplete || ev.Attributable != 0 || ev.Unresolved != 2 || out.Pass != 0 || out.Fail != 0 {
				t.Errorf("scan coverage evidence %+v outcomes %+v", ev, out)
			}
		case trivyExposure: // reported findings, not usable: incomplete, no failure (owner decision A)
			if ev.Completeness != publication.Incomplete || ev.Attributable != 0 || ev.Unresolved != 2 || out.Fail != 0 || out.Pass != 0 {
				t.Errorf("exposure evidence %+v outcomes %+v", ev, out)
			}
		default:
			t.Errorf("unexpected check %s", ch.RuleID)
		}
	}
	if ce := ra5.Evidence; ce == nil || ce.Evidence.Completeness != publication.Incomplete || ce.Outcomes.Pass != 0 || ce.Outcomes.Fail != 0 {
		t.Fatalf("ra-5 evidence %+v", ra5.Evidence)
	}

	// The readable report states the same, and no verdict.
	text := string(f.Text)
	for _, want := range []string{
		"Control ra-5 [partial]",
		"Evidence: Incomplete; expected 2, attributable 0, missing 0, rejected 0, unresolved 2, stale scopes 0; outcomes pass 0, fail 0",
		"Neither check proves full RA-5 implementation",
		"not a compliance verdict",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("coverage.txt lacks %q", want)
		}
	}
	if strings.Contains(text, "pass 1") || regexp.MustCompile(`pass [1-9]`).MatchString(text) {
		t.Error("coverage.txt reports a pass")
	}
	for _, claim := range []string{`"satisfied"`, `"compliant"`, `"fresh"`} {
		if strings.Contains(string(f.JSON), claim) {
			t.Errorf("coverage.json claims %s", claim)
		}
	}
}

// The projection of a Trivy run's state exposes only the shared families
// and their bounded enum labels: no finding ID, image name or digest,
// control ID, container or workload name, and no series for the Trivy
// outcome beyond the binding's check states.
func TestTrivyMetricsAreBoundedAndFrameworkNeutral(t *testing.T) {
	e := newTrivyEnv(t, trivyRunRegistry(t, nil), trivyOptions{shipped: true})
	_, _ = e.published(e.started())
	m := assessmentMetrics(t, e.runEnv, e.now)

	bound := map[string]observability.Metric{}
	for _, c := range observability.Catalog {
		bound[c.Name] = c
	}
	forbidden := regexp.MustCompile(`(?i)CVE-|sha256|registry\.example|ra-5|trivy|vulnerab|replicaset|web-1|team-a|team-b|uid-|app\b|setup`)
	series := regexp.MustCompile(`^([a-z_]+)\{(.*)\}$`)
	label := regexp.MustCompile(`([a-z_]+)="([^"]*)"`)
	perFamily := map[string]int{}
	for k := range m {
		s := series.FindStringSubmatch(k)
		if s == nil {
			t.Fatalf("series %q", k)
		}
		fam, ok := bound[s[1]]
		if !ok {
			t.Errorf("%s is not a catalog family", s[1])
			continue
		}
		perFamily[s[1]]++
		for _, l := range label.FindAllStringSubmatch(s[2], -1) {
			var def *observability.Label
			for i := range fam.Labels {
				if fam.Labels[i].Name == l[1] {
					def = &fam.Labels[i]
				}
			}
			switch {
			case def == nil:
				t.Errorf("%s: label %s is not in the catalog", s[1], l[1])
			case def.Name == observability.LabelBinding:
				if l[2] != "rep" {
					t.Errorf("%s: binding %q", s[1], l[2])
				}
			default:
				if !slices.Contains(def.Values, l[2]) {
					t.Errorf("%s: %s=%q is outside the fixed vocabulary", s[1], l[1], l[2])
				}
				if forbidden.MatchString(l[2]) {
					t.Errorf("%s: %s=%q carries provider, finding, image or control identity", s[1], l[1], l[2])
				}
			}
		}
	}
	if len(m) == 0 {
		t.Fatal("no series")
	}
	// The incomplete evidence is visible as shared check states of the
	// closed run. Nothing passes, and under owner decision A nothing fails
	// (design open point O1).
	for state, want := range map[string]float64{"fail": 0, "unresolved": 4, "pass": 0} {
		key := `konstapel_binding_assessment_checks{binding="rep",state="` + state + `",view="latest_closed"}`
		if got := m[key]; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
	// No family grows with the number of workloads, images or findings.
	for fam, n := range perFamily {
		per := 1
		for _, l := range bound[fam].Labels {
			if l.Name != observability.LabelBinding {
				per *= len(l.Values)
			}
		}
		if n > per {
			t.Errorf("%s has %d series for one binding, bound %d", fam, n, per)
		}
	}
}
