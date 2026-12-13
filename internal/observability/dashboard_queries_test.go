package observability

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	clocktesting "k8s.io/utils/clock/testing"

	"github.com/backend-bunny/Konstapel/internal/publication"
)

// The assessment-overview dashboard's own PromQL is extracted from the
// shipped JSON (charts/konstapel/dashboards/assessment-overview.json) and
// evaluated by promtool against series that real Hubs expose. Expected
// results are keyed by panel title, so a query change in the JSON fails
// here and a panel without a case fails the coverage check below.

const overviewPath = "charts/konstapel/dashboards/assessment-overview.json"

type dashboardDoc struct {
	UID        string `json:"uid"`
	Templating struct {
		List []struct {
			Name       string          `json:"name"`
			Type       string          `json:"type"`
			Datasource json.RawMessage `json:"datasource"`
			Query      json.RawMessage `json:"query"`
		} `json:"list"`
	} `json:"templating"`
	Panels []dashboardPanel `json:"panels"`
}

type dashboardPanel struct {
	ID          int             `json:"id"`
	Type        string          `json:"type"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Datasource  json.RawMessage `json:"datasource"`
	Targets     []struct {
		Expr       string          `json:"expr"`
		Datasource json.RawMessage `json:"datasource"`
		Instant    bool            `json:"instant"`
	} `json:"targets"`
	Links []struct {
		Title string `json:"title"`
		URL   string `json:"url"`
	} `json:"links"`
	FieldConfig struct {
		Defaults struct {
			Unit string `json:"unit"`
		} `json:"defaults"`
	} `json:"fieldConfig"`
}

func loadOverview(t *testing.T) (dashboardDoc, []byte) {
	t.Helper()
	return loadDashboard(t, overviewPath)
}

func loadDashboard(t *testing.T, path string) (dashboardDoc, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, path))
	if err != nil {
		t.Fatal(err)
	}
	var d dashboardDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d, raw
}

// dashboardVariables are the template variables a query may reference.
// cluster exists only in the cluster form (dashboard_scope_test.go).
var dashboardVariables = map[string]bool{"job": true, "namespace": true, "binding": true, "cluster": true}

var (
	variableRef    = regexp.MustCompile(`\$(\w+)|\$\{(\w+)\}`)
	grafanaSpecial = regexp.MustCompile(`[$^*{}\[\]'+?.()|]`)
)

// grafanaRegexEscape is Grafana's prometheusSpecialRegexEscape for a
// multi-value or include-All variable: a backslash becomes four, and every
// regular-expression metacharacter gets two, so that the PromQL string
// literal holds one escaping backslash. The selector values of the tests
// contain no quote; label values with a quote are not supported.
func grafanaRegexEscape(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\\\`)
	return grafanaSpecial.ReplaceAllString(v, `\\$0`)
}

// interpolate resolves the template variables as Grafana does for the
// Prometheus datasource. Every selector is multi-value with All, whose
// custom all value is ".*" and is not escaped. A variable missing from sel
// is All. Selected values are escaped and, when more than one, joined as
// (a|b). Prometheus anchors the regular expression, so ".*" also matches a
// series that lacks the label.
func interpolate(expr string, sel map[string][]string) string {
	return variableRef.ReplaceAllStringFunc(expr, func(ref string) string {
		m := variableRef.FindStringSubmatch(ref)
		name := m[1] + m[2]
		if !dashboardVariables[name] {
			return ref
		}
		vals, ok := sel[name]
		if !ok {
			return ".*"
		}
		var esc []string
		for _, v := range vals {
			esc = append(esc, grafanaRegexEscape(v))
		}
		if len(esc) == 1 {
			return esc[0]
		}
		return "(" + strings.Join(esc, "|") + ")"
	})
}

type exp struct {
	labels string
	value  float64
}

// L renders a promtool label string with sorted names.
func L(kv ...string) string {
	var parts []string
	for i := 0; i < len(kv); i += 2 {
		parts = append(parts, fmt.Sprintf("%s=%q", kv[i], kv[i+1]))
	}
	slices.Sort(parts)
	return "{" + strings.Join(parts, ", ") + "}"
}

var checkStates = []string{"accepted_risk", "error", "fail", "missing", "out_of_scope", "pass", "rejected", "skip", "unknown", "unresolved"}

// stateRows lists every state for the given labels with counts (zero when
// absent from n), as the bar gauge query returns them.
func stateRows(n map[string]float64, base ...string) []exp {
	var out []exp
	for _, s := range checkStates {
		out = append(out, exp{L(append(slices.Clone(base), "state", s)...), n[s]})
	}
	return out
}

func nonzeroRows(n map[string]float64, base ...string) []exp {
	var out []exp
	for _, e := range stateRows(n, base...) {
		if e.value != 0 {
			out = append(out, e)
		}
	}
	return out
}

func statusRows(n map[string]float64, base ...string) []exp {
	var out []exp
	for _, s := range []string{"known", "no_assessment", "no_targets", "unknown"} {
		out = append(out, exp{L(append(slices.Clone(base), "status", s)...), n[s]})
	}
	return out
}

type scenario struct {
	name   string
	hubs   map[string]*Hub
	extra  []string // additional promtool input series
	eval   string
	expect map[string][]exp // panel title -> expected samples
}

func upSeries(instance string, v int) string {
	return fmt.Sprintf("      - series: 'up{instance=%q,job=\"konstapel\"}'\n        values: '%dx150'", instance, v)
}

func newTestHub(t *testing.T, at time.Time) *Hub {
	t.Helper()
	h, err := NewHub(Options{Enabled: []Domain{DomainTargeting, DomainAssessment}, Clock: clocktesting.NewFakePassiveClock(at)})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func sum(pass, fail, ar, unknown, missing, rejected int, comp publication.Completeness) Summary {
	att := pass + fail + ar + unknown
	return Summary{
		Evidence: publication.EvidenceSummary{Completeness: comp, Expected: att + missing + rejected, Attributable: att, Missing: missing, Rejected: rejected},
		Outcomes: publication.OutcomeCounts{Pass: pass, Fail: fail, AcceptedRisk: ar, Unknown: unknown},
	}
}

// leaderHub builds a leader holding the given bindings at 60s after the epoch.
func leaderHub(t *testing.T, bs ...BindingAssessment) *Hub {
	t.Helper()
	at := time.Unix(60, 0).UTC()
	h := newTestHub(t, at)
	term := h.Acquire()
	var tg TargetingSnapshot
	for _, b := range bs {
		tg.Bindings = append(tg.Bindings, BindingTargeting{Binding: b.Binding, Created: time.Unix(0, 0), Resolved: StatusTrue, EngineReady: StatusTrue})
	}
	mustOK(t, h.PublishTargeting(term, at, tg))
	mustOK(t, h.PublishAssessment(term, at, AssessmentSnapshot{Bindings: bs}))
	return h
}

func at(s int64) *time.Time { v := time.Unix(s, 0).UTC(); return &v }

func ba(name string, cur *CurrentView, closed *ClosedRun) BindingAssessment {
	return BindingAssessment{Binding: BindingRef{Name: name, UID: "uid-" + name}, Current: cur, LatestClosed: closed,
		Interval: time.Hour, MaxEvidenceAge: 2 * time.Hour, CollectionTimeout: 5 * time.Minute}
}

func overviewScenarios(t *testing.T) []scenario {
	t.Helper()
	follower := func() *Hub { return newTestHub(t, time.Unix(60, 0).UTC()) }
	j := func(kv ...string) []string { return append([]string{"job", "konstapel"}, kv...) }
	jb := func(b string, kv ...string) []string {
		return append([]string{"binding", b, "job", "konstapel"}, kv...)
	}

	paymentsCur := sum(2, 1, 1, 1, 2, 1, publication.Incomplete)
	paymentsCur.OldestEvaluated = at(0)
	paymentsClosed := completeSummary(10, 0)
	paymentsClosed.OldestEvaluated = at(10)
	billingCur := completeSummary(4, 0)
	billingCur.OldestEvaluated = at(30)

	mixedHubs := func(validUntil time.Time) map[string]*Hub {
		return map[string]*Hub{
			"konstapel-0": leaderHub(t,
				ba("payments", &CurrentView{Summary: paymentsCur, ValidUntil: &validUntil}, &ClosedRun{Summary: paymentsClosed, CollectionStarted: *at(10), Closed: *at(20)}),
				ba("billing", &CurrentView{Summary: billingCur}, &ClosedRun{Summary: completeSummary(3, 1), CollectionStarted: *at(30), Closed: *at(40)})),
			"konstapel-1": follower(),
		}
	}
	up2 := []string{upSeries("konstapel-0", 1), upSeries("konstapel-1", 1)}

	mixedCurrentStates := map[string]float64{"pass": 6, "fail": 1, "accepted_risk": 1, "unknown": 1, "missing": 2, "rejected": 1}
	mixedClosedStates := map[string]float64{"pass": 13, "fail": 1}

	mixed := scenario{
		name: "mixed outcomes with missing, unknown and rejected evidence, replicas deduplicated", hubs: mixedHubs(*at(7200)), extra: up2, eval: "1m",
		expect: map[string][]exp{
			"Metrics scrape":                    {{L(j()...), 1}},
			"Assessment projection":             {{L(j()...), 1}},
			"Current: bindings by status":       statusRows(map[string]float64{"known": 2}),
			"Current: check instances by state": stateRows(mixedCurrentStates),
			"Current: check instances by binding and state": append(
				nonzeroRows(map[string]float64{"pass": 2, "fail": 1, "accepted_risk": 1, "unknown": 1, "missing": 2, "rejected": 1}, jb("payments")...),
				nonzeroRows(map[string]float64{"pass": 4}, jb("billing")...)...),
			"Current: status per binding":                          {{L(jb("billing", "status", "known")...), 1}, {L(jb("payments", "status", "known")...), 1}},
			"Current: completeness per binding":                    {{L(jb("billing")...), 1}, {L(jb("payments")...), 0}},
			"Latest closed: bindings by status (historical)":       statusRows(map[string]float64{"known": 2}),
			"Latest closed: check instances by state (historical)": stateRows(mixedClosedStates),
			"Latest closed: check instances by binding and state (historical)": append(
				nonzeroRows(map[string]float64{"pass": 3, "fail": 1}, jb("billing")...),
				nonzeroRows(map[string]float64{"pass": 10}, jb("payments")...)...),
			"Latest closed: status per binding (historical)":       {{L(jb("billing", "status", "known")...), 1}, {L(jb("payments", "status", "known")...), 1}},
			"Latest closed: completeness per binding (historical)": {{L(jb("billing")...), 1}, {L(jb("payments")...), 1}},
			"Current: age of oldest evaluation":                    {{L(jb("billing")...), 30}, {L(jb("payments")...), 60}},
			"Latest closed: age of oldest evaluation (historical)": {{L(jb("payments")...), 50}},
			"Latest closed: age of run (historical)":               {{L(jb("billing")...), 20}, {L(jb("payments")...), 40}},
			"Current evidence: time until expiry":                  {{L(jb("payments")...), 7140}},
			"Bindings with expired current evidence":               {{"{}", 0}},
			"Bindings never assessed":                              nil,
		},
	}

	noTargets := scenario{
		name: "known empty scope, never assessed and not yet evaluated bindings", eval: "1m", extra: []string{upSeries("konstapel-0", 1)},
		hubs: map[string]*Hub{"konstapel-0": leaderHub(t,
			ba("empty", &CurrentView{Summary: Summary{Evidence: publication.EvidenceSummary{Completeness: publication.NoTargets}}},
				&ClosedRun{Summary: Summary{Evidence: publication.EvidenceSummary{Completeness: publication.NoTargets}}, CollectionStarted: *at(10), Closed: *at(20)}),
			ba("fresh", nil, nil))},
		expect: map[string][]exp{
			"Current: bindings by status":                          statusRows(map[string]float64{"no_targets": 1, "unknown": 1}),
			"Current: check instances by state":                    stateRows(nil),
			"Current: check instances by binding and state":        nil,
			"Current: status per binding":                          {{L(jb("empty", "status", "no_targets")...), 1}, {L(jb("fresh", "status", "unknown")...), 1}},
			"Current: completeness per binding":                    nil,
			"Latest closed: bindings by status (historical)":       statusRows(map[string]float64{"no_targets": 1, "no_assessment": 1}),
			"Latest closed: check instances by state (historical)": stateRows(nil),
			"Latest closed: status per binding (historical)":       {{L(jb("empty", "status", "no_targets")...), 1}, {L(jb("fresh", "status", "no_assessment")...), 1}},
			"Latest closed: completeness per binding (historical)": nil,
			"Current: age of oldest evaluation":                    nil,
			"Latest closed: age of run (historical)":               {{L(jb("empty")...), 40}},
			"Current evidence: time until expiry":                  nil,
			"Bindings with expired current evidence":               nil,
			"Bindings never assessed":                              {{L(jb("fresh")...), 1}},
		},
	}

	// The projection still reports known current evidence, as between two
	// owner evaluations, but the expiry has passed at the evaluation time.
	expired := scenario{
		name: "expiry passes while the historical run passed", hubs: mixedHubs(*at(7200)), extra: up2, eval: "125m",
		expect: map[string][]exp{
			"Current evidence: time until expiry":                  {{L(jb("payments")...), -300}},
			"Bindings with expired current evidence":               {{"{}", 1}},
			"Latest closed: check instances by state (historical)": stateRows(mixedClosedStates),
			"Latest closed: age of run (historical)":               {{L(jb("billing")...), 7460}, {L(jb("payments")...), 7480}},
		},
	}

	// The owner already withdrew expired evidence: the current view is
	// unknown and omits its counts, the latest closed view is unchanged.
	withdrawn := scenario{
		name: "expired current evidence reported as unknown by the owner", hubs: mixedHubs(*at(30)), extra: up2, eval: "1m",
		expect: map[string][]exp{
			"Current: bindings by status":                          statusRows(map[string]float64{"known": 1, "unknown": 1}),
			"Current: check instances by state":                    stateRows(map[string]float64{"pass": 4}),
			"Current: status per binding":                          {{L(jb("billing", "status", "known")...), 1}, {L(jb("payments", "status", "unknown")...), 1}},
			"Current: completeness per binding":                    {{L(jb("billing")...), 1}},
			"Current evidence: time until expiry":                  {{L(jb("payments")...), -30}},
			"Bindings with expired current evidence":               {{"{}", 1}},
			"Latest closed: bindings by status (historical)":       statusRows(map[string]float64{"known": 2}),
			"Latest closed: check instances by state (historical)": stateRows(mixedClosedStates),
		},
	}

	scrapeDown := scenario{
		name: "scrape failed: no samples are not zero failures", hubs: map[string]*Hub{}, extra: []string{upSeries("konstapel-0", 0)}, eval: "1m",
		expect: map[string][]exp{
			"Metrics scrape":                         {{L(j()...), 0}},
			"Assessment projection":                  nil,
			"Current: bindings by status":            nil,
			"Current: check instances by state":      nil,
			"Current: status per binding":            nil,
			"Current: completeness per binding":      nil,
			"Bindings with expired current evidence": nil,
			"Bindings never assessed":                nil,
		},
	}

	// Replicas scrape fine but none leads: the projection is not ready and
	// no binding series exists, distinct from a known empty scope.
	notReady := scenario{
		name: "projection not ready on any replica", hubs: map[string]*Hub{"konstapel-0": follower(), "konstapel-1": follower()}, extra: up2, eval: "1m",
		expect: map[string][]exp{
			"Metrics scrape":                                 {{L(j()...), 1}},
			"Assessment projection":                          {{L(j()...), 0}},
			"Current: bindings by status":                    nil,
			"Current: check instances by state":              nil,
			"Latest closed: bindings by status (historical)": nil,
			"Bindings never assessed":                        nil,
		},
	}
	return []scenario{mixed, noTargets, expired, withdrawn, scrapeDown, notReady}
}

func TestAssessmentOverviewQueries(t *testing.T) {
	checkDashboardQueries(t, overviewPath, "testdata/observability/dashboard-assessment-overview.test.yml", overviewScenarios(t))
}

// checkDashboardQueries extracts the queries of the dashboard at path,
// evaluates them by promtool against the scenarios' Hub series (the test
// file is generated at golden) and requires every panel with a query to
// have a case with a non-empty result.
func checkDashboardQueries(t *testing.T, path, goldenPath string, scenarios []scenario) {
	t.Helper()
	d, _ := loadDashboard(t, path)
	exprs := map[string]string{}
	for _, p := range d.Panels {
		for _, tg := range p.Targets {
			if _, dup := exprs[p.Title]; dup {
				t.Fatalf("panel %q has more than one query or a duplicate title", p.Title)
			}
			exprs[p.Title] = interpolate(tg.Expr, nil)
		}
	}
	if len(exprs) == 0 {
		t.Fatal("dashboard has no queries")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by `go test ./internal/observability -update` from the\n# queries of %s and Hub\n# fixtures (dashboard_queries_test.go); run with promtool test rules.\n", path)
	b.WriteString("rule_files: []\nevaluation_interval: 1m\ntests:\n")
	covered := map[string]bool{}
	nonEmpty := map[string]bool{}
	for _, sc := range scenarios {
		fmt.Fprintf(&b, "  # %s\n  - interval: 1m\n    input_series:\n", sc.name)
		series := inputSeries(t, sc.hubs)
		series = append(series, sc.extra...)
		if len(series) > 0 {
			b.WriteString(strings.Join(series, "\n") + "\n")
		}
		b.WriteString("    promql_expr_test:\n")
		for _, title := range slices.Sorted(func(yield func(string) bool) {
			for k := range sc.expect {
				if !yield(k) {
					return
				}
			}
		}) {
			expr, ok := exprs[title]
			if !ok {
				t.Fatalf("scenario %q expects unknown panel %q", sc.name, title)
			}
			covered[title] = true
			fmt.Fprintf(&b, "      # %s\n      - expr: |\n          %s\n        eval_time: %s\n", title, expr, sc.eval)
			if len(sc.expect[title]) == 0 {
				b.WriteString("        exp_samples: []\n")
				continue
			}
			nonEmpty[title] = true
			b.WriteString("        exp_samples:\n")
			for _, s := range sc.expect[title] {
				fmt.Fprintf(&b, "          - labels: '%s'\n            value: %g\n", s.labels, s.value)
			}
		}
	}
	for title := range exprs {
		if !covered[title] || !nonEmpty[title] {
			t.Errorf("panel %q lacks a query case with a non-empty result", title)
		}
	}
	golden(t, goldenPath, []byte(b.String()))
}

// The dashboard may use only catalog metrics, no unsupported dimension, no
// compliance percentage and no healthy-looking default for missing data.
func TestAssessmentOverviewContract(t *testing.T) {
	checkDashboardContract(t, overviewPath, func(e string) bool {
		return strings.Contains(e, "max by (job, namespace")
	})
	d, _ := loadOverview(t)
	// Both views are present and distinct.
	cur, closed := 0, 0
	for _, p := range d.Panels {
		if len(p.Targets) == 1 {
			cur += strings.Count(p.Targets[0].Expr, `view="current"`)
			closed += strings.Count(p.Targets[0].Expr, `view="latest_closed"`)
		}
	}
	if cur == 0 || closed == 0 {
		t.Errorf("both views are required, got current=%d latest_closed=%d", cur, closed)
	}
}

// checkDashboardContract applies the rules every canonical dashboard
// follows. reduces says whether a query that reads controller metrics
// reduces replicas correctly (never a sum across replicas of a gauge).
func checkDashboardContract(t *testing.T, path string, reduces func(expr string) bool) {
	t.Helper()
	d, raw := loadDashboard(t, path)
	catalog := map[string]bool{}
	for _, m := range Catalog {
		catalog[m.Name] = true
	}
	allowed := map[string]bool{"short": true, "s": true, "none": true}
	metric := regexp.MustCompile(`\b(konstapel_[a-z_]+)\b`)
	for _, p := range d.Panels {
		if p.Type == "row" || p.Type == "text" {
			continue
		}
		if p.Description == "" || !allowed[p.FieldConfig.Defaults.Unit] {
			t.Errorf("panel %q needs a description and a unit of %v, has unit %q", p.Title, allowed, p.FieldConfig.Defaults.Unit)
		}
		if !strings.Contains(p.Description, "Unit:") && p.FieldConfig.Defaults.Unit != "none" {
			t.Errorf("panel %q description must state its unit", p.Title)
		}
		if len(p.Targets) != 1 || !p.Targets[0].Instant {
			t.Errorf("panel %q must have exactly one instant query: current state must not be a last-value reduction of history", p.Title)
			continue
		}
		e := p.Targets[0].Expr
		for _, m := range metric.FindAllString(e, -1) {
			if !catalog[m] {
				t.Errorf("panel %q uses %s, which is not a catalog metric", p.Title, m)
			}
		}
		if strings.Contains(e, "vector(") || strings.Contains(e, " or ") {
			t.Errorf("panel %q must not substitute zero or merge series for missing data: %s", p.Title, e)
		}
		if strings.Contains(e, "konstapel_") && !reduces(e) {
			t.Errorf("panel %q must reduce replicas with max by (job, ...): %s", p.Title, e)
		}
		if strings.Contains(e, "konstapel_") && !strings.Contains(e, `job=~"$job"`) {
			t.Errorf("panel %q ignores the job selector", p.Title)
		}
		if regexp.MustCompile(`(?i)percent|compliance|coverage|%|score`).MatchString(p.Title + " " + e) {
			t.Errorf("panel %q must not present a percentage or compliance score", p.Title)
		}
		if string(p.Datasource) != `{"type":"prometheus","uid":"${datasource}"}` && !strings.Contains(string(p.Datasource), `"uid": "${datasource}"`) {
			t.Errorf("panel %q must use the datasource variable", p.Title)
		}
	}
	// Datasource: one datasource variable, every reference uses it, and no
	// import-only __inputs.
	if strings.Contains(string(raw), "__inputs") {
		t.Error("dashboard must not rely on __inputs")
	}
	refs := regexp.MustCompile(`"uid":\s*"([^"]*)"`).FindAllStringSubmatch(string(raw), -1)
	for _, r := range refs {
		if r[1] != "${datasource}" && r[1] != d.UID {
			t.Errorf("unexpected uid reference %q", r[1])
		}
	}
	if !strings.Contains(string(raw), `"type": "datasource"`) {
		t.Error("dashboard has no datasource variable")
	}
	// Only the scrape identity (job, namespace), view and binding
	// dimensions: the unsupported ones stay out. The canonical form has no
	// cluster selection; dashboard_scope_test.go renders and tests it.
	for _, p := range d.Panels {
		if len(p.Targets) != 1 {
			continue
		}
		e := p.Targets[0].Expr
		for _, problem := range queryScopeProblems(e, "") {
			t.Errorf("panel %q: %s: %s", p.Title, problem, e)
		}
		rest := strings.NewReplacer(`namespace=~"$namespace"`, "", "job, namespace", "").Replace(e)
		for _, bad := range []string{"namespace", "provider", "control", "cluster", "scan"} {
			if strings.Contains(rest, bad) {
				t.Errorf("panel %q uses unsupported dimension %q", p.Title, bad)
			}
		}
	}
	for _, v := range d.Templating.List {
		if v.Type == "datasource" {
			continue
		}
		var q struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal(v.Query, &q); err != nil {
			t.Fatal(err)
		}
		for _, problem := range queryScopeProblems(q.Query, "") {
			if v.Name != "job" && v.Name != "namespace" {
				t.Errorf("variable %q: %s: %s", v.Name, problem, q.Query)
			}
		}
	}
}

var (
	seriesSelector = regexp.MustCompile(`\b(konstapel_[a-z_]+|up)(\{[^}]*\})?(\[[0-9]+[smh]\])?`)
	groupingList   = regexp.MustCompile(`\b(sum|min|max|count|by|on|ignoring|without)\s*\(([^()]*)\)`)
	// Totals over the per-installation, per-binding maxima. They count
	// check instances or bindings across the selected installations.
	crossBindingTotals = map[string]bool{"state": true, "status": true, "condition, status": true}
)

// queryScopeProblems reports where expr loses the installation identity.
// cluster is the cluster label of the cluster form, or "" for the
// canonical form. Every series selector carries the scope matchers, every
// grouping and join starts with the scope labels, except the cross-binding
// totals, and only counters (_total) are read over a range: an instant
// query cannot mix an old binding object, an old leader or another
// installation into the current value.
func queryScopeProblems(expr, cluster string) []string {
	matchers, labels := `job=~"$job", namespace=~"$namespace"`, "job, namespace"
	if cluster != "" {
		matchers, labels = cluster+`=~"$cluster", `+matchers, cluster+", "+labels
	}
	var out []string
	for _, m := range seriesSelector.FindAllStringSubmatch(expr, -1) {
		if !strings.Contains(m[2], matchers) {
			out = append(out, fmt.Sprintf("selector %s%s lacks the scope matchers %s", m[1], m[2], matchers))
		}
		if m[3] != "" && !strings.HasSuffix(m[1], "_total") {
			out = append(out, fmt.Sprintf("range selector on %s, which is not a counter", m[1]))
		}
	}
	for _, m := range groupingList.FindAllStringSubmatch(expr, -1) {
		switch m[1] {
		case "by", "on":
			list := strings.TrimSpace(m[2])
			if list != labels && !strings.HasPrefix(list, labels+", ") && !(m[1] == "by" && crossBindingTotals[list] && strings.Contains(expr, "sum by ("+list+")")) {
				out = append(out, fmt.Sprintf("%s (%s) does not start with the scope labels %s", m[1], list, labels))
			}
		case "ignoring", "without":
			out = append(out, m[1]+" may drop the scope labels")
		}
	}
	for _, m := range variableRef.FindAllStringSubmatch(expr, -1) {
		if name := m[1] + m[2]; !dashboardVariables[name] || (name == "cluster" && cluster == "") {
			out = append(out, "unknown variable $"+name)
		}
	}
	return out
}
