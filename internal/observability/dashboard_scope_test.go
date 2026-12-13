package observability

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Selection and scope of the canonical dashboards (add-grafana-dashboards
// task 1.4). The queries are read from the shipped JSON, in the canonical
// form and in the cluster form that clusterForm renders, interpolated as
// Grafana interpolates them (interpolate), and evaluated by promtool
// against time series built from real Hubs: two installations in one
// Prometheus, a leader change, counter resets, a recreated binding, a
// cluster label that is present or absent, and selector values with
// regular-expression metacharacters.

const (
	scopeGolden = "testdata/observability/dashboard-scope.test.yml"
	// metricsJob is the job label of the chart's ServiceMonitor targets:
	// the name of the metrics Service, the same in every installation.
	metricsJob = "konstapel-controller-metrics"
)

// reservedLabels are labels of the scrape identity or the metric contract.
// A cluster label with one of these names would merge two dimensions.
var reservedLabels = map[string]bool{
	"job": true, "namespace": true, "instance": true, "binding": true, "view": true, "state": true, "status": true,
	"domain": true, "condition": true, "capability": true, "operation": true, "result": true, "le": true,
}

var labelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// validClusterLabel accepts a Prometheus label name that is not reserved
// by Prometheus (__ prefix) and not a label the dashboards already use.
func validClusterLabel(label string) error {
	switch {
	case !labelName.MatchString(label):
		return fmt.Errorf("cluster label %q is not a Prometheus label name", label)
	case strings.HasPrefix(label, "__"):
		return fmt.Errorf("cluster label %q is reserved by Prometheus", label)
	case reservedLabels[label]:
		return fmt.Errorf("cluster label %q is a scrape or metric label of Konstapel", label)
	}
	return nil
}

const canonicalJobQuery = "label_values(konstapel_observation_ready, job)"

// clusterForm renders the cluster form of a canonical dashboard: the
// reference for chart delivery (tasks 2.1 and 2.2). It adds the selector
// variable cluster on the given label, prefixes every scope matcher with
// label=~"$cluster" and every scope grouping and join with the label. It
// changes nothing else. The rewrite is plain text on the canonical tokens,
// so a Helm template can apply the same replacements.
func clusterForm(raw []byte, label string) ([]byte, error) {
	if err := validClusterLabel(label); err != nil {
		return nil, err
	}
	rewrite := strings.NewReplacer(
		`job=~"$job"`, label+`=~"$cluster", job=~"$job"`,
		"(job, namespace", "("+label+", job, namespace",
	).Replace
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	panels, _ := d["panels"].([]any)
	for _, p := range panels {
		targets, _ := p.(map[string]any)["targets"].([]any)
		for _, tg := range targets {
			tm := tg.(map[string]any)
			e, _ := tm["expr"].(string)
			if r := rewrite(e); r != e {
				tm["expr"] = r
			} else {
				return nil, fmt.Errorf("query has no scope matcher: %s", e)
			}
		}
	}
	templating, _ := d["templating"].(map[string]any)
	list, _ := templating["list"].([]any)
	var out []any
	for _, v := range list {
		vm := v.(map[string]any)
		switch vm["name"] {
		case "datasource":
			out = append(out, vm, clusterVariable(label))
			continue
		case "cluster":
			return nil, errors.New("dashboard already has a cluster variable")
		case "job":
			q := vm["query"].(map[string]any)
			if q["query"] != canonicalJobQuery {
				return nil, fmt.Errorf("job variable query is %v, not %s", q["query"], canonicalJobQuery)
			}
			q["query"] = "label_values(konstapel_observation_ready{" + label + `=~"$cluster"}, job)`
		default:
			q := vm["query"].(map[string]any)
			s := q["query"].(string)
			if r := rewrite(s); r != s {
				q["query"] = r
			} else {
				return nil, fmt.Errorf("variable %v has no scope matcher", vm["name"])
			}
		}
		out = append(out, vm)
	}
	templating["list"] = out
	return json.MarshalIndent(d, "", "  ")
}

func clusterVariable(label string) map[string]any {
	return map[string]any{
		"name":        "cluster",
		"label":       "Cluster",
		"description": "Values of the " + label + " label in the datasource. Selectors are navigation, not access control.",
		"type":        "query",
		"datasource":  map[string]any{"type": "prometheus", "uid": "${datasource}"},
		"query":       map[string]any{"qryType": 1, "query": "label_values(konstapel_observation_ready, " + label + ")", "refId": "cluster-variable"},
		"refresh":     2,
		"sort":        1,
		"multi":       true,
		"includeAll":  true,
		"current":     map[string]any{"selected": true, "text": "All", "value": "$__all"},
		"allValue":    ".*",
	}
}

func TestClusterLabelValidation(t *testing.T) {
	for _, ok := range []string{"cluster", "kube_cluster", "k8s_cluster", "_cluster"} {
		if err := validClusterLabel(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1cluster", "kube-cluster", "cluster.name", `cluster"}`, "__cluster", "job", "namespace", "instance", "binding", "status"} {
		if err := validClusterLabel(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	_, raw := loadDashboard(t, overviewPath)
	if _, err := clusterForm(raw, "job"); err == nil {
		t.Error("clusterForm accepted a reserved label")
	}
}

// The cluster form keeps every query and only adds the cluster scope: every
// selector, grouping and join carries the label, the variable queries are
// filtered by it, and removing it gives the canonical queries back.
func TestClusterFormContract(t *testing.T) {
	const label = "kube_cluster"
	for _, path := range []string{overviewPath, healthPath} {
		canon, raw := loadDashboard(t, path)
		rendered, err := clusterForm(raw, label)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var cf dashboardDoc
		if err := json.Unmarshal(rendered, &cf); err != nil {
			t.Fatal(err)
		}
		if len(cf.Panels) != len(canon.Panels) {
			t.Fatalf("%s: panels changed", path)
		}
		strip := strings.NewReplacer(label+`=~"$cluster", `, "", label+", ", "").Replace
		for i, p := range cf.Panels {
			c := canon.Panels[i]
			if p.Title != c.Title || p.Type != c.Type || len(p.Targets) != len(c.Targets) {
				t.Fatalf("%s: panel %q changed", path, c.Title)
			}
			for j, tg := range p.Targets {
				for _, problem := range queryScopeProblems(tg.Expr, label) {
					t.Errorf("%s: panel %q: %s: %s", path, p.Title, problem, tg.Expr)
				}
				if strip(tg.Expr) != c.Targets[j].Expr {
					t.Errorf("%s: panel %q: the cluster form changes more than the scope: %s", path, p.Title, tg.Expr)
				}
			}
		}
		var names []string
		for _, v := range cf.Templating.List {
			names = append(names, v.Name)
			var q struct {
				Query string `json:"query"`
			}
			if v.Type == "datasource" {
				continue
			}
			if err := json.Unmarshal(v.Query, &q); err != nil {
				t.Fatal(err)
			}
			want := label + `=~"$cluster"`
			if v.Name == "cluster" {
				want = "label_values(konstapel_observation_ready, " + label + ")"
			}
			if !strings.Contains(q.Query, want) {
				t.Errorf("%s: variable %q query %q lacks %s", path, v.Name, q.Query, want)
			}
		}
		if !slices.Equal(names, []string{"datasource", "cluster", "job", "namespace", "binding"}) {
			t.Errorf("%s: variables %v", path, names)
		}
	}
}

// A scrapeAt is one target in one phase of a timeline. labels are the scrape
// labels: job, namespace and, in an aggregated datasource, a cluster label.
type scrapeAt struct {
	instance string
	labels   []string
	hub      *Hub // nil: the scrape fails, up is 0 and no other series exists
}

type scrapePhase struct {
	minutes int
	scrapes []scrapeAt
}

// timeline renders promtool input series, one sample per minute, from the
// series each scrape exposes in each phase. A series that disappears gets a
// stale marker, as Prometheus writes when a scraped series is gone, a
// scrape fails or a target is removed. Counters are constant within a
// phase; counter tests give explicit series instead.
func timeline(t *testing.T, phases []scrapePhase) []string {
	t.Helper()
	total := 0
	for _, p := range phases {
		total += p.minutes
	}
	vals := map[string][]string{}
	set := func(series string, minute int, v float64) {
		if vals[series] == nil {
			vals[series] = make([]string, total)
		}
		vals[series][minute] = fmt.Sprintf("%g", v)
	}
	start := 0
	for _, p := range phases {
		for _, s := range p.scrapes {
			base := append([]string{"instance", s.instance}, s.labels...)
			up := 0.0
			var samples map[string]float64
			if s.hub != nil {
				up, samples = 1, hubSamples(t, s.hub, base)
			}
			for m := start; m < start+p.minutes; m++ {
				set("up"+promLabels(base), m, up)
				for series, v := range samples {
					set(series, m, v)
				}
			}
		}
		start += p.minutes
	}
	var out []string
	for _, series := range slices.Sorted(maps.Keys(vals)) {
		var toks []string
		for i, v := range vals[series] {
			switch {
			case v != "":
				toks = append(toks, v)
			case i > 0 && vals[series][i-1] != "":
				toks = append(toks, "stale")
			default:
				toks = append(toks, "_")
			}
		}
		out = append(out, fmt.Sprintf("      - series: '%s'\n        values: '%s'", series, runLength(toks)))
	}
	return out
}

// runLength writes promtool series notation: "vxN" is N+1 samples of v,
// "_xN" is N missing samples.
func runLength(toks []string) string {
	var out []string
	for i := 0; i < len(toks); {
		j := i
		for j < len(toks) && toks[j] == toks[i] && toks[i] != "stale" {
			j++
		}
		switch n := j - i; {
		case toks[i] == "stale":
			out = append(out, "stale")
			j = i + 1
		case n == 1:
			out = append(out, toks[i])
		case toks[i] == "_":
			out = append(out, fmt.Sprintf("_x%d", n))
		default:
			out = append(out, fmt.Sprintf("%sx%d", toks[i], n-1))
		}
		i = j
	}
	return strings.Join(out, " ")
}

func promLabels(kv []string) string {
	var parts []string
	for i := 0; i < len(kv); i += 2 {
		parts = append(parts, fmt.Sprintf("%s=%q", kv[i], kv[i+1]))
	}
	slices.Sort(parts)
	return "{" + strings.Join(parts, ",") + "}"
}

// hubSamples gathers the gauge and counter series a Hub exposes, with the
// scrape labels added.
func hubSamples(t *testing.T, h *Hub, scrapeLabels []string) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(h)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		for _, m := range f.Metric {
			kv := slices.Clone(scrapeLabels)
			for _, l := range m.Label {
				kv = append(kv, l.GetName(), l.GetValue())
			}
			switch {
			case m.Gauge != nil:
				out[f.GetName()+promLabels(kv)] = m.Gauge.GetValue()
			case m.Counter != nil:
				out[f.GetName()+promLabels(kv)] = m.Counter.GetValue()
			}
		}
	}
	return out
}

// scopeCheck is one dashboard query, in one form and selection, at one
// evaluation time.
type scopeCheck struct {
	dashboard string              // overviewPath or healthPath
	cluster   string              // cluster label of the cluster form; "" for the canonical form
	sel       map[string][]string // selected values; a missing variable is All
	panel     string
	eval      string
	expect    []exp
	note      string
}

type scopeScenario struct {
	name   string
	phases []scrapePhase
	extra  []string // explicit input series
	checks []scopeCheck
}

// scopeHub is a Hub with the given domains whose projections were
// published at 60s and are fresh. A follower holds none.
func scopeHub(t *testing.T, enabled []Domain, lead bool, tg *TargetingSnapshot, as *AssessmentSnapshot, st *StorageSnapshot, bundles bool) *Hub {
	t.Helper()
	h := healthHub(t, enabled, 60, lead, tg, as, st)
	if lead && bundles {
		term, _ := h.Term()
		mustOK(t, h.PublishBundleResolution(term, time.Unix(60, 0).UTC()))
	}
	return h
}

func targetOf(name, uid string, resolved, engine Status) BindingTargeting {
	return BindingTargeting{Binding: BindingRef{Name: name, UID: uid}, Created: time.Unix(0, 0), Resolved: resolved, EngineReady: engine}
}

// assessed is a binding with a current view and, when closed is set, a
// latest closed run that closed at 20s.
func assessed(name, uid string, cur Summary, closed *Summary, due *time.Time) BindingAssessment {
	b := ba(name, &CurrentView{Summary: cur}, nil)
	b.Binding.UID, b.Due = uid, due
	if closed != nil {
		b.LatestClosed = &ClosedRun{Summary: *closed, CollectionStarted: *at(10), Closed: *at(20)}
	}
	return b
}

// inst is the scrape identity of an installation plus further labels.
func inst(job, ns string, kv ...string) []string {
	return append([]string{"job", job, "namespace", ns}, kv...)
}

func scopeScenarios(t *testing.T) []scopeScenario {
	t.Helper()
	owners := []Domain{DomainTargeting, DomainAssessment, DomainEvidenceStorage, DomainBundleResolution}
	td := []Domain{DomainTargeting, DomainAssessment}
	sys, stg := "konstapel-system", "konstapel-staging"
	a := func(kv ...string) []string { return inst(metricsJob, sys, kv...) }
	b := func(kv ...string) []string { return inst(metricsJob, stg, kv...) }
	tr, fa := StatusTrue, StatusFalse

	// Two installations of the chart in one Prometheus: the same job and
	// the same binding name, told apart only by the scrape namespace.
	// Installation B has bundle resolution enabled but not ready, while A
	// has it ready; A's payments is overdue, B's is not.
	aHub := scopeHub(t, owners, true,
		&TargetingSnapshot{Bindings: []BindingTargeting{targetOf("payments", "a-p", tr, tr), targetOf("billing", "a-b", tr, tr)}},
		&AssessmentSnapshot{Bindings: []BindingAssessment{
			assessed("payments", "a-p", completeSummary(3, 1), nil, at(0)),
			assessed("billing", "a-b", completeSummary(2, 0), nil, at(7200)),
		}},
		&StorageSnapshot{PublicationFailed: 3, RetainedSigningFailures: 1}, true)
	bHub := scopeHub(t, owners, true,
		&TargetingSnapshot{Bindings: []BindingTargeting{targetOf("payments", "b-p", fa, tr)}},
		&AssessmentSnapshot{Bindings: []BindingAssessment{assessed("payments", "b-p", completeSummary(1, 5), nil, at(7200))}},
		&StorageSnapshot{PublicationFailed: 1}, false)
	twoInstallations := scopeScenario{
		name: "two installations in one Prometheus: same job and binding name, different scrape namespace",
		phases: []scrapePhase{{minutes: 30, scrapes: []scrapeAt{
			{"konstapel-0", a(), aHub},
			{"konstapel-1", a(), scopeHub(t, owners, false, nil, nil, nil, false)},
			{"konstapel-0", b(), bHub},
		}}},
		checks: []scopeCheck{
			{dashboard: overviewPath, panel: "Metrics scrape", eval: "20m", expect: []exp{{L(a()...), 1}, {L(b()...), 1}}},
			{dashboard: overviewPath, panel: "Current: check instances by binding and state", eval: "20m", note: "one row set per installation",
				expect: append(append(nonzeroRows(map[string]float64{"pass": 2}, a("binding", "billing")...),
					nonzeroRows(map[string]float64{"pass": 3, "fail": 1}, a("binding", "payments")...)...),
					nonzeroRows(map[string]float64{"pass": 1, "fail": 5}, b("binding", "payments")...)...)},
			{dashboard: overviewPath, panel: "Current: check instances by state", eval: "20m", note: "check instances across bindings of both installations",
				expect: stateRows(map[string]float64{"pass": 6, "fail": 6})},
			{dashboard: overviewPath, panel: "Current: bindings by status", eval: "20m", expect: statusRows(map[string]float64{"known": 3})},
			{dashboard: overviewPath, panel: "Current: check instances by state", eval: "20m", sel: map[string][]string{"namespace": {stg}},
				expect: stateRows(map[string]float64{"pass": 1, "fail": 5})},
			{dashboard: overviewPath, panel: "Metrics scrape", eval: "20m", sel: map[string][]string{"namespace": {stg}}, expect: []exp{{L(b()...), 1}}},
			{dashboard: overviewPath, panel: "Current: check instances by binding and state", eval: "20m", sel: map[string][]string{"binding": {"billing"}},
				expect: nonzeroRows(map[string]float64{"pass": 2}, a("binding", "billing")...)},
			{dashboard: healthPath, panel: "Enabled domains not ready", eval: "20m", note: "A's ready projection does not hide B's",
				expect: []exp{{L(b("domain", "bundle_resolution")...), 1}}},
			{dashboard: healthPath, panel: "Scheduled work overdue", eval: "20m", note: "B's later due time does not hide A's overdue binding",
				expect: []exp{{L(a("binding", "payments")...), 300}}},
			{dashboard: healthPath, panel: "Publications failed, retrying", eval: "20m", expect: []exp{{L(a()...), 2}, {L(b()...), 1}}},
			{dashboard: healthPath, panel: "Binding conditions", eval: "20m", sel: map[string][]string{"binding": {"payments"}}, expect: []exp{
				{L(a("binding", "payments", "condition", "EngineReady", "status", "true")...), 1},
				{L(a("binding", "payments", "condition", "Resolved", "status", "true")...), 1},
				{L(b("binding", "payments", "condition", "EngineReady", "status", "true")...), 1},
				{L(b("binding", "payments", "condition", "Resolved", "status", "false")...), 1},
			}},
		},
	}

	// A leader change: konstapel-0 leads, both replicas expose summaries for
	// one sample (the old leader's last scrape and the new leader's first
	// one, with a newer billing count), no replica leads for two minutes,
	// then konstapel-1 leads and konstapel-0 is replaced by konstapel-2.
	tg := &TargetingSnapshot{Bindings: []BindingTargeting{targetOf("payments", "uid-payments", tr, tr), targetOf("billing", "uid-billing", tr, tr)}}
	before := &AssessmentSnapshot{Bindings: []BindingAssessment{
		assessed("payments", "uid-payments", completeSummary(3, 1), nil, nil), assessed("billing", "uid-billing", completeSummary(2, 0), nil, nil)}}
	after := &AssessmentSnapshot{Bindings: []BindingAssessment{
		assessed("payments", "uid-payments", completeSummary(3, 1), nil, nil), assessed("billing", "uid-billing", completeSummary(3, 0), nil, nil)}}
	lead := func(as *AssessmentSnapshot) *Hub { return scopeHub(t, td, true, tg, as, nil, false) }
	follow := func() *Hub { return scopeHub(t, td, false, nil, nil, nil, false) }
	transition := scopeScenario{
		name: "leader change: overlap of one sample, two minutes without a leader, a replaced pod",
		phases: []scrapePhase{
			{minutes: 10, scrapes: []scrapeAt{{"konstapel-0", a(), lead(before)}, {"konstapel-1", a(), follow()}}},
			{minutes: 1, scrapes: []scrapeAt{{"konstapel-0", a(), lead(before)}, {"konstapel-1", a(), lead(after)}}},
			{minutes: 2, scrapes: []scrapeAt{{"konstapel-0", a(), follow()}, {"konstapel-1", a(), follow()}}},
			{minutes: 17, scrapes: []scrapeAt{{"konstapel-1", a(), lead(after)}, {"konstapel-2", a(), follow()}}},
		},
		checks: []scopeCheck{
			{dashboard: overviewPath, panel: "Current: check instances by state", eval: "5m", expect: stateRows(map[string]float64{"pass": 5, "fail": 1})},
			{dashboard: overviewPath, panel: "Current: bindings by status", eval: "10m", note: "overlap: two bindings, not four",
				expect: statusRows(map[string]float64{"known": 2})},
			{dashboard: overviewPath, panel: "Current: check instances by binding and state", eval: "10m", note: "overlap: one row per binding and state, the higher count of the two replicas",
				expect: append(nonzeroRows(map[string]float64{"pass": 3}, a("binding", "billing")...), nonzeroRows(map[string]float64{"pass": 3, "fail": 1}, a("binding", "payments")...)...)},
			{dashboard: overviewPath, panel: "Current: check instances by state", eval: "10m", expect: stateRows(map[string]float64{"pass": 6, "fail": 1})},
			{dashboard: overviewPath, panel: "Assessment projection", eval: "12m", note: "no leader: not ready", expect: []exp{{L(a()...), 0}}},
			{dashboard: overviewPath, panel: "Current: bindings by status", eval: "12m", note: "no leader: No data, not zero", expect: nil},
			{dashboard: overviewPath, panel: "Current: check instances by state", eval: "12m", expect: nil},
			{dashboard: healthPath, panel: "Enabled domains not ready", eval: "12m", expect: []exp{{L(a("domain", "assessment")...), 1}, {L(a("domain", "targeting")...), 1}}},
			{dashboard: healthPath, panel: "Binding conditions", eval: "12m", expect: nil},
			{dashboard: overviewPath, panel: "Metrics scrape", eval: "20m", note: "the removed pod's up series is stale", expect: []exp{{L(a()...), 1}}},
			{dashboard: overviewPath, panel: "Assessment projection", eval: "20m", expect: []exp{{L(a()...), 1}}},
			{dashboard: overviewPath, panel: "Current: check instances by state", eval: "20m", expect: stateRows(map[string]float64{"pass": 6, "fail": 1})},
			{dashboard: healthPath, panel: "Binding conditions", eval: "20m", expect: []exp{
				{L(a("binding", "billing", "condition", "EngineReady", "status", "true")...), 1},
				{L(a("binding", "billing", "condition", "Resolved", "status", "true")...), 1},
				{L(a("binding", "payments", "condition", "EngineReady", "status", "true")...), 1},
				{L(a("binding", "payments", "condition", "Resolved", "status", "true")...), 1},
			}},
		},
	}

	// Process counters: konstapel-0's process restarts at 6m (same
	// target, the counter starts again at 0) while konstapel-1 counts on.
	// In staging the pod is replaced at 6m: the old target's series ends
	// with a stale marker and a new target starts at 7m.
	ctr := func(instance string, scope []string, values string) string {
		return fmt.Sprintf("      - series: 'konstapel_operation_attempts_total%s'\n        values: '%s'",
			promLabels(append(append([]string{"instance", instance}, scope...), "operation", "evidence_publication", "result", "failure")), values)
	}
	resets := scopeScenario{
		name: "counter resets: a restarted process and a replaced pod",
		extra: []string{
			ctr("konstapel-0", a(), "0+1x5 0+1x6"),
			ctr("konstapel-1", a(), "0+2x12"),
			ctr("konstapel-0", b(), "0+1x5 stale"),
			ctr("konstapel-2", b(), "_x7 0+1x5"),
		},
		checks: []scopeCheck{
			{dashboard: healthPath, panel: "Failed publication attempts in 15 minutes", eval: "12m",
				note:   "system: 5 + 6 across the restart plus 24; staging: 5.5 (extrapolated to half a sample interval after the last sample) + 5",
				expect: []exp{{L(a()...), 35}, {L(b()...), 10.5}}},
		},
	}

	// The binding payments is deleted at 10m. For two minutes the
	// targeting owner knows the new object and the assessment owner still
	// holds the old one, so the name has no series. From 12m the new
	// object has no current evidence and no closed run.
	closedPay, closedBill := completeSummary(5, 0), completeSummary(2, 0)
	billing := assessed("billing", "uid-billing", completeSummary(2, 0), &closedBill, nil)
	oldPay := assessed("payments", "uid-payments", completeSummary(5, 0), &closedPay, nil)
	newPay := ba("payments", nil, nil)
	newPay.Binding.UID = "uid-payments-2"
	tgOld := &TargetingSnapshot{Bindings: []BindingTargeting{targetOf("payments", "uid-payments", tr, tr), targetOf("billing", "uid-billing", tr, tr)}}
	tgNew := &TargetingSnapshot{Bindings: []BindingTargeting{targetOf("payments", "uid-payments-2", fa, tr), targetOf("billing", "uid-billing", tr, tr)}}
	recreate := func(tg *TargetingSnapshot, bs ...BindingAssessment) []scrapeAt {
		return []scrapeAt{{"konstapel-0", a(), scopeHub(t, td, true, tg, &AssessmentSnapshot{Bindings: bs}, nil, false)}, {"konstapel-1", a(), follow()}}
	}
	recreation := scopeScenario{
		name: "binding deleted and recreated with the same name",
		phases: []scrapePhase{
			{minutes: 10, scrapes: recreate(tgOld, oldPay, billing)},
			{minutes: 2, scrapes: recreate(tgNew, oldPay, billing)},
			{minutes: 18, scrapes: recreate(tgNew, newPay, billing)},
		},
		checks: []scopeCheck{
			{dashboard: overviewPath, panel: "Latest closed: status per binding (historical)", eval: "5m",
				expect: []exp{{L(a("binding", "billing", "status", "known")...), 1}, {L(a("binding", "payments", "status", "known")...), 1}}},
			{dashboard: overviewPath, panel: "Latest closed: status per binding (historical)", eval: "11m", note: "owners disagree: the name has no series",
				expect: []exp{{L(a("binding", "billing", "status", "known")...), 1}}},
			{dashboard: overviewPath, panel: "Current: check instances by binding and state", eval: "11m",
				expect: nonzeroRows(map[string]float64{"pass": 2}, a("binding", "billing")...)},
			{dashboard: healthPath, panel: "Binding conditions", eval: "11m", expect: []exp{
				{L(a("binding", "billing", "condition", "EngineReady", "status", "true")...), 1},
				{L(a("binding", "billing", "condition", "Resolved", "status", "true")...), 1},
			}},
			{dashboard: overviewPath, panel: "Latest closed: status per binding (historical)", eval: "20m", note: "the new object has no closed run, never the old one's",
				expect: []exp{{L(a("binding", "billing", "status", "known")...), 1}, {L(a("binding", "payments", "status", "no_assessment")...), 1}}},
			{dashboard: overviewPath, panel: "Latest closed: check instances by binding and state (historical)", eval: "20m",
				expect: nonzeroRows(map[string]float64{"pass": 2}, a("binding", "billing")...)},
			{dashboard: overviewPath, panel: "Current: status per binding", eval: "20m",
				expect: []exp{{L(a("binding", "billing", "status", "known")...), 1}, {L(a("binding", "payments", "status", "unknown")...), 1}}},
			{dashboard: overviewPath, panel: "Bindings never assessed", eval: "20m", expect: []exp{{L(a("binding", "payments")...), 1}}},
			{dashboard: overviewPath, panel: "Latest closed: age of run (historical)", eval: "20m", expect: []exp{{L(a("binding", "billing")...), 1180}}},
			{dashboard: healthPath, panel: "Binding conditions", eval: "20m", sel: map[string][]string{"binding": {"payments"}}, expect: []exp{
				{L(a("binding", "payments", "condition", "EngineReady", "status", "true")...), 1},
				{L(a("binding", "payments", "condition", "Resolved", "status", "false")...), 1},
			}},
		},
	}

	// An aggregated datasource with the cluster label kube_cluster: two
	// clusters with the same job, namespace, pod and binding names. The
	// second cluster's name matches the first one's as an unescaped
	// regular expression.
	const kc = "kube_cluster"
	c1, c2 := "prod-eu.1", "prod-eux1"
	ca := func(c string, kv ...string) []string { return a(append([]string{kc, c}, kv...)...) }
	clusterHub := func(s Summary) *Hub {
		return scopeHub(t, td, true, &TargetingSnapshot{Bindings: []BindingTargeting{targetOf("payments", "uid-payments", tr, tr)}},
			&AssessmentSnapshot{Bindings: []BindingAssessment{assessed("payments", "uid-payments", s, nil, nil)}}, nil, false)
	}
	clusters := scopeScenario{
		name: "aggregated datasource with a cluster label",
		phases: []scrapePhase{{minutes: 20, scrapes: []scrapeAt{
			{"konstapel-0", ca(c1), clusterHub(completeSummary(3, 1))},
			{"konstapel-0", ca(c2), clusterHub(completeSummary(0, 4))},
		}}},
		checks: []scopeCheck{
			{dashboard: overviewPath, panel: "Current: check instances by binding and state", eval: "10m",
				note:   "canonical form on an aggregated datasource: the clusters merge (highest count per state); use the cluster form",
				expect: nonzeroRows(map[string]float64{"pass": 3, "fail": 4}, a("binding", "payments")...)},
			{dashboard: overviewPath, cluster: kc, panel: "Current: check instances by binding and state", eval: "10m",
				expect: append(nonzeroRows(map[string]float64{"pass": 3, "fail": 1}, ca(c1, "binding", "payments")...), nonzeroRows(map[string]float64{"fail": 4}, ca(c2, "binding", "payments")...)...)},
			{dashboard: overviewPath, cluster: kc, panel: "Current: check instances by state", eval: "10m", note: "check instances across bindings of both clusters",
				expect: stateRows(map[string]float64{"pass": 3, "fail": 5})},
			{dashboard: overviewPath, cluster: kc, sel: map[string][]string{"cluster": {c1}}, panel: "Current: check instances by state", eval: "10m",
				note: "escaped selection: prod-eu.1 does not match prod-eux1", expect: stateRows(map[string]float64{"pass": 3, "fail": 1})},
			{dashboard: overviewPath, cluster: kc, panel: "Metrics scrape", eval: "10m", expect: []exp{{L(ca(c1)...), 1}, {L(ca(c2)...), 1}}},
			{dashboard: overviewPath, cluster: kc, sel: map[string][]string{"cluster": {c1, c2}}, panel: "Assessment projection", eval: "10m",
				expect: []exp{{L(ca(c1)...), 1}, {L(ca(c2)...), 1}}},
			{dashboard: healthPath, cluster: kc, sel: map[string][]string{"cluster": {c2}}, panel: "Binding conditions", eval: "10m", expect: []exp{
				{L(ca(c2, "binding", "payments", "condition", "EngineReady", "status", "true")...), 1},
				{L(ca(c2, "binding", "payments", "condition", "Resolved", "status", "true")...), 1},
			}},
		},
	}

	// The cluster form on a datasource without the label: All matches the
	// series, and no cluster identity appears in the results.
	noLabel := scopeScenario{
		name: "cluster form on a datasource without a cluster label",
		phases: []scrapePhase{{minutes: 20, scrapes: []scrapeAt{
			{"konstapel-0", a(), clusterHub(completeSummary(3, 1))},
		}}},
		checks: []scopeCheck{
			{dashboard: overviewPath, cluster: "cluster", panel: "Current: check instances by binding and state", eval: "10m",
				expect: nonzeroRows(map[string]float64{"pass": 3, "fail": 1}, a("binding", "payments")...)},
			{dashboard: overviewPath, cluster: "cluster", panel: "Metrics scrape", eval: "10m", expect: []exp{{L(a()...), 1}}},
			{dashboard: healthPath, cluster: "cluster", panel: "Enabled domains not ready", eval: "10m", expect: nil},
			{dashboard: overviewPath, panel: "Current: check instances by binding and state", eval: "10m", note: "canonical form: the same result",
				expect: nonzeroRows(map[string]float64{"pass": 3, "fail": 1}, a("binding", "payments")...)},
		},
	}

	// Selector values with regular-expression metacharacters. Grafana
	// escapes them; Prometheus anchors the expression.
	dotJob, decoyJob := "konstapel.metrics", "konstapelxmetrics"
	d := func(kv ...string) []string { return inst(dotJob, sys, kv...) }
	names := []string{"payments.eu", "paymentsxeu", "billing", "billing-v2"}
	var sTg TargetingSnapshot
	var sAs AssessmentSnapshot
	for i, n := range names {
		sTg.Bindings = append(sTg.Bindings, targetOf(n, "uid-"+n, tr, tr))
		sAs.Bindings = append(sAs.Bindings, assessed(n, "uid-"+n, completeSummary(i+1, 0), nil, nil))
	}
	special := scopeScenario{
		name: "selector values with regular-expression metacharacters",
		phases: []scrapePhase{{minutes: 20, scrapes: []scrapeAt{
			{"konstapel-0", d(), scopeHub(t, td, true, &sTg, &sAs, nil, false)},
			{"konstapel-0", inst(decoyJob, sys), scopeHub(t, td, true, &TargetingSnapshot{}, &AssessmentSnapshot{}, nil, false)},
		}}},
		checks: []scopeCheck{
			{dashboard: overviewPath, sel: map[string][]string{"job": {dotJob}}, panel: "Metrics scrape", eval: "10m",
				note: "konstapel.metrics does not match konstapelxmetrics", expect: []exp{{L(d()...), 1}}},
			{dashboard: overviewPath, sel: map[string][]string{"job": {dotJob}, "binding": {"payments.eu"}}, panel: "Current: check instances by binding and state", eval: "10m",
				expect: nonzeroRows(map[string]float64{"pass": 1}, d("binding", "payments.eu")...)},
			{dashboard: overviewPath, sel: map[string][]string{"binding": {"billing"}}, panel: "Current: check instances by binding and state", eval: "10m",
				note: "anchored: billing does not match billing-v2", expect: nonzeroRows(map[string]float64{"pass": 3}, d("binding", "billing")...)},
			{dashboard: overviewPath, sel: map[string][]string{"binding": {"payments.eu", "billing-v2"}}, panel: "Current: check instances by binding and state", eval: "10m",
				note:   "two values: (payments\\.eu|billing-v2)",
				expect: append(nonzeroRows(map[string]float64{"pass": 4}, d("binding", "billing-v2")...), nonzeroRows(map[string]float64{"pass": 1}, d("binding", "payments.eu")...)...)},
			{dashboard: overviewPath, sel: map[string][]string{"namespace": {sys}, "binding": {"payments.eu"}}, panel: "Current: check instances by state", eval: "10m",
				expect: stateRows(map[string]float64{"pass": 1})},
			{dashboard: healthPath, sel: map[string][]string{"binding": {"payments.eu"}}, panel: "Binding conditions", eval: "10m", expect: []exp{
				{L(d("binding", "payments.eu", "condition", "EngineReady", "status", "true")...), 1},
				{L(d("binding", "payments.eu", "condition", "Resolved", "status", "true")...), 1},
			}},
		},
	}
	return []scopeScenario{twoInstallations, transition, resets, recreation, clusters, noLabel, special}
}

func TestDashboardScopeQueries(t *testing.T) {
	type formKey struct{ path, cluster string }
	forms := map[formKey]map[string]string{}
	exprsOf := func(k formKey) map[string]string {
		if e, ok := forms[k]; ok {
			return e
		}
		_, raw := loadDashboard(t, k.path)
		if k.cluster != "" {
			var err error
			if raw, err = clusterForm(raw, k.cluster); err != nil {
				t.Fatal(err)
			}
		}
		var d dashboardDoc
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		e := map[string]string{}
		for _, p := range d.Panels {
			for _, tg := range p.Targets {
				e[p.Title] = tg.Expr
			}
		}
		forms[k] = e
		return e
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by `go test ./internal/observability -update` from the\n# queries of %s and %s, in the canonical\n# and the cluster form, interpolated as Grafana does, against Hub\n# fixtures (dashboard_scope_test.go); run with promtool test rules.\n", overviewPath, healthPath)
	b.WriteString("rule_files: []\nevaluation_interval: 1m\ntests:\n")
	for _, sc := range scopeScenarios(t) {
		fmt.Fprintf(&b, "  # %s\n  - interval: 1m\n    input_series:\n", sc.name)
		series := append(timeline(t, sc.phases), sc.extra...)
		b.WriteString(strings.Join(series, "\n") + "\n")
		b.WriteString("    promql_expr_test:\n")
		for _, c := range sc.checks {
			expr, ok := exprsOf(formKey{c.dashboard, c.cluster})[c.panel]
			if !ok {
				t.Fatalf("scenario %q: %s has no panel %q", sc.name, c.dashboard, c.panel)
			}
			for v := range c.sel {
				if !dashboardVariables[v] || (v == "cluster" && c.cluster == "") {
					t.Fatalf("scenario %q selects unknown variable %q", sc.name, v)
				}
			}
			form := "canonical form"
			if c.cluster != "" {
				form = "cluster form (" + c.cluster + ")"
			}
			sel := "All"
			if len(c.sel) > 0 {
				var parts []string
				for _, k := range slices.Sorted(maps.Keys(c.sel)) {
					parts = append(parts, k+"="+strings.Join(c.sel[k], ","))
				}
				sel = strings.Join(parts, " ")
			}
			fmt.Fprintf(&b, "      # %s, %s, %s: %s\n", strings.TrimSuffix(strings.TrimPrefix(c.dashboard, "charts/konstapel/dashboards/"), ".json"), form, sel, c.panel)
			if c.note != "" {
				fmt.Fprintf(&b, "      # %s\n", c.note)
			}
			fmt.Fprintf(&b, "      - expr: |\n          %s\n        eval_time: %s\n", interpolate(expr, c.sel), c.eval)
			if len(c.expect) == 0 {
				b.WriteString("        exp_samples: []\n")
				continue
			}
			b.WriteString("        exp_samples:\n")
			for _, s := range c.expect {
				fmt.Fprintf(&b, "          - labels: '%s'\n            value: %g\n", s.labels, s.value)
			}
		}
	}
	golden(t, scopeGolden, []byte(b.String()))
}

// Grafana's escaping as interpolate applies it.
func TestInterpolate(t *testing.T) {
	expr := `x{job=~"$job", namespace=~"$namespace", binding=~"${binding}"}`
	for _, c := range []struct {
		sel  map[string][]string
		want string
	}{
		{nil, `x{job=~".*", namespace=~".*", binding=~".*"}`},
		{map[string][]string{"binding": {"payments.eu"}}, `x{job=~".*", namespace=~".*", binding=~"payments\\.eu"}`},
		{map[string][]string{"binding": {"a.b", "c-d"}, "job": {`k/(x)+`}}, `x{job=~"k/\\(x\\)\\+", namespace=~".*", binding=~"(a\\.b|c-d)"}`},
		{map[string][]string{"namespace": {`a\b`}}, `x{job=~".*", namespace=~"a\\\\b", binding=~".*"}`},
	} {
		if got := interpolate(expr, c.sel); got != c.want {
			t.Errorf("interpolate(%v) = %s, want %s", c.sel, got, c.want)
		}
	}
}
