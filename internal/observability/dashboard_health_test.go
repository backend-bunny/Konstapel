package observability

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	clocktesting "k8s.io/utils/clock/testing"
)

// The operational-health dashboard follows the same method as the
// assessment overview (dashboard_queries_test.go): its own PromQL is read
// from the shipped JSON and evaluated by promtool against series that real
// Hubs expose. Expected results are keyed by panel title.

const healthPath = "charts/konstapel/dashboards/operational-health.json"

const runbookPath = "docs/integration/alert-runbooks.md"

// healthHub builds a Hub that scrapes at scrapeAt, with the given owner
// domains enabled. When lead is true it leads and publishes the fixtures at
// 60s; otherwise it is a follower.
func healthHub(t *testing.T, enabled []Domain, scrapeAt int64, lead bool, tg *TargetingSnapshot, as *AssessmentSnapshot, st *StorageSnapshot) *Hub {
	t.Helper()
	h, err := NewHub(Options{Enabled: enabled, Clock: clocktesting.NewFakePassiveClock(time.Unix(scrapeAt, 0).UTC())})
	if err != nil {
		t.Fatal(err)
	}
	if !lead {
		return h
	}
	term := h.Acquire()
	p := time.Unix(60, 0).UTC()
	if tg != nil {
		mustOK(t, h.PublishTargeting(term, p, *tg))
	}
	if as != nil {
		mustOK(t, h.PublishAssessment(term, p, *as))
	}
	if st != nil {
		mustOK(t, h.PublishStorage(term, p, *st))
	}
	return h
}

func healthBinding(name string, resolved, engine Status) BindingTargeting {
	return BindingTargeting{Binding: BindingRef{Name: name, UID: "uid-" + name}, Created: time.Unix(0, 0), Resolved: resolved, EngineReady: engine}
}

func scheduled(name string, due *time.Time) BindingAssessment {
	return BindingAssessment{Binding: BindingRef{Name: name, UID: "uid-" + name}, Interval: time.Hour, MaxEvidenceAge: 2 * time.Hour, CollectionTimeout: 5 * time.Minute, Due: due}
}

// domainRows lists every domain with its value, as the per-domain panels
// return them.
func domainRows(v map[string]float64) []exp {
	var out []exp
	for _, d := range []string{"assessment", "bundle_resolution", "evidence_storage", "targeting"} {
		if x, ok := v[d]; ok {
			out = append(out, exp{L("domain", d, "job", "konstapel"), x})
		}
	}
	return out
}

func healthScenarios(t *testing.T) []scenario {
	t.Helper()
	owners := []Domain{DomainTargeting, DomainAssessment, DomainEvidenceStorage}
	job := L("job", "konstapel")
	jb := func(b string, kv ...string) string {
		return L(append([]string{"binding", b, "job", "konstapel"}, kv...)...)
	}
	up := []string{upSeries("konstapel-0", 1), upSeries("konstapel-1", 1)}
	caps := map[Capability]Status{CapabilityPolicyDelivery: StatusTrue, CapabilityAssessment: StatusFalse}
	tgHealthy := &TargetingSnapshot{
		Bindings:     []BindingTargeting{healthBinding("payments", StatusTrue, StatusTrue), healthBinding("reports", StatusFalse, StatusUnknown)},
		Capabilities: caps,
	}
	asHealthy := &AssessmentSnapshot{Bindings: []BindingAssessment{scheduled("payments", at(0)), scheduled("reports", at(1800))}}

	// Three enabled domains healthy; bundle resolution disabled. A
	// follower exposes no owner series. Conditions and capabilities in all
	// three states, one binding due in the past but inside its grace.
	healthy := scenario{
		name: "healthy owners, bundle resolution disabled, readiness mixed, empty storage backlog", eval: "1m", extra: up,
		hubs: map[string]*Hub{
			"konstapel-0": healthHub(t, owners, 60, true, tgHealthy, asHealthy, &StorageSnapshot{}),
			"konstapel-1": healthHub(t, owners, 60, false, nil, nil, nil),
		},
		expect: map[string][]exp{
			"Metrics scrape":              {{job, 1}},
			"Evidence storage projection": {{job, 1}},
			"Enabled domains not ready":   nil,
			"Domain enabled":              domainRows(map[string]float64{"assessment": 1, "bundle_resolution": 0, "evidence_storage": 1, "targeting": 1}),
			"Domain projection ready":     domainRows(map[string]float64{"assessment": 1, "bundle_resolution": 0, "evidence_storage": 1, "targeting": 1}),
			"Domain projection age":       domainRows(map[string]float64{"assessment": 0, "evidence_storage": 0, "targeting": 0}),
			"Binding conditions": {
				{jb("payments", "condition", "EngineReady", "status", "true"), 1}, {jb("payments", "condition", "Resolved", "status", "true"), 1},
				{jb("reports", "condition", "EngineReady", "status", "unknown"), 1}, {jb("reports", "condition", "Resolved", "status", "false"), 1},
			},
			"Bindings with a condition not true": {{L("condition", "EngineReady", "status", "unknown"), 1}, {L("condition", "Resolved", "status", "false"), 1}},
			"Capabilities": {
				{L("capability", "assessment", "job", "konstapel", "status", "false"), 1}, {L("capability", "policy_delivery", "job", "konstapel", "status", "true"), 1},
			},
			"Scheduled work overdue":                    nil,
			"Time until next scheduled run":             {{jb("payments"), -60}, {jb("reports"), 1740}},
			"Assessment interval":                       {{jb("payments"), 3600}, {jb("reports"), 3600}},
			"Evidence age limit":                        {{jb("payments"), 7200}, {jb("reports"), 7200}},
			"Publications pending":                      {{job, 0}},
			"Publications failed, retrying":             {{job, 0}},
			"Retained signing failures":                 {{job, 0}},
			"Failed publication attempts in 15 minutes": {{job, 0}},
			"Cleanup pending":                           {{job, 0}},
			"Cleanup blocked":                           {{job, 0}},
			"Oldest pending cleanup: time past expiry":  nil,
		},
	}

	// Scheduled work past its due time, collection timeout and grace, a
	// binding that was never planned, and a binding still in the future.
	overdue := scenario{
		name: "scheduled work overdue, never planned binding has no due time", eval: "20m", extra: up[:1],
		hubs: map[string]*Hub{
			"konstapel-0": healthHub(t, owners, 60, true,
				&TargetingSnapshot{Bindings: []BindingTargeting{healthBinding("payments", StatusTrue, StatusTrue), healthBinding("reports", StatusTrue, StatusTrue), healthBinding("fresh", StatusTrue, StatusTrue)}},
				&AssessmentSnapshot{Bindings: []BindingAssessment{scheduled("payments", at(0)), scheduled("reports", at(1800)), scheduled("fresh", nil)}},
				&StorageSnapshot{}),
		},
		expect: map[string][]exp{
			"Scheduled work overdue":        {{jb("payments"), 300}},
			"Time until next scheduled run": {{jb("payments"), -1200}, {jb("reports"), 600}},
			"Domain projection age":         domainRows(map[string]float64{"assessment": 1140, "evidence_storage": 1140, "targeting": 1140}),
		},
	}

	// Storage owner reports a backlog: runs retrying and retained after a
	// signing failure, cleanup pending and refused by retention, plus
	// failed publication attempts on two processes (counted per process).
	expiry := time.Unix(0, 0).UTC()
	backlog := &StorageSnapshot{PublicationPending: 2, PublicationFailed: 3, RetainedSigningFailures: 1, CleanupPending: 4, CleanupBlocked: 1, OldestCleanupExpiry: &expiry}
	storageOnly := []Domain{DomainEvidenceStorage}
	leader := healthHub(t, storageOnly, 60, true, nil, nil, backlog)
	follower := healthHub(t, storageOnly, 60, false, nil, nil, nil)
	for range 3 {
		leader.ObserveOperation(OperationEvidencePublication, ResultFailure, time.Second)
	}
	for range 2 {
		follower.ObserveOperation(OperationEvidencePublication, ResultFailure, time.Second)
	}
	failed := scenario{
		name: "failed publications and retention backlog", eval: "10m", extra: up,
		hubs: map[string]*Hub{"konstapel-0": leader, "konstapel-1": follower},
		expect: map[string][]exp{
			"Evidence storage projection":               {{job, 1}},
			"Publications pending":                      {{job, 2}},
			"Publications failed, retrying":             {{job, 2}},
			"Retained signing failures":                 {{job, 1}},
			"Failed publication attempts in 15 minutes": {{job, 50}},
			"Cleanup pending":                           {{job, 4}},
			"Cleanup blocked":                           {{job, 1}},
			"Oldest pending cleanup: time past expiry":  {{job, 600}},
		},
	}

	scrapeDown := scenario{
		name: "scrape failed: no samples are not a healthy zero", hubs: map[string]*Hub{}, extra: []string{upSeries("konstapel-0", 0)}, eval: "1m",
		expect: map[string][]exp{
			"Metrics scrape":                            {{job, 0}},
			"Evidence storage projection":               nil,
			"Enabled domains not ready":                 nil,
			"Domain enabled":                            nil,
			"Domain projection ready":                   nil,
			"Domain projection age":                     nil,
			"Binding conditions":                        nil,
			"Bindings with a condition not true":        nil,
			"Capabilities":                              nil,
			"Scheduled work overdue":                    nil,
			"Time until next scheduled run":             nil,
			"Assessment interval":                       nil,
			"Evidence age limit":                        nil,
			"Publications pending":                      nil,
			"Publications failed, retrying":             nil,
			"Retained signing failures":                 nil,
			"Failed publication attempts in 15 minutes": nil,
			"Cleanup pending":                           nil,
			"Cleanup blocked":                           nil,
			"Oldest pending cleanup: time past expiry":  nil,
		},
	}

	// The projections were published at 60s and the scrape happens at 11m:
	// older than the maximum projection age, so no owner series is exposed
	// while the targets are still up. Only age and readiness show it.
	stale := scenario{
		name: "stale projections: owner data withdrawn, age shown", eval: "11m", extra: up[:1],
		hubs: map[string]*Hub{"konstapel-0": healthHub(t, owners, 660, true, tgHealthy, asHealthy, &StorageSnapshot{CleanupBlocked: 1})},
		expect: map[string][]exp{
			"Metrics scrape":              {{job, 1}},
			"Evidence storage projection": {{job, 0}},
			"Enabled domains not ready": {
				{L("domain", "assessment", "job", "konstapel"), 1}, {L("domain", "evidence_storage", "job", "konstapel"), 1}, {L("domain", "targeting", "job", "konstapel"), 1}},
			"Domain enabled":                     domainRows(map[string]float64{"assessment": 1, "bundle_resolution": 0, "evidence_storage": 1, "targeting": 1}),
			"Domain projection ready":            domainRows(map[string]float64{"assessment": 0, "bundle_resolution": 0, "evidence_storage": 0, "targeting": 0}),
			"Domain projection age":              domainRows(map[string]float64{"assessment": 600, "evidence_storage": 600, "targeting": 600}),
			"Binding conditions":                 nil,
			"Bindings with a condition not true": nil,
			"Capabilities":                       nil,
			"Scheduled work overdue":             nil,
			"Time until next scheduled run":      nil,
			"Cleanup blocked":                    nil,
		},
	}

	// No owner domain is enabled: the domains report disabled, not ready
	// and not listed as a problem.
	disabled := scenario{
		name: "all owner domains disabled", eval: "1m", extra: up[:1],
		hubs: map[string]*Hub{"konstapel-0": healthHub(t, nil, 60, false, nil, nil, nil)},
		expect: map[string][]exp{
			"Metrics scrape":              {{job, 1}},
			"Evidence storage projection": {{job, 0}},
			"Enabled domains not ready":   nil,
			"Domain enabled":              domainRows(map[string]float64{"assessment": 0, "bundle_resolution": 0, "evidence_storage": 0, "targeting": 0}),
			"Domain projection ready":     domainRows(map[string]float64{"assessment": 0, "bundle_resolution": 0, "evidence_storage": 0, "targeting": 0}),
			"Domain projection age":       nil,
			"Capabilities":                nil,
			"Cleanup pending":             nil,
		},
	}
	return []scenario{healthy, overdue, failed, scrapeDown, stale, disabled}
}

func TestOperationalHealthQueries(t *testing.T) {
	checkDashboardQueries(t, healthPath, "testdata/observability/dashboard-operational-health.test.yml", healthScenarios(t))
}

var (
	reduceHealth = regexp.MustCompile(`\b(max|min) by \(job\b|^sum by \(job, namespace\) \(increase\(`)
	runbookLink  = regexp.MustCompile(`^https://github\.com/backend-bunny/Konstapel/blob/main/` + regexp.QuoteMeta(runbookPath) + `#([a-z0-9-]+)$`)
)

// The dashboard follows the shared contract and links only runbook anchors
// that exist, each for the alert that matches the panel's concern.
func TestOperationalHealthContract(t *testing.T) {
	checkDashboardContract(t, healthPath, reduceHealth.MatchString)
	d, _ := loadDashboard(t, healthPath)
	raw, err := os.ReadFile(filepath.Join(repoRoot, runbookPath))
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for _, l := range strings.Split(string(raw), "\n") {
		if h, ok := strings.CutPrefix(l, "## "); ok {
			anchors[strings.ToLower(strings.TrimSpace(h))] = true
		}
	}
	var linked []string
	for _, p := range d.Panels {
		for _, l := range p.Links {
			m := runbookLink.FindStringSubmatch(l.URL)
			if m == nil || !anchors[m[1]] {
				t.Errorf("panel %q links %q, which is not an existing runbook anchor", p.Title, l.URL)
				continue
			}
			linked = append(linked, m[1])
		}
	}
	// Every operational concern has a runbook link.
	for _, want := range []string{"konstapelmetricsunavailable", "konstapelobservationunavailable", "konstapelbindingunresolved", "konstapelengineunavailable", "konstapelassessmentoverdue", "konstapelpublicationfailing", "konstapelcleanupblocked"} {
		found := false
		for _, a := range linked {
			found = found || a == want
		}
		if !found {
			t.Errorf("no panel links the runbook %s", want)
		}
	}
	// This dashboard reports no assessment results.
	for _, p := range d.Panels {
		for _, tg := range p.Targets {
			if regexp.MustCompile(`konstapel_binding_assessment_(status|checks|complete)`).MatchString(tg.Expr) {
				t.Errorf("panel %q reads assessment results; they belong to the overview", p.Title)
			}
		}
	}
}
