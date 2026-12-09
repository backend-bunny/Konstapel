package trivy_test

// Task 1.4 evidence tests: what the pinned Trivy Operator actually emits for
// unfixed, severity-filtered, ignored/VEX, oversized and failed scans, read from the
// real reports retained under testdata/trivy-operator/scanner-behavior
// (scripts/capture-trivy-scanner-behavior.sh), and that the rule in
// scanner_rules_test.go keeps every such case from establishing clean exposure.

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

const scannerDir = "scanner-behavior/"

type scenarioRecord struct {
	Scenario            string            `json:"scenario"`
	Image               string            `json:"image"`
	Expect              string            `json:"expect"`
	TrivyConfigDelta    map[string]any    `json:"trivyConfigDelta"`
	OperatorConfigDelta map[string]any    `json:"operatorConfigDelta"`
	ScannerConfig       map[string]string `json:"scannerConfig"`
	ReplicaSet          string            `json:"replicaSet"`
	ReportNames         []string          `json:"reportNames"`
	ReportBytes         []int             `json:"reportBytes"`
	ScanJobs            int               `json:"scanJobs"`
	ScanAttempts        []object          `json:"scanAttempts"`
}

func loadScenarios(t *testing.T) map[string]scenarioRecord {
	t.Helper()
	var list []scenarioRecord
	readJSON(t, scannerDir+"scenarios.json", &list)
	byName := map[string]scenarioRecord{}
	for _, s := range list {
		byName[s.Scenario] = s
	}
	return byName
}

// scenarioReport returns the scenario's only report, or nil when it has none.
func scenarioReport(t *testing.T, name string) object {
	t.Helper()
	path := filepath.Join(fixtureDir, scannerDir, "reports", name+".json")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	var items reports
	readJSON(t, scannerDir+"reports/"+name+".json", &items)
	if len(items) != 1 {
		t.Fatalf("%s: want one report, got %d", name, len(items))
	}
	return items[0]
}

type finding struct{ id, pkg, severity, fixed string }

func findingsOf(report object) map[string]finding {
	out := map[string]finding{}
	list, _ := report["report"].(object)["vulnerabilities"].([]any)
	for _, v := range list {
		f := v.(object)
		x := finding{f["vulnerabilityID"].(string), f["resource"].(string), f["severity"].(string), f["fixedVersion"].(string)}
		out[x.id+" "+x.pkg+" "+f["installedVersion"].(string)] = x
	}
	return out
}

func keysWhere(m map[string]finding, keep func(finding) bool) []string {
	var out []string
	for k, f := range m {
		if keep(f) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func TestScannerBehaviorFixturesMatchPins(t *testing.T) {
	env := runtimeEnv(t)
	var p object
	readJSON(t, scannerDir+"provenance.json", &p)
	for path, key := range map[string]string{"chart/version": "KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION", "chart/archiveSHA256": "KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256",
		"operator/image": "KONSTAPEL_TRIVY_OPERATOR_IMAGE", "scanner/image": "KONSTAPEL_TRIVY_IMAGE", "workloads/unfixedImage": "KONSTAPEL_TRIVY_FIXTURE_UNFIXED_IMAGE"} {
		if got := str(t, p, strings.Split(path, "/")...); got != env[key] {
			t.Errorf("%s = %s, runtime.env %s = %s: recapture the scanner-behavior fixtures", path, got, key, env[key])
		}
	}
	for _, c := range []string{"operator", "scanner"} {
		if got := str(t, p, c, "pulledRepoDigest"); !strings.HasSuffix(got, "@"+digest(env["KONSTAPEL_TRIVY_"+map[string]string{"operator": "OPERATOR_IMAGE", "scanner": "IMAGE"}[c]])) {
			t.Errorf("%s node pulled %s", c, got)
		}
	}
	str(t, p, "vulnerabilityDatabase", "manifestDigestAtCapture")
	if args := p["cluster"].(object)["etcdArgs"].([]any); len(args) != 1 || args[0] != "--max-request-bytes=524288" {
		t.Errorf("etcd arguments %v: the oversized scenario depends on the recorded limit", args)
	}
	for name, s := range loadScenarios(t) {
		if s.Image != env["KONSTAPEL_TRIVY_FIXTURE_UNFIXED_IMAGE"] && name != "unpullable" {
			t.Errorf("%s scanned %s, not the pinned image", name, s.Image)
		}
		for _, r := range loadReportsOf(t, name) {
			if got := str(t, r, "report", "artifact", "digest"); got != digest(env["KONSTAPEL_TRIVY_FIXTURE_UNFIXED_IMAGE"]) {
				t.Errorf("%s: report scanned %s", name, got)
			}
			if got := str(t, r, "report", "scanner", "version"); got != tag(env["KONSTAPEL_TRIVY_IMAGE"]) {
				t.Errorf("%s: scanner version %s", name, got)
			}
		}
	}
}

func loadReportsOf(t *testing.T, name string) []object {
	if r := scenarioReport(t, name); r != nil {
		return []object{r}
	}
	return nil
}

// scanTimeEvidence is the most favorable evidence a collector could hold: the
// retained scenario configuration, as if proven to be the scan-time one.
func scanTimeEvidence(s scenarioRecord, report object) scanEvidence {
	return scanEvidence{report: report, scannerConfig: s.ScannerConfig, configAtScanTime: true}
}

// TestUnfixedFindingsAreReported: under the chart-default configuration the report
// lists unfixed findings (empty fixedVersion), including Critical and High ones, and
// carries no fix status beyond that empty field.
func TestUnfixedFindingsAreReported(t *testing.T) {
	baseline := scenarioReport(t, "baseline")
	if baseline == nil {
		t.Fatal("baseline scan produced no report")
	}
	findings := findingsOf(baseline)
	unfixed := keysWhere(findings, func(f finding) bool { return f.fixed == "" })
	serious := keysWhere(findings, func(f finding) bool { return f.fixed == "" && (f.severity == "CRITICAL" || f.severity == "HIGH") })
	if len(unfixed) == 0 || len(serious) == 0 {
		t.Fatalf("want unfixed and unfixed High/Critical findings, got %d and %d", len(unfixed), len(serious))
	}
	if f := findings["CVE-2023-45853 zlib1g 1:1.2.13.dfsg-1"]; f.severity != "CRITICAL" || f.fixed != "" {
		t.Errorf("zlib1g CVE-2023-45853 (Debian will_not_fix) = %+v, want an unfixed Critical finding", f)
	}
	for _, v := range baseline["report"].(object)["vulnerabilities"].([]any) {
		for key := range v.(object) {
			if strings.Contains(strings.ToLower(key), "status") {
				t.Errorf("finding carries %q: the fix status (affected, will_not_fix, fix_deferred) was expected to be dropped", key)
			}
		}
	}
}

// TestFilteringAndSuppressionRemoveFindingsSilently: each filtering or suppression
// setting removes exactly the findings it targets from the report, and nothing in
// the report (fields, labels, annotations, summary shape) says so.
func TestFilteringAndSuppressionRemoveFindingsSilently(t *testing.T) {
	baseline := scenarioReport(t, "baseline")
	all := findingsOf(baseline)
	without := func(drop func(string, finding) bool) []string {
		var out []string
		for k, f := range all {
			if !drop(k, f) {
				out = append(out, k)
			}
		}
		sort.Strings(out)
		return out
	}
	id := func(ids ...string) func(string, finding) bool {
		return func(_ string, f finding) bool { return slices.Contains(ids, f.id) }
	}
	for scenario, want := range map[string][]string{
		// Trivy filters on its own severity; the operator then reports a finding
		// whose severity Trivy took from another vendor as UNKNOWN (see
		// TestReportedSeverityLosesTrivySeverity), so UNKNOWN findings survive a
		// HIGH,CRITICAL filter while LOW and MEDIUM ones are removed.
		"severity-high-critical":    nil, // checked separately below
		"ignore-unfixed":            without(func(_ string, f finding) bool { return f.fixed == "" }),
		"configfile-ignore-unfixed": without(func(_ string, f finding) bool { return f.fixed == "" }),
		"ignorefile-yaml":           without(id("CVE-2023-45853", "CVE-2025-69720")),
		"ignore-policy":             without(func(_ string, f finding) bool { return f.severity == "CRITICAL" }),
		"vex-configfile":            without(func(k string, f finding) bool { return f.id == "CVE-2023-45853" && f.pkg == "zlib1g" }),
		// The chart's documented list form renders "- CVE-..." lines, which Trivy's
		// plain ignore-file parser does not match: nothing is suppressed.
		"ignorefile-chart-list": without(func(string, finding) bool { return false }),
	} {
		report := scenarioReport(t, scenario)
		if report == nil {
			t.Errorf("%s produced no report", scenario)
			continue
		}
		got := keysWhere(findingsOf(report), func(finding) bool { return true })
		if want != nil && !slices.Equal(got, want) {
			t.Errorf("%s: %d findings, want the %d baseline findings it does not filter", scenario, len(got), len(want))
		}
		if !slices.Equal(shape(report), shape(baseline)) {
			t.Errorf("%s: report shape differs from baseline, it may mark filtering:\n%v\n%v", scenario, shape(report), shape(baseline))
		}
	}

	filtered := findingsOf(scenarioReport(t, "severity-high-critical"))
	for k, f := range filtered {
		if f.severity == "LOW" || f.severity == "MEDIUM" {
			t.Errorf("severity-high-critical kept %s (%s)", k, f.severity)
		}
		if base, ok := all[k]; !ok || base.severity != f.severity {
			t.Errorf("severity-high-critical finding %s not in baseline with the same severity", k)
		}
	}
	for k, f := range all {
		if _, kept := filtered[k]; (f.severity == "HIGH" || f.severity == "CRITICAL") && !kept {
			t.Errorf("severity-high-critical dropped %s (%s)", k, f.severity)
		}
	}
}

// shape lists the report's keys, label/annotation keys and summary keys: the
// places a filter marker could appear.
func shape(report object) []string {
	var keys []string
	meta := report["metadata"].(object)
	for _, group := range []string{"labels", "annotations"} {
		m, _ := meta[group].(object)
		for k, v := range m {
			if group == "annotations" || !strings.HasPrefix(k, "trivy-operator.resource.") {
				keys = append(keys, group+"/"+k+"="+map[bool]string{true: "", false: v.(string)}[k == "resource-spec-hash"])
			}
		}
	}
	data := report["report"].(object)
	for k := range data {
		keys = append(keys, "report/"+k)
	}
	for k := range data["summary"].(object) {
		keys = append(keys, "summary/"+k)
	}
	sort.Strings(keys)
	return keys
}

// TestReportedSeverityLosesTrivySeverity: the operator reports
// VendorSeverity[SeveritySource] (pkg/vulnerabilityreport/io.go), so a finding Trivy
// rated from a fallback source is reported as UNKNOWN. The severity filter acts on
// Trivy's rating, which proves those UNKNOWN findings were rated High or Critical.
func TestReportedSeverityLosesTrivySeverity(t *testing.T) {
	filtered := findingsOf(scenarioReport(t, "severity-high-critical"))
	unknown := keysWhere(filtered, func(f finding) bool { return f.severity == "UNKNOWN" })
	if len(unknown) == 0 {
		t.Fatal("expected UNKNOWN findings that survived a HIGH,CRITICAL filter")
	}
	// Under the default High threshold these are unresolved, never clean.
	s := loadScenarios(t)["baseline"]
	got := evaluateExposure(scanTimeEvidence(s, scenarioReport(t, "baseline")), "CRITICAL")
	if !slices.Contains(got.reasons, reasonSeverityUnknown) {
		t.Errorf("baseline UNKNOWN findings not stated as unresolved: %v", got.reasons)
	}
}

// requiredReasons is the stated reason each captured scenario must produce, even
// under the most favorable assumption that its configuration is proven to be the
// scan-time one.
var requiredReasons = map[string][]string{
	"severity-high-critical":    {reasonSeverityFiltered},
	"ignore-unfixed":            {reasonUnfixedFiltered},
	"configfile-ignore-unfixed": {reasonOpaqueConfigFile},
	"ignorefile-yaml":           {reasonSuppression},
	"ignorefile-chart-list":     {reasonSuppression}, // ineffective here, but unverifiable in general
	"ignore-policy":             {reasonSuppression},
	"vex-configfile":            {reasonSuppression, reasonOpaqueConfigFile},
	"oversized":                 {reasonReportMissing},
	"unpullable":                {reasonReportMissing},
	"scanner-timeout":           {reasonReportMissing},
	"oom":                       {reasonReportMissing},
	"job-timeout":               {reasonReportMissing},
	"db-unavailable":            {reasonReportMissing},
	"ttl-expiry-db-unavailable": {reasonReportMissing},
}

// TestIncompleteOutputNeverEstablishesCleanExposure is the task 1.4 rule over the
// real evidence: filtered, suppressed, truncated and failed scans stay incomplete
// (or fail on a known violation) with a stated reason at every threshold, under
// every assumption about how much of the configuration is known.
func TestIncompleteOutputNeverEstablishesCleanExposure(t *testing.T) {
	scenarios := loadScenarios(t)
	for name := range requiredReasons {
		if _, ok := scenarios[name]; !ok {
			t.Errorf("scenario %s was not captured", name)
		}
	}
	for name, s := range scenarios {
		report := scenarioReport(t, name)
		for _, minimum := range severities[1:] {
			for _, e := range []scanEvidence{
				{report: report}, // configuration unknown
				{report: report, scannerConfig: s.ScannerConfig}, // configuration known, not proven at scan time
				scanTimeEvidence(s, report),                      // most favorable
			} {
				got := evaluateExposure(e, minimum)
				if got.outcome == "pass" {
					t.Errorf("%s at %s: incomplete evidence passed: %+v", name, minimum, got)
				}
				if len(got.reasons) == 0 {
					t.Errorf("%s at %s: outcome %s without a stated reason", name, minimum, got.outcome)
				}
				for _, want := range requiredReasons[name] {
					if e.scannerConfig != nil || want == reasonReportMissing {
						if !slices.Contains(got.reasons, want) {
							t.Errorf("%s at %s: reasons %v lack %s", name, minimum, got.reasons, want)
						}
					}
				}
				if e.scannerConfig == nil && report != nil && !slices.Contains(got.reasons, reasonConfigUnknown) {
					t.Errorf("%s: unknown configuration not stated: %v", name, got.reasons)
				}
			}
		}
	}

	// The decisive cases: a filtered report that, read alone, has no finding at
	// the threshold. Without the rule these would be reported clean.
	for _, c := range []struct{ scenario, minimum string }{
		{"ignore-policy", "CRITICAL"}, // all six Critical findings suppressed by policy
		{"ignorefile-yaml", "CRITICAL"},
	} {
		report := scenarioReport(t, c.scenario)
		if n := len(keysWhere(findingsOf(report), func(f finding) bool {
			return slices.Index(severities, f.severity) >= slices.Index(severities, c.minimum)
		})); c.scenario == "ignore-policy" && n != 0 {
			t.Errorf("%s still lists %d findings at %s; the case no longer proves anything", c.scenario, n, c.minimum)
		}
		got := evaluateExposure(scanTimeEvidence(loadScenarios(t)[c.scenario], report), c.minimum)
		if got.outcome == "pass" || !slices.Contains(got.reasons, reasonSuppression) {
			t.Errorf("%s at %s: %+v", c.scenario, c.minimum, got)
		}
	}
}

// TestTruncationIsNeverClean: no retained report is truncated (summary equals the
// listed findings, the operator has no finding cap), an oversized report is not
// stored at all, and a list shorter than its summary or a limit-bounded collection
// is a stated incompleteness.
func TestTruncationIsNeverClean(t *testing.T) {
	scenarios := loadScenarios(t)
	for name := range scenarios {
		if report := scenarioReport(t, name); report != nil {
			if got := evaluateExposure(scanTimeEvidence(scenarios[name], report), "CRITICAL"); slices.Contains(got.reasons, reasonFindingsTruncated) {
				t.Errorf("%s: retained report is internally truncated", name)
			}
		}
	}
	baseline := scenarioReport(t, "baseline")
	truncated := object{"metadata": baseline["metadata"], "report": object{}}
	for k, v := range baseline["report"].(object) {
		truncated["report"].(object)[k] = v
	}
	list := baseline["report"].(object)["vulnerabilities"].([]any)
	var kept []any
	for _, v := range list {
		if v.(object)["severity"] != "CRITICAL" {
			kept = append(kept, v)
		}
	}
	truncated["report"].(object)["vulnerabilities"] = kept
	got := evaluateExposure(scanTimeEvidence(scenarios["baseline"], truncated), "CRITICAL")
	if got.outcome == "pass" || !slices.Contains(got.reasons, reasonFindingsTruncated) {
		t.Errorf("findings dropped below the summary: %+v", got)
	}
	got = evaluateExposure(scanEvidence{report: baseline, scannerConfig: scenarios["baseline"].ScannerConfig, configAtScanTime: true, collectionTruncated: true}, "CRITICAL")
	if !slices.Contains(got.reasons, reasonCollectionTruncated) {
		t.Errorf("limit-bounded collection not stated: %+v", got)
	}
}

// TestDatabaseProvenanceIsUnknown: no captured report states a database version or
// update time, so it is recorded unknown, never derived from scan or report times,
// and blocks clean exposure where a binding requires it.
func TestDatabaseProvenanceIsUnknown(t *testing.T) {
	dbKey := regexp.MustCompile(`(?i)(^|[^a-z])(db|database)|nextupdate|downloadedat|updatedat`)
	var walk func(path string, v any, found *[]string)
	walk = func(path string, v any, found *[]string) {
		switch x := v.(type) {
		case object:
			for k, child := range x {
				if dbKey.MatchString(k) {
					*found = append(*found, path+"/"+k)
				}
				walk(path+"/"+k, child, found)
			}
		case []any:
			for _, child := range x {
				walk(path+"[]", child, found)
			}
		}
	}
	scenarios := loadScenarios(t)
	for name, s := range scenarios {
		report := scenarioReport(t, name)
		if report == nil {
			continue
		}
		var found []string
		walk("", report, &found)
		if len(found) != 0 {
			t.Errorf("%s: report has database-like fields %v: recheck database provenance", name, found)
		}
		if databaseProvenance(report) != nil {
			t.Errorf("%s: database provenance invented", name)
		}
		e := scanTimeEvidence(s, report)
		if slices.Contains(evaluateExposure(e, "CRITICAL").reasons, reasonDatabaseUnknown) {
			t.Errorf("%s: unknown database provenance alone blocks evidence the design keeps usable", name)
		}
		e.requireDatabaseProvenance = true
		if !slices.Contains(evaluateExposure(e, "CRITICAL").reasons, reasonDatabaseUnknown) {
			t.Errorf("%s: required database provenance not enforced", name)
		}
	}
}

// TestFailedScansLeaveNoReport: every failure mode the operator was driven into
// ends with no VulnerabilityReport and no marker on the workload; the cause exists
// only on the short-lived scan Job/Pod (deleted once processed) and in operator
// logs. An existing report is untouched by failures, and once it expires during a
// failure nothing replaces it: a failed scan is indistinguishable from an
// unscanned image to a reader of reports.
func TestFailedScansLeaveNoReport(t *testing.T) {
	scenarios := loadScenarios(t)
	terminated := func(s scenarioRecord, field string) []object {
		var out []object
		for _, a := range s.ScanAttempts {
			list, _ := a[field].([]any)
			for _, c := range list {
				if term, ok := c.(object)["state"].(object)["terminated"].(object); ok {
					out = append(out, term)
				}
			}
		}
		return out
	}
	hasTermination := func(s scenarioRecord, field string, exit float64, reason, message string) bool {
		for _, term := range terminated(s, field) {
			msg, _ := term["message"].(string)
			if term["exitCode"] == exit && (reason == "" || term["reason"] == reason) && strings.Contains(msg, message) {
				return true
			}
		}
		return false
	}
	for name, check := range map[string]func(scenarioRecord) bool{
		// The scan container exits 1 and its stderr becomes the termination message.
		"unpullable": func(s scenarioRecord) bool { return hasTermination(s, "containers", 1, "Error", "MANIFEST_UNKNOWN") },
		"scanner-timeout": func(s scenarioRecord) bool {
			return hasTermination(s, "containers", 1, "Error", "context deadline exceeded")
		},
		// The database download runs in the init container.
		"oom": func(s scenarioRecord) bool { return hasTermination(s, "initContainers", 137, "OOMKilled", "") },
		"db-unavailable": func(s scenarioRecord) bool {
			return hasTermination(s, "initContainers", 1, "Error", "failed to download vulnerability DB")
		},
		"ttl-expiry-db-unavailable": func(s scenarioRecord) bool {
			return hasTermination(s, "initContainers", 1, "Error", "failed to download vulnerability DB")
		},
		// The Job deadline deletes the Pod before any container terminates.
		"job-timeout": func(s scenarioRecord) bool {
			for _, a := range s.ScanAttempts {
				if a["kind"] == "Job" && a["activeDeadlineSeconds"] == float64(20) {
					return len(terminated(s, "containers")) == 0
				}
			}
			return false
		},
		// The scan succeeds; storing the report is what fails.
		"oversized": func(s scenarioRecord) bool { return hasTermination(s, "containers", 0, "Completed", "") },
	} {
		s, ok := scenarios[name]
		if !ok {
			t.Errorf("scenario %s was not captured", name)
			continue
		}
		if len(s.ReportNames) != 0 || scenarioReport(t, name) != nil {
			t.Errorf("%s: a failed scan left reports %v", name, s.ReportNames)
		}
		if s.ScanJobs == 0 {
			t.Errorf("%s: no scan attempt was observed", name)
		}
		if !check(s) {
			t.Errorf("%s: the expected failure signal is not in the retained scan attempts", name)
		}
	}

	var logs []object
	readJSON(t, scannerDir+"operator-log.json", &logs)
	tooLarge := false
	for _, entry := range logs {
		if e, _ := entry["error"].(string); strings.Contains(e, "request is too large") {
			tooLarge = true
		}
	}
	if !tooLarge {
		t.Error("operator log does not retain the oversized report's store rejection")
	}

	var events []object
	readJSON(t, scannerDir+"events.json", &events)
	for _, e := range events {
		if e["namespace"] == "scanner-behavior" && regexp.MustCompile(`(?i)vulnerab|trivy|scan job|scan-vulnerabilityreport`).MatchString(e["message"].(string)) {
			t.Errorf("workload event mentions the scan: %v", e)
		}
	}

	var continuity object
	readJSON(t, scannerDir+"baseline-report-continuity.json", &continuity)
	before, after := continuity["beforeFailureScenarios"].([]any), continuity["afterFailureScenarios"].([]any)
	if len(before) != 1 || len(after) != 1 || before[0].(object)["uid"] != after[0].(object)["uid"] ||
		before[0].(object)["updateTimestamp"] != after[0].(object)["updateTimestamp"] {
		t.Errorf("baseline report changed during the failure scenarios: %v -> %v", before, after)
	}
	if expired := continuity["afterTTLExpiry"].([]any); len(expired) != 0 {
		t.Errorf("an expired report was replaced while the database was unavailable: %v", expired)
	}
}

// TestScannerBehaviorCountsMatchDesign pins the counts design.md "Scanner behavior
// evidence (1.4)" quotes; a recapture against a newer database updates both.
func TestScannerBehaviorCountsMatchDesign(t *testing.T) {
	count := func(name string, keep func(finding) bool) int {
		return len(keysWhere(findingsOf(scenarioReport(t, name)), keep))
	}
	every := func(finding) bool { return true }
	sev := func(s string) func(finding) bool { return func(f finding) bool { return f.severity == s } }
	for _, c := range []struct {
		name string
		got  int
		want int
	}{
		{"baseline findings", count("baseline", every), 393},
		{"baseline unfixed", count("baseline", func(f finding) bool { return f.fixed == "" }), 204},
		{"baseline UNKNOWN", count("baseline", sev("UNKNOWN")), 236},
		{"filtered CRITICAL", count("severity-high-critical", sev("CRITICAL")), 6},
		{"filtered HIGH", count("severity-high-critical", sev("HIGH")), 28},
		{"filtered UNKNOWN", count("severity-high-critical", sev("UNKNOWN")), 33},
		{"ignore-unfixed findings", count("ignore-unfixed", every), 189},
		{"ignore-policy CRITICAL", count("ignore-policy", sev("CRITICAL")), 0},
		{"vex findings", count("vex-configfile", every), 392},
		{"chart list findings", count("ignorefile-chart-list", every), 393},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, design.md says %d", c.name, c.got, c.want)
		}
	}
}
