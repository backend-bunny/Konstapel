package trivy_test

// Task 1.4 rule tests: which Trivy Operator scanner settings Konstapel supports,
// and the rule that incomplete scanner output can never establish clean
// vulnerability exposure. They run against the retained real evidence under
// testdata/trivy-operator/scanner-behavior (scripts/capture-trivy-scanner-behavior.sh)
// and the task 1.1 fixtures; they never touch a cluster.
//
// There is no production Trivy collector or evaluator yet (tasks 3.2 and 4.1). The
// oracle below states the required rule in executable form. When trivy.Collect and
// trivy.Evaluate exist they must produce the same incomplete/unknown reasons for
// these fixtures; replace the oracle with calls to them rather than weakening a case.

import (
	"slices"
	"sort"
	"strings"
	"testing"
)

// Reasons the exposure check stays incomplete or unknown. Each is a stated reason,
// never a silent pass.
const (
	reasonConfigUnknown       = "ScannerConfigurationUnknown"       // no verified scan-time configuration
	reasonConfigNotAtScanTime = "ScannerConfigurationNotAtScanTime" // configuration may have changed after the scan
	reasonSeverityFiltered    = "SeverityFiltered"                  // trivy.severity omits a severity
	reasonUnfixedFiltered     = "UnfixedFindingsFiltered"           // trivy.ignoreUnfixed
	reasonSuppression         = "SuppressionConfigured"             // ignore file or ignore policy
	reasonOpaqueConfigFile    = "OpaqueScannerConfigFile"           // trivy.configFile (VEX, ignore-unfixed, ...)
	reasonPackageScope        = "PackageScopeFiltered"              // vulnType, skipFiles, skipDirs
	reasonReducedDetection    = "ReducedDetection"                  // offline scan, skipped Java DB, SBOM sources
	reasonUnsupportedMode     = "UnsupportedScanMode"               // not Standalone image scanning
	reasonUnrecognized        = "UnrecognizedScannerSetting"        // a key this support matrix does not know
	reasonReportMissing       = "ReportMissing"                     // no report: failed, oversized, pending or expired
	reasonFindingsTruncated   = "FindingsTruncated"                 // summary disagrees with listed findings
	reasonCollectionTruncated = "CollectionTruncated"               // host collection limits reached
	reasonOSNotDetected       = "OperatingSystemNotDetected"        // empty os.family (task 1.1 busybox)
	reasonOSEndOfSupport      = "OperatingSystemEndOfSupport"       // os.eosl: advisories no longer published
	reasonDatabaseUnknown     = "DatabaseProvenanceUnknown"         // only when a binding requires it
	reasonSeverityUnknown     = "UnknownSeverity"                   // UNKNOWN findings cannot be classified
)

var severities = []string{"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

// Scanner ConfigMap (trivy-operator-trivy-config) keys of operator 0.36.1 that do
// not change which findings a report contains. Everything else is checked below
// or rejected as unrecognized, so a new upstream filtering setting cannot pass by
// default.
var neutralScannerKeys = map[string]bool{
	"trivy.additionalVulnerabilityReportFields": true, // adds fields; report size, see the oversized scenario
	"trivy.dbRepository":                        true, "trivy.dbRepositoryInsecure": true, "trivy.javaDbRepository": true,
	"trivy.filesystemScanCacheDir": true, "trivy.imageScanCacheDir": true,
	"trivy.imagePullPolicy": true, "trivy.imagePullSecret": true, "trivy.repository": true, "trivy.tag": true,
	"trivy.includeDevDeps": true, // only widens language-package scope
	"trivy.slow":           true, "trivy.timeout": true, "trivy.debug": true,
	"trivy.httpProxy": true, "trivy.httpsProxy": true, "trivy.noProxy": true, "trivy.sslCertDir": true,
	"trivy.resources.requests.cpu": true, "trivy.resources.requests.memory": true,
	"trivy.resources.limits.cpu": true, "trivy.resources.limits.memory": true,
	"trivy.resources.requests.ephemeral-storage": true, "trivy.resources.limits.ephemeral-storage": true,
	// Config-audit settings share the ConfigMap but do not reach vulnerability scans.
	"trivy.supportedConfigAuditKinds": true, "trivy.useBuiltinRegoPolicies": true, "trivy.useEmbeddedRegoPolicies": true,
}

var neutralScannerPrefixes = []string{"trivy.insecureRegistry.", "trivy.nonSslRegistry.", "trivy.registry.mirror."}

// scannerConfigReasons returns why a scanner configuration cannot support clean
// exposure. The supported configuration is the chart default for vulnerability
// scanning: Standalone image scans reporting every severity, unfixed findings
// included, and no suppression, package-scope filter or opaque config file.
func scannerConfigReasons(data map[string]string) []string {
	if data == nil {
		return []string{reasonConfigUnknown}
	}
	reasons := map[string]bool{}
	reported := map[string]bool{}
	for _, s := range strings.Split(data["trivy.severity"], ",") {
		reported[strings.TrimSpace(s)] = true
	}
	for _, s := range severities {
		if !reported[s] {
			reasons[reasonSeverityFiltered] = true
		}
	}
	for key, value := range data {
		switch {
		case key == "trivy.severity":
		case key == "trivy.ignoreUnfixed":
			if value != "false" {
				reasons[reasonUnfixedFiltered] = true
			}
		case key == "trivy.ignoreFile" || strings.HasPrefix(key, "trivy.ignorePolicy"):
			reasons[reasonSuppression] = true
		case key == "trivy.ignoreFileName":
			// Only names the mounted ignore file; trivy.ignoreFile decides whether one exists.
		case key == "trivy.configFile":
			reasons[reasonOpaqueConfigFile] = true
		case key == "trivy.vulnType" || key == "trivy.skipFiles" || key == "trivy.skipDirs":
			if strings.TrimSpace(value) != "" {
				reasons[reasonPackageScope] = true
			}
		case key == "trivy.offlineScan":
			reasons[reasonReducedDetection] = true // the operator enables it on presence
		case key == "trivy.skipJavaDBUpdate":
			if value != "false" {
				reasons[reasonReducedDetection] = true
			}
		case key == "trivy.sbomSources":
			if strings.TrimSpace(value) != "" {
				reasons[reasonReducedDetection] = true
			}
		case key == "trivy.mode":
			if value != "Standalone" {
				reasons[reasonUnsupportedMode] = true // ClientServer has no retained evidence
			}
		case key == "trivy.command":
			if value != "image" {
				reasons[reasonUnsupportedMode] = true
			}
		case neutralScannerKeys[key] || slices.ContainsFunc(neutralScannerPrefixes, func(p string) bool { return strings.HasPrefix(key, p) }):
		default:
			reasons[reasonUnrecognized] = true
		}
	}
	if data["trivy.command"] == "" || data["trivy.mode"] == "" {
		reasons[reasonUnsupportedMode] = true
	}
	return sortedKeys(reasons)
}

// scanEvidence is what a collector could know about one expected image.
type scanEvidence struct {
	report object // nil when no report exists
	// scannerConfig is the operator scanner configuration, nil when unknown. The
	// VulnerabilityReport records none of it (see TestFilteredReportsCarryNoFilterMarker).
	scannerConfig map[string]string
	// configAtScanTime is true only if the configuration is proven to be the one the
	// scan ran with. No signal of operator 0.36.1 proves this (no config hash on
	// VulnerabilityReports, no rescan on configuration change).
	configAtScanTime          bool
	collectionTruncated       bool
	requireDatabaseProvenance bool
}

type exposureResult struct {
	outcome string   // "fail", "incomplete" or "pass"
	reasons []string // why the result cannot be clean; empty only for "pass"
}

// evaluateExposure is the oracle: a known violation always fails; otherwise any
// incompleteness reason keeps the result incomplete; only evidence with no reason
// and no finding at or above the threshold passes.
func evaluateExposure(e scanEvidence, minimum string) exposureResult {
	reasons := map[string]bool{}
	violation := false
	if e.report == nil {
		reasons[reasonReportMissing] = true
	} else {
		data := e.report["report"].(object)
		findings, _ := data["vulnerabilities"].([]any)
		counts := map[string]int{}
		for _, f := range findings {
			severity, _ := f.(object)["severity"].(string)
			counts[severity]++
			if severity == "UNKNOWN" || !slices.Contains(severities, severity) {
				reasons[reasonSeverityUnknown] = true
			} else if slices.Index(severities, severity) >= slices.Index(severities, minimum) {
				violation = true
			}
		}
		summary, _ := data["summary"].(object)
		for severity, key := range map[string]string{"CRITICAL": "criticalCount", "HIGH": "highCount", "MEDIUM": "mediumCount", "LOW": "lowCount", "UNKNOWN": "unknownCount"} {
			if n, ok := summary[key].(float64); !ok || int(n) != counts[severity] {
				reasons[reasonFindingsTruncated] = true
			}
		}
		osInfo, _ := data["os"].(object)
		if family, _ := osInfo["family"].(string); family == "" {
			reasons[reasonOSNotDetected] = true
		}
		if eosl, _ := osInfo["eosl"].(bool); eosl {
			reasons[reasonOSEndOfSupport] = true
		}
		for _, r := range scannerConfigReasons(e.scannerConfig) {
			reasons[r] = true
		}
		if e.scannerConfig != nil && !e.configAtScanTime {
			reasons[reasonConfigNotAtScanTime] = true
		}
		if e.requireDatabaseProvenance && databaseProvenance(e.report) == nil {
			reasons[reasonDatabaseUnknown] = true
		}
	}
	if e.collectionTruncated {
		reasons[reasonCollectionTruncated] = true
	}
	result := exposureResult{outcome: "pass", reasons: sortedKeys(reasons)}
	switch {
	case violation:
		result.outcome = "fail" // known violations stay visible alongside incompleteness
	case len(reasons) > 0:
		result.outcome = "incomplete"
	}
	return result
}

// databaseProvenance returns the vulnerability database version/update time a
// report states, or nil. Operator 0.36.1 reports state none, and a scan or report
// timestamp is never a substitute.
func databaseProvenance(report object) object {
	data, _ := report["report"].(object)
	for _, key := range []string{"database", "db", "vulnerabilityDB", "dbVersion"} {
		if value, ok := data[key].(object); ok {
			return value
		}
	}
	return nil
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func trivyConfigOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	var maps []object
	readJSON(t, dir+"configmaps.json", &maps)
	for _, m := range maps {
		if m["name"] == "trivy-operator-trivy-config" {
			data := map[string]string{}
			for k, v := range m["data"].(object) {
				data[k] = v.(string)
			}
			return data
		}
	}
	t.Fatalf("%sconfigmaps.json has no trivy-operator-trivy-config", dir)
	return nil
}

func with(base map[string]string, set map[string]string, drop ...string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range set {
		out[k] = v
	}
	for _, k := range drop {
		delete(out, k)
	}
	return out
}

// TestSupportedScannerSettings pins the support matrix of design.md "Scanner
// behavior evidence (1.4)": the chart-default scanner configuration retained by
// tasks 1.1 and 1.4 is supported, and every setting that can hide findings makes it
// unsupported with a stated reason.
func TestSupportedScannerSettings(t *testing.T) {
	for _, dir := range []string{"", "scanner-behavior/"} {
		if got := scannerConfigReasons(trivyConfigOf(t, dir)); len(got) != 0 {
			t.Errorf("retained chart-default configuration %q is not supported: %v", dir, got)
		}
	}
	base := trivyConfigOf(t, "")
	for name, c := range map[string]struct {
		config map[string]string
		want   string
	}{
		"unknown configuration":        {nil, reasonConfigUnknown},
		"severity subset":              {with(base, map[string]string{"trivy.severity": "HIGH,CRITICAL"}), reasonSeverityFiltered},
		"threshold-covering subset":    {with(base, map[string]string{"trivy.severity": "UNKNOWN,HIGH,CRITICAL"}), reasonSeverityFiltered},
		"severity unset":               {with(base, nil, "trivy.severity"), reasonSeverityFiltered},
		"ignoreUnfixed":                {with(base, map[string]string{"trivy.ignoreUnfixed": "true"}), reasonUnfixedFiltered},
		"ignoreUnfixed present, other": {with(base, map[string]string{"trivy.ignoreUnfixed": "1"}), reasonUnfixedFiltered},
		"ignore file":                  {with(base, map[string]string{"trivy.ignoreFile": "CVE-2023-45853\n"}), reasonSuppression},
		"ignore policy":                {with(base, map[string]string{"trivy.ignorePolicy": "package trivy\n"}), reasonSuppression},
		"namespace ignore policy":      {with(base, map[string]string{"trivy.ignorePolicy.team-a": "package trivy\n"}), reasonSuppression},
		"config file":                  {with(base, map[string]string{"trivy.configFile": "vulnerability:\n  vex: [repo]\n"}), reasonOpaqueConfigFile},
		"vulnType":                     {with(base, map[string]string{"trivy.vulnType": "os"}), reasonPackageScope},
		"skipDirs":                     {with(base, map[string]string{"trivy.skipDirs": "/usr/lib"}), reasonPackageScope},
		"skipFiles":                    {with(base, map[string]string{"trivy.skipFiles": "/app/go.sum"}), reasonPackageScope},
		"offlineScan":                  {with(base, map[string]string{"trivy.offlineScan": "false"}), reasonReducedDetection},
		"skipJavaDBUpdate":             {with(base, map[string]string{"trivy.skipJavaDBUpdate": "true"}), reasonReducedDetection},
		"sbomSources":                  {with(base, map[string]string{"trivy.sbomSources": "oci"}), reasonReducedDetection},
		"ClientServer":                 {with(base, map[string]string{"trivy.mode": "ClientServer", "trivy.serverURL": "http://trivy:4954"}), reasonUnsupportedMode},
		"filesystem command":           {with(base, map[string]string{"trivy.command": "filesystem"}), reasonUnsupportedMode},
		"future setting":               {with(base, map[string]string{"trivy.ignoreStatus": "affected"}), reasonUnrecognized},
	} {
		if got := scannerConfigReasons(c.config); !slices.Contains(got, c.want) {
			t.Errorf("%s: reasons %v, want %s", name, got, c.want)
		}
	}
	// Settings that only change transport, resources or report fields stay supported.
	neutral := with(base, map[string]string{"trivy.ignoreUnfixed": "false", "trivy.timeout": "10m0s", "trivy.httpsProxy": "http://proxy:3128",
		"trivy.registry.mirror.index.docker.io": "mirror.example", "trivy.additionalVulnerabilityReportFields": "Description,CVSS", "trivy.vulnType": ""})
	if got := scannerConfigReasons(neutral); len(got) != 0 {
		t.Errorf("neutral settings rejected: %v", got)
	}
}

// TestRetainedRolloutReportsCannotBeCleanWithoutScanTimeConfiguration applies the
// rule to the task 1.1 reports: even the chart-default configuration cannot
// establish clean exposure unless it is proven to be the scan-time configuration,
// a no-OS report is never clean, and known violations always fail.
func TestRetainedRolloutReportsCannotBeCleanWithoutScanTimeConfiguration(t *testing.T) {
	config := trivyConfigOf(t, "")
	var items reports
	items.load(t, "vulnerabilityreports.json")
	for _, report := range items {
		name := str(t, report, "metadata", "name")
		for _, e := range []scanEvidence{
			{report: report},
			{report: report, scannerConfig: config},
			{report: report, scannerConfig: config, configAtScanTime: true},
		} {
			got := evaluateExposure(e, "CRITICAL")
			if got.outcome == "pass" {
				t.Errorf("%s: %+v passed", name, got)
			}
			if !e.configAtScanTime && !slices.Contains(got.reasons, reasonConfigUnknown) && !slices.Contains(got.reasons, reasonConfigNotAtScanTime) {
				t.Errorf("%s: unverified configuration not stated: %v", name, got.reasons)
			}
		}
		family, _ := report["report"].(object)["os"].(object)["family"].(string)
		got := evaluateExposure(scanEvidence{report: report, scannerConfig: config, configAtScanTime: true}, "CRITICAL")
		switch {
		case family == "":
			if got.outcome != "incomplete" || !slices.Contains(got.reasons, reasonOSNotDetected) {
				t.Errorf("%s: no-OS report must stay incomplete, got %+v", name, got)
			}
		default:
			if got.outcome != "fail" {
				t.Errorf("%s: report with Critical findings must fail, got %+v", name, got)
			}
			if eosl, _ := report["report"].(object)["os"].(object)["eosl"].(bool); eosl && !slices.Contains(got.reasons, reasonOSEndOfSupport) {
				t.Errorf("%s: end-of-support OS not stated: %v", name, got.reasons)
			}
		}
	}
}

// reportedScanEvidence is the coverage side of the separation the owner decided
// on 2026-12-11: a report establishes that the image has reported scan evidence
// (subject to the 1.2 attribution and 1.3 freshness rules, stated elsewhere), but
// nothing about whether its findings are complete. Scanner configuration and its
// provenance are therefore no coverage input: a filtered report is still reported
// scan evidence, and its filtering stays an exposure limitation.
func reportedScanEvidence(e scanEvidence) (bool, []string) {
	if e.report == nil {
		return false, []string{reasonReportMissing}
	}
	return true, nil
}

// disallowedFindings counts the findings of known severity at or above the
// threshold. An UNKNOWN severity is never counted (it is unresolved, not a pass).
func disallowedFindings(report object, minimum string) int {
	n := 0
	list, _ := report["report"].(object)["vulnerabilities"].([]any)
	for _, v := range list {
		severity, _ := v.(object)["severity"].(string)
		if i := slices.Index(severities, severity); i > 0 && i >= slices.Index(severities, minimum) {
			n++
		}
	}
	return n
}

// unprovenConfigurations are every state of scanner-configuration knowledge short
// of proof that it was the scan-time configuration. Since owner decision
// 2026-12-11 (design "Scan attribution investigation") no available signal of the
// pinned operator gives that proof, so these are all a collector can hold.
func unprovenConfigurations(base map[string]string) map[string]map[string]string {
	return map[string]map[string]string{
		"unknown":                 nil,
		"chart default, unproven": base,
		"severity filtered":       with(base, map[string]string{"trivy.severity": "HIGH,CRITICAL"}),
		"suppression":             with(base, map[string]string{"trivy.ignoreFile": "CVE-2022-37434\n"}),
		"opaque config file":      with(base, map[string]string{"trivy.configFile": "vulnerability:\n  vex: [/vex.json]\n"}),
		"unrecognized":            with(base, map[string]string{"trivy.futureFilter": "on"}),
	}
}

// TestObservedDisallowedFindingFailsWithoutProvenance encodes the owner's rule of
// 2026-12-11: an observed finding at or above the threshold establishes failure
// even though filtering provenance is unverified (filtering only removes findings,
// it never invents one), while the absence of such findings stays incomplete and
// never passes. Applied to every retained 1.1 and 1.4 report at every threshold
// and under every unproven configuration state.
func TestObservedDisallowedFindingFailsWithoutProvenance(t *testing.T) {
	base := trivyConfigOf(t, "")
	var all []object
	var items reports
	items.load(t, "vulnerabilityreports.json")
	all = append(all, items...)
	for name := range loadScenarios(t) {
		if r := scenarioReport(t, name); r != nil {
			all = append(all, r)
		}
	}
	failures, incompletes := 0, 0
	for _, report := range all {
		name := str(t, report, "metadata", "name")
		for _, minimum := range severities[1:] {
			for state, config := range unprovenConfigurations(base) {
				e := scanEvidence{report: report, scannerConfig: config}
				got := evaluateExposure(e, minimum)
				switch disallowed := disallowedFindings(report, minimum); {
				case disallowed > 0 && got.outcome != "fail":
					t.Errorf("%s at %s (%s): %d disallowed findings observed but outcome %s", name, minimum, state, disallowed, got.outcome)
				case disallowed == 0 && got.outcome != "incomplete":
					t.Errorf("%s at %s (%s): no disallowed finding, unproven provenance, outcome %s (want incomplete)", name, minimum, state, got.outcome)
				case disallowed > 0:
					failures++
				default:
					incompletes++
				}
				if !slices.Contains(got.reasons, reasonConfigUnknown) && !slices.Contains(got.reasons, reasonConfigNotAtScanTime) {
					t.Errorf("%s at %s (%s): unverified filtering provenance not stated: %v", name, minimum, state, got.reasons)
				}
				// Coverage and exposure stay separate: the report is reported scan
				// evidence whatever its filtering provenance.
				if reported, reasons := reportedScanEvidence(e); !reported || len(reasons) != 0 {
					t.Errorf("%s (%s): filtering provenance leaked into coverage: %v", name, state, reasons)
				}
			}
		}
	}
	if failures == 0 || incompletes == 0 {
		t.Fatalf("fixtures no longer exercise both sides of the rule: %d failures, %d incomplete", failures, incompletes)
	}
	if reported, reasons := reportedScanEvidence(scanEvidence{}); reported || !slices.Contains(reasons, reasonReportMissing) {
		t.Errorf("a missing report counted as scan evidence: %v", reasons)
	}
}
