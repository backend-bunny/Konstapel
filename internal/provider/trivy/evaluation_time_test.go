package trivy_test

// These tests encode the evaluation-time rule of task 1.3 against the real
// evidence in testdata/trivy-operator/evaluation-time (captured by
// `scripts/capture-trivy-fixtures.sh KUBECONFIG WORKDIR evaluation-time`).
// assessFreshness is a test-only statement of the rule the adapter (tasks 3.x and
// 4.x) must implement. Freshness comes only from report.updateTimestamp, the
// operator's processing time: a report older than the maximum age by it is stale,
// and a younger one is fresh only when the operator configuration bounds the
// scan-job window (job timeout plus job TTL), excludes SBOM reuse and is proven to
// be the scan-time configuration, which operator 0.36.1 cannot prove (consistent
// with the task 1.4 scanner-configuration rule). Object creation, field-manager and
// collection times never count, and nothing that rewrites, copies or re-collects a
// report can move its evaluation time forward.

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const evaluationDir = fixtureDir + "/evaluation-time"

type managedField struct {
	Manager, Operation, Time string
	Fields                   []string
}

type evalReport struct {
	Metadata struct {
		Name, Namespace, UID, ResourceVersion, CreationTimestamp string
		Labels, Annotations                                      map[string]string
		OwnerReferences                                          []ownerRef
		ManagedFields                                            []managedField
	}
	Report struct {
		UpdateTimestamp string
		Scanner         struct{ Name, Vendor, Version string }
		Artifact        struct{ Repository, Tag, Digest string }
		Summary         map[string]int
		Findings        []string
	}
}

func (r evalReport) subject() string {
	l := r.Metadata.Labels
	return r.Metadata.Namespace + "/" + l["trivy-operator.resource.kind"] + "/" + l["trivy-operator.resource.name"] + "/" + l["trivy-operator.container.name"]
}

type evalPhase struct {
	Name, At string
	Reports  []evalReport
}

type scanJob struct {
	Name, UID, CreationTimestamp, StartTime, CompletionTime string
	FirstObservedAt, LastObservedAt                         string
	Labels                                                  map[string]string
	DatabaseRepository                                      string
	TTLSecondsAfterFinished, ActiveDeadlineSeconds          *int
	Scans                                                   []struct {
		Name          string
		Command, Args []string
	}
}

func (j scanJob) subject() string {
	return j.Labels["trivy-operator.resource.namespace"] + "/" + j.Labels["trivy-operator.resource.kind"] + "/" + j.Labels["trivy-operator.resource.name"]
}

type registryRequest struct {
	Time, Method, URI, Agent string
	Status                   int
}

type evalProvenance struct {
	Schema         string
	Configurations map[string]struct {
		OperatorSettings map[string]string
	}
	ScannerSettings map[string]string
	Scenario        struct {
		ScannerReportTTL string
		Images           map[string]string
		Database         struct {
			A, B struct {
				ManifestDigest, LayerDigest string
				Metadata                    map[string]any
			}
		}
	}
	Timeline map[string]string
}

func readEval(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(evaluationDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func evalPhases(t *testing.T, scenario string) map[string]evalPhase {
	t.Helper()
	var s struct {
		Scenario string
		Phases   []evalPhase
	}
	readEval(t, scenario+".json", &s)
	phases := map[string]evalPhase{}
	for _, p := range s.Phases {
		phases[p.Name] = p
	}
	return phases
}

func evalProv(t *testing.T) evalProvenance {
	t.Helper()
	var p evalProvenance
	readEval(t, "provenance.json", &p)
	return p
}

func ts(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("timestamp %q: %v", s, err)
	}
	return v
}

// workload names a report's workload: namespace/kind/name, with a ReplicaSet named
// after its Deployment (the pod-template-hash suffix removed).
func (r evalReport) workload() string {
	l := r.Metadata.Labels
	kind, name := l["trivy-operator.resource.kind"], l["trivy-operator.resource.name"]
	if i := strings.LastIndex(name, "-"); kind == "ReplicaSet" && i > 0 {
		name = name[:i]
	}
	return r.Metadata.Namespace + "/" + kind + "/" + name
}

// only returns the single report of a workload in a phase.
func only(t *testing.T, p evalPhase, workload string) evalReport {
	t.Helper()
	var match []evalReport
	for _, r := range p.Reports {
		if r.workload() == workload {
			match = append(match, r)
		}
	}
	if len(match) != 1 {
		t.Fatalf("phase %s: want one report for %s, got %d", p.Name, workload, len(match))
	}
	return match[0]
}

// ---- The rule ----

// operatorConfig is what the adapter must establish about the producing operator,
// from its read-only configuration, before any report time can be trusted.
type operatorConfig struct {
	Mode             string        // trivy.mode
	ScanJobTimeout   time.Duration // OPERATOR_SCAN_JOB_TIMEOUT: the job's activeDeadlineSeconds
	ScanJobTTL       time.Duration // OPERATOR_SCAN_JOB_TTL: 0 means unset
	ClusterSbomCache bool          // OPERATOR_CLUSTER_SBOM_CACHE_ENABLED
	OperatorManager  string        // field manager of the operator's report writes
	// AtScanTime is true only if these settings are proven to be the ones the scan
	// ran with. Nothing in operator 0.36.1 proves it; the capture does, because it
	// changed them only between phases.
	AtScanTime bool
}

const (
	freshStatus   = "Fresh"
	staleStatus   = "Stale"
	unknownStatus = "Unknown"

	reasonFresh               = "WithinMaxEvidenceAge"
	reasonStale               = "OlderThanMaxEvidenceAge"
	reasonMissing             = "EvaluationTimeMissing"
	reasonInvalid             = "EvaluationTimeInvalid"
	reasonFuture              = "EvaluationTimeInFuture"
	reasonUnknownConfig       = "OperatorConfigurationUnknown"
	reasonUnboundedLag        = "ScanJobProcessingUnbounded"
	reasonSbomReuse           = "ClusterSbomCacheEnabled"
	reasonForeignReportWriter = "ReportContentNotWrittenByOperator"

	// The operator settings (trivy-operator-config) may have changed since the scan.
	reasonOperatorConfigNotAtScanTime = "OperatorConfigurationNotAtScanTime"
)

// ttlControllerSlack allows for the Kubernetes TTL-after-finished controller
// deleting a finished scan job shortly after its TTL rather than exactly at it.
const ttlControllerSlack = time.Minute

func parseOperatorConfig(settings, scanner map[string]string) (operatorConfig, string) {
	cfg := operatorConfig{Mode: scanner["trivy.mode"], OperatorManager: "trivy-operator"}
	if cfg.Mode != "Standalone" {
		return cfg, reasonUnsupportedMode
	}
	cache, err := strconv.ParseBool(settings["OPERATOR_CLUSTER_SBOM_CACHE_ENABLED"])
	if err != nil {
		return cfg, reasonUnknownConfig
	}
	cfg.ClusterSbomCache = cache
	if cfg.ScanJobTimeout, err = time.ParseDuration(settings["OPERATOR_SCAN_JOB_TIMEOUT"]); err != nil || cfg.ScanJobTimeout <= 0 {
		return cfg, reasonUnknownConfig
	}
	ttl, ok := settings["OPERATOR_SCAN_JOB_TTL"]
	if !ok {
		return cfg, reasonUnknownConfig
	}
	if ttl != "" {
		if cfg.ScanJobTTL, err = time.ParseDuration(ttl); err != nil || cfg.ScanJobTTL < 0 {
			return cfg, reasonUnknownConfig
		}
	}
	return cfg, ""
}

type freshness struct {
	Status, Reason string
	// EvaluatedNotBefore is the earliest time the scan can have run; zero unless known.
	EvaluatedNotBefore time.Time
}

// reportTime is report.updateTimestamp, read only from a body the operator wrote.
// The operator stamps it when it processes a finished scan job
// (vulnerabilityreport.BuildVulnerabilityReportData), after the scan, so the scan
// ran no later than it. Object creation, field-manager and collection times are
// never read.
func reportTime(r evalReport, cfg operatorConfig) (time.Time, string) {
	if r.Report.UpdateTimestamp == "" {
		return time.Time{}, reasonMissing
	}
	updated, err := time.Parse(time.RFC3339, r.Report.UpdateTimestamp)
	if err != nil || updated.IsZero() {
		return time.Time{}, reasonInvalid
	}
	// Defense in depth: the latest writers of the body (ties included) must all be
	// the operator. A restore, copy or edit by another client is not a scan,
	// whatever timestamp it carries.
	last := ""
	for _, f := range r.Metadata.ManagedFields {
		if slices.Contains(f.Fields, "f:report") && f.Time > last {
			last = f.Time
		}
	}
	for _, f := range r.Metadata.ManagedFields {
		if slices.Contains(f.Fields, "f:report") && f.Time == last && f.Manager != cfg.OperatorManager {
			return time.Time{}, reasonForeignReportWriter
		}
	}
	return updated, ""
}

// evaluatedNotBefore is the earliest time the scan can have run. The scan job
// downloads the database when it starts and runs for at most ScanJobTimeout; a
// finished job waits for processing only while it exists, which ScanJobTTL bounds.
// Without a job TTL the wait is unbounded (operator downtime), so the time is
// unknown. With the cluster SBOM cache a report can be built from an SBOM analysed
// for another workload at an unknown earlier time. The configuration must be the
// one the scan ran with, which operator 0.36.1 cannot prove (as for the scanner
// configuration of task 1.4).
func evaluatedNotBefore(r evalReport, cfg operatorConfig, cfgReason string) (time.Time, string) {
	updated, reason := reportTime(r, cfg)
	switch {
	case reason != "":
		return time.Time{}, reason
	case cfgReason != "":
		return time.Time{}, cfgReason
	case !cfg.AtScanTime:
		return time.Time{}, reasonOperatorConfigNotAtScanTime
	case cfg.ClusterSbomCache:
		return time.Time{}, reasonSbomReuse
	case cfg.ScanJobTTL == 0:
		return time.Time{}, reasonUnboundedLag
	}
	return updated.Add(-(cfg.ScanJobTimeout + cfg.ScanJobTTL + ttlControllerSlack)), ""
}

// assessFreshness is pure: the same report, configuration, assessment time and
// maximum age always give the same answer, so neither re-collecting nor restarting
// the assessor can renew a report. A report older than the maximum age by its own
// updateTimestamp is stale whatever the configuration; a younger one is fresh only
// under a proven bounded window.
func assessFreshness(r evalReport, cfg operatorConfig, cfgReason string, at time.Time, maxAge time.Duration) freshness {
	updated, reason := reportTime(r, cfg)
	switch {
	case reason != "":
		return freshness{Status: unknownStatus, Reason: reason}
	case updated.After(at):
		return freshness{Status: unknownStatus, Reason: reasonFuture}
	case at.Sub(updated) > maxAge:
		return freshness{Status: staleStatus, Reason: reasonStale}
	}
	notBefore, reason := evaluatedNotBefore(r, cfg, cfgReason)
	if reason != "" {
		return freshness{Status: unknownStatus, Reason: reason}
	}
	if at.Sub(notBefore) > maxAge {
		return freshness{Status: staleStatus, Reason: reasonStale, EvaluatedNotBefore: notBefore}
	}
	return freshness{Status: freshStatus, Reason: reasonFresh, EvaluatedNotBefore: notBefore}
}

// configOf is a captured operator configuration. The capture changed it only
// between phases and waited for the operator rollout, so for its own reports it is
// the scan-time configuration; a production collector has no such proof.
func configOf(t *testing.T, p evalProvenance, name string) (operatorConfig, string) {
	t.Helper()
	c, ok := p.Configurations[name]
	if !ok {
		t.Fatalf("no %s configuration", name)
	}
	cfg, reason := parseOperatorConfig(c.OperatorSettings, p.ScannerSettings)
	cfg.AtScanTime = true
	return cfg, reason
}

const defaultMaxEvidenceAge = 2 * time.Hour

// ---- Evidence ----

func TestEvaluationTimeProvenanceMatchesPins(t *testing.T) {
	env := runtimeEnv(t)
	var p object
	readJSON(t, "evaluation-time/provenance.json", &p)
	if got := str(t, p, "schema"); got != "konstapel.trivy-operator-evaluation-time-fixtures/v1" {
		t.Fatalf("schema = %q", got)
	}
	if got, want := str(t, p, "chart", "version"), env["KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION"]; got != want {
		t.Errorf("evaluation-time fixtures were captured with chart %s, runtime.env pins %s: recapture them", got, want)
	}
	for _, c := range []struct{ name, pin string }{{"operator", "KONSTAPEL_TRIVY_OPERATOR_IMAGE"}, {"scanner", "KONSTAPEL_TRIVY_IMAGE"}} {
		if got := str(t, p, c.name, "image"); got != env[c.pin] {
			t.Errorf("%s image %s != pinned %s: recapture the evaluation-time fixtures", c.name, got, env[c.pin])
		}
	}
	prov := evalProv(t)
	for key, pin := range map[string]string{"alpine317": "KONSTAPEL_TRIVY_FIXTURE_REGULAR_FROM_IMAGE", "alpine318": "KONSTAPEL_TRIVY_FIXTURE_REGULAR_TO_IMAGE", "alpine316": "KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE"} {
		if prov.Scenario.Images[key] != env[pin] {
			t.Errorf("scenario image %s = %s, runtime.env %s = %s", key, prov.Scenario.Images[key], pin, env[pin])
		}
	}
	a, b := prov.Scenario.Database.A, prov.Scenario.Database.B
	if a.LayerDigest == b.LayerDigest || a.ManifestDigest == b.ManifestDigest || a.Metadata["UpdatedAt"] == b.Metadata["UpdatedAt"] {
		t.Errorf("databases A and B must differ: %+v / %+v", a, b)
	}
	if prov.ScannerSettings["trivy.mode"] != "Standalone" {
		t.Errorf("scanner mode %q, want Standalone", prov.ScannerSettings["trivy.mode"])
	}
	want := map[string]map[string]string{
		"initial": {"OPERATOR_SCAN_JOB_TTL": "", "OPERATOR_CLUSTER_SBOM_CACHE_ENABLED": "false"},
		"bounded": {"OPERATOR_SCAN_JOB_TTL": "1m", "OPERATOR_CLUSTER_SBOM_CACHE_ENABLED": "false"},
		"sbom":    {"OPERATOR_SCAN_JOB_TTL": "1m", "OPERATOR_CLUSTER_SBOM_CACHE_ENABLED": "true", "OPERATOR_SBOM_GENERATION_ENABLED": "true"},
	}
	for name, settings := range want {
		got := prov.Configurations[name].OperatorSettings
		for k, v := range settings {
			if got[k] != v {
				t.Errorf("%s configuration %s = %q, want %q", name, k, got[k], v)
			}
		}
		if got["OPERATOR_SCANNER_REPORT_TTL"] != prov.Scenario.ScannerReportTTL {
			t.Errorf("%s configuration report TTL %q, scenario %q", name, got["OPERATOR_SCANNER_REPORT_TTL"], prov.Scenario.ScannerReportTTL)
		}
	}
}

func loadJobs(t *testing.T) []scanJob {
	t.Helper()
	var jobs []scanJob
	readEval(t, "jobs.json", &jobs)
	if len(jobs) == 0 {
		t.Fatal("no scan jobs recorded")
	}
	return jobs
}

// jobsFor returns the scan jobs of a subject (namespace/kind/name prefix) created
// in [from, to).
func jobsFor(t *testing.T, jobs []scanJob, subjectPrefix string, from, to time.Time) []scanJob {
	t.Helper()
	var out []scanJob
	for _, j := range jobs {
		c := ts(t, j.CreationTimestamp)
		if strings.HasPrefix(j.subject(), subjectPrefix) && !c.Before(from) && c.Before(to) {
			out = append(out, j)
		}
	}
	return out
}

// Nothing that leaves the pod template unchanged makes the operator scan again:
// replacing a Pod, restarting the operator and moving the database tag leave the
// report object untouched (same UID, resourceVersion and timestamps), and no scan
// job runs for it.
func TestReuseWithoutRescan(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	phases := evalPhases(t, "reuse")
	initial := only(t, phases["initial"], "reuse/ReplicaSet/web")
	for _, name := range []string{"after-pod-replaced", "after-operator-restart", "after-database-moved"} {
		r := only(t, phases[name], "reuse/ReplicaSet/web")
		if r.Metadata.UID != initial.Metadata.UID || r.Metadata.ResourceVersion != initial.Metadata.ResourceVersion ||
			r.Metadata.CreationTimestamp != initial.Metadata.CreationTimestamp || r.Report.UpdateTimestamp != initial.Report.UpdateTimestamp {
			t.Errorf("%s: report changed: %+v", name, r.Metadata)
		}
	}
	from, to := ts(t, prov.Timeline["snapshot:initial"]), ts(t, prov.Timeline["copyWorkloadCreated"])
	if got := jobsFor(t, jobs, "reuse/", from, to); len(got) != 0 {
		t.Errorf("scan jobs ran between the first scan and the copy workload: %+v", got)
	}
}

// Another client writing the report's metadata changes its resourceVersion and
// adds a field manager, but not its body: the evaluation time is unchanged.
func TestMetadataUpdateDoesNotRenew(t *testing.T) {
	prov := evalProv(t)
	cfg, reason := configOf(t, prov, "bounded")
	phases := evalPhases(t, "reuse")
	before := only(t, phases["after-database-moved"], "reuse/ReplicaSet/web")
	after := only(t, phases["after-report-annotated"], "reuse/ReplicaSet/web")
	if after.Metadata.ResourceVersion == before.Metadata.ResourceVersion || after.Metadata.Annotations["konstapel.test/reviewed"] != "true" {
		t.Fatalf("annotation not observed: %+v", after.Metadata)
	}
	if after.Report.UpdateTimestamp != before.Report.UpdateTimestamp || after.Metadata.CreationTimestamp != before.Metadata.CreationTimestamp {
		t.Errorf("metadata write changed the report times: %+v", after)
	}
	var annotator *managedField
	for i, f := range after.Metadata.ManagedFields {
		if f.Manager != "trivy-operator" {
			annotator = &after.Metadata.ManagedFields[i]
		}
	}
	if annotator == nil || slices.Contains(annotator.Fields, "f:report") || !(annotator.Time > before.Report.UpdateTimestamp) {
		t.Errorf("want a newer metadata-only field manager, got %+v", after.Metadata.ManagedFields)
	}
	b, _ := evaluatedNotBefore(before, cfg, reason)
	a, _ := evaluatedNotBefore(after, cfg, reason)
	if !a.Equal(b) {
		t.Errorf("metadata write moved the evaluation time %v -> %v", b, a)
	}
}

// A second workload with the same digest is a new scan subject: the operator runs
// a real scan job for it (no cross-workload reuse with the SBOM cache off), which
// downloads the moved database B, and the report carries identical findings and
// scanner fields with nothing identifying the database.
func TestSameDigestNewWorkloadIsScanned(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	p := evalPhases(t, "reuse")["after-copy-workload"]
	orig, cp := only(t, p, "reuse/ReplicaSet/web"), only(t, p, "reuse/ReplicaSet/web-copy")
	if cp.Report.Artifact.Digest != orig.Report.Artifact.Digest || !slices.Equal(cp.Report.Findings, orig.Report.Findings) || cp.Report.Scanner != orig.Report.Scanner {
		t.Errorf("same digest, different evidence: %+v vs %+v", cp.Report, orig.Report)
	}
	created := ts(t, prov.Timeline["copyWorkloadCreated"])
	js := jobsFor(t, jobs, "reuse/ReplicaSet/web-copy-", created, ts(t, prov.Timeline["snapshot:after-copy-workload"]))
	if len(js) != 1 {
		t.Fatalf("want one scan job for the copy workload, got %+v", js)
	}
	assertJobProducedReport(t, js[0], cp)
	assertDatabaseServed(t, prov, ts(t, js[0].CreationTimestamp), ts(t, cp.Report.UpdateTimestamp), prov.Scenario.Database.B.LayerDigest)
}

// assertJobProducedReport checks that a report was written after its scan job
// started and that updateTimestamp is the processing time, not the job's.
func assertJobProducedReport(t *testing.T, j scanJob, r evalReport) {
	t.Helper()
	updated := ts(t, r.Report.UpdateTimestamp)
	if ts(t, j.CreationTimestamp).After(updated) {
		t.Errorf("%s: report updated %s before its job %s was created %s", r.subject(), r.Report.UpdateTimestamp, j.Name, j.CreationTimestamp)
	}
	if j.ActiveDeadlineSeconds == nil || *j.ActiveDeadlineSeconds <= 0 {
		t.Errorf("%s has no active deadline", j.Name)
	}
}

// assertDatabaseServed checks that the test registry served the database layer
// between a job's creation and its report.
func assertDatabaseServed(t *testing.T, prov evalProvenance, from, to time.Time, layer string) {
	t.Helper()
	var reqs []registryRequest
	readEval(t, "registry.json", &reqs)
	for _, q := range reqs {
		at := ts(t, strings.SplitN(q.Time, ".", 2)[0]+"Z")
		if q.Method == "GET" && q.Status == 200 && strings.HasSuffix(q.URI, "/blobs/"+layer) && !at.Before(from.Add(-time.Second)) && !at.After(to) {
			return
		}
	}
	t.Errorf("no download of database layer %s between %s and %s", layer, from, to)
}

// An image change of a StatefulSet updates its report in place: same name and
// UID, the old creationTimestamp, a new pod template hash and a new
// updateTimestamp. creationTimestamp is therefore not the scan time.
func TestInPlaceUpdateKeepsCreationTime(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	phases := evalPhases(t, "inplace")
	before, after := only(t, phases["initial"], "inplace/StatefulSet/db"), only(t, phases["after-inplace-update"], "inplace/StatefulSet/db")
	if after.Metadata.UID != before.Metadata.UID || after.Metadata.CreationTimestamp != before.Metadata.CreationTimestamp {
		t.Errorf("report was re-created, not updated: %+v -> %+v", before.Metadata, after.Metadata)
	}
	if after.Metadata.Labels["resource-spec-hash"] == before.Metadata.Labels["resource-spec-hash"] || after.Report.Artifact.Tag == before.Report.Artifact.Tag {
		t.Errorf("report does not describe the new template: %+v", after)
	}
	if !ts(t, after.Report.UpdateTimestamp).After(ts(t, after.Metadata.CreationTimestamp)) {
		t.Errorf("updateTimestamp %s should be after creationTimestamp %s", after.Report.UpdateTimestamp, after.Metadata.CreationTimestamp)
	}
	js := jobsFor(t, jobs, "inplace/StatefulSet/db", ts(t, prov.Timeline["inplaceUpdated"]), ts(t, prov.Timeline["snapshot:after-inplace-update"]))
	if len(js) != 1 {
		t.Fatalf("want one scan job for the in-place update, got %+v", js)
	}
	assertJobProducedReport(t, js[0], after)

	// The report TTL counts from creationTimestamp: the updated report is deleted
	// one TTL after its first creation, not after its update, and scanned again.
	ttl, err := time.ParseDuration(prov.Scenario.ScannerReportTTL)
	if err != nil {
		t.Fatal(err)
	}
	rescanned := only(t, phases["after-report-ttl"], "inplace/StatefulSet/db")
	if rescanned.Metadata.UID == after.Metadata.UID {
		t.Fatal("the updated report did not expire")
	}
	if got := ts(t, rescanned.Metadata.CreationTimestamp).Sub(ts(t, after.Report.UpdateTimestamp)); got >= ttl {
		t.Errorf("the updated report lived %v after its update; the TTL should count from its creation", got)
	}
}

// A report deleted and re-created with its old content (a backup restore) gets a
// new UID and creationTimestamp and keeps its old updateTimestamp. The operator
// accepts it as current (no scan) and its TTL restarts, so old evidence outlives
// the report TTL. Only updateTimestamp shows its real age, and the restoring
// client is visible as the report body's field manager.
func TestRestoredReportCannotRenew(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	phases := evalPhases(t, "restore")
	orig := only(t, phases["initial"], "restore/ReplicaSet/web")
	restored := only(t, phases["after-restore"], "restore/ReplicaSet/web")
	if restored.Metadata.UID == orig.Metadata.UID || restored.Metadata.Name != orig.Metadata.Name {
		t.Fatalf("not a re-creation: %+v", restored.Metadata)
	}
	if restored.Report.UpdateTimestamp != orig.Report.UpdateTimestamp || !slices.Equal(restored.Report.Findings, orig.Report.Findings) {
		t.Errorf("restored body differs: %+v", restored.Report)
	}
	if !ts(t, restored.Metadata.CreationTimestamp).After(ts(t, orig.Report.UpdateTimestamp)) {
		t.Errorf("restored creationTimestamp %s is not fresh", restored.Metadata.CreationTimestamp)
	}
	if got := jobsFor(t, jobs, "restore/", ts(t, prov.Timeline["snapshot:initial"]), ts(t, prov.Timeline["snapshot:after-report-ttl"])); len(got) != 0 {
		t.Errorf("the restored report was rescanned: %+v", got)
	}
	ttl, _ := time.ParseDuration(prov.Scenario.ScannerReportTTL)
	later := only(t, phases["after-report-ttl"], "restore/ReplicaSet/web")
	observed := ts(t, prov.Timeline["snapshot:after-report-ttl"])
	if later.Metadata.UID != restored.Metadata.UID || observed.Sub(ts(t, later.Report.UpdateTimestamp)) <= ttl {
		t.Errorf("want the restored report alive past one TTL of its scan: %+v at %s", later.Metadata, observed)
	}

	cfg, reason := configOf(t, prov, "bounded")
	// Content written by another client is rejected outright.
	if f := assessFreshness(restored, cfg, reason, observed, defaultMaxEvidenceAge); f.Status != unknownStatus || f.Reason != reasonForeignReportWriter {
		t.Errorf("restored report: %+v, want %s", f, reasonForeignReportWriter)
	}
	// Even with field managers stripped (as some restore tools do), its age comes
	// from the old updateTimestamp, never the fresh creationTimestamp.
	stripped := restored
	stripped.Metadata.ManagedFields = nil
	want, _ := evaluatedNotBefore(orig, cfg, reason)
	got, r := evaluatedNotBefore(stripped, cfg, reason)
	if r != "" || !got.Equal(want) {
		t.Errorf("restored evaluation time %v (%s), want the original %v", got, r, want)
	}
	if f := assessFreshness(stripped, cfg, reason, ts(t, orig.Report.UpdateTimestamp).Add(defaultMaxEvidenceAge), defaultMaxEvidenceAge); f.Status != staleStatus {
		t.Errorf("restored report one max age after its scan: %+v, want stale", f)
	}
}

// Report TTL expiry is a real rescan: the report is deleted and re-created with a
// new UID and both timestamps new, by a new scan job.
func TestReportTTLRescans(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	phases := evalPhases(t, "reuse")
	first := only(t, phases["initial"], "reuse/ReplicaSet/web")
	var renewed evalReport
	for _, r := range phases["after-report-ttl"].Reports {
		if r.subject() == first.subject() {
			renewed = r
		}
	}
	if renewed.Metadata.UID == "" || renewed.Metadata.UID == first.Metadata.UID {
		t.Fatalf("report was not re-created after its TTL: %+v", renewed.Metadata)
	}
	ttl, _ := time.ParseDuration(prov.Scenario.ScannerReportTTL)
	created := ts(t, renewed.Metadata.CreationTimestamp)
	if created.Sub(ts(t, first.Metadata.CreationTimestamp)) < ttl {
		t.Errorf("re-created %v after the first report, before its TTL %v", created.Sub(ts(t, first.Metadata.CreationTimestamp)), ttl)
	}
	js := jobsFor(t, jobs, "reuse/ReplicaSet/"+first.Metadata.Labels["trivy-operator.resource.name"], ts(t, first.Metadata.CreationTimestamp).Add(ttl), created.Add(time.Second))
	if len(js) != 1 {
		t.Fatalf("want one scan job for the expiry rescan, got %+v", js)
	}
	assertJobProducedReport(t, js[0], renewed)
	assertDatabaseServed(t, prov, ts(t, js[0].CreationTimestamp), ts(t, renewed.Report.UpdateTimestamp), prov.Scenario.Database.B.LayerDigest)
}

// updateTimestamp is the processing time. A scan job that finishes while the
// operator is down is processed when it returns: without a scan-job TTL the
// report is stamped minutes after the scan, so updateTimestamp alone overstates
// freshness by an unbounded amount, and the configuration leaves time unknown.
func TestProcessingLagWithoutJobTTL(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	r := only(t, evalPhases(t, "lag")["lag-unbounded"], "lag/ReplicaSet/unbounded")
	js := jobsFor(t, jobs, "lag/ReplicaSet/unbounded-", time.Time{}, ts(t, r.Report.UpdateTimestamp).Add(time.Second))
	if len(js) != 1 || js[0].CompletionTime == "" {
		t.Fatalf("want one completed scan job, got %+v", js)
	}
	completed, updated := ts(t, js[0].CompletionTime), ts(t, r.Report.UpdateTimestamp)
	stopped, started := ts(t, prov.Timeline["lagUnboundedOperatorStopped"]), ts(t, prov.Timeline["lagUnboundedOperatorStarted"])
	if !completed.After(stopped) || !completed.Before(started) {
		t.Fatalf("job completed %s outside the operator outage %s..%s", completed, stopped, started)
	}
	if lag := updated.Sub(completed); lag < 2*time.Minute {
		t.Errorf("processing lag %v; the fixture should show the outage", lag)
	}
	if !updated.After(started) || r.Report.UpdateTimestamp != r.Metadata.CreationTimestamp {
		t.Errorf("report stamped %s (created %s), want both at processing after %s", r.Report.UpdateTimestamp, r.Metadata.CreationTimestamp, started)
	}
	cfg, reason := configOf(t, prov, "initial")
	if f := assessFreshness(r, cfg, reason, updated, defaultMaxEvidenceAge); f.Status != unknownStatus || f.Reason != reasonUnboundedLag {
		t.Errorf("without a job TTL: %+v, want %s", f, reasonUnboundedLag)
	}
}

// With a scan-job TTL Kubernetes deletes the finished job before the operator
// returns; the operator never processes it and scans again, so the report's
// processing lag stays within the job TTL and the bound holds.
func TestProcessingLagBoundedByJobTTL(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	r := only(t, evalPhases(t, "lag")["lag-bounded"], "lag/ReplicaSet/bounded")
	js := jobsFor(t, jobs, "lag/ReplicaSet/bounded-", time.Time{}, ts(t, r.Report.UpdateTimestamp).Add(time.Second))
	if len(js) != 2 {
		t.Fatalf("want the orphaned and the replacement scan job, got %+v", js)
	}
	orphan, rescan := js[0], js[1]
	if orphan.CompletionTime == "" || orphan.TTLSecondsAfterFinished == nil || *orphan.TTLSecondsAfterFinished != 60 {
		t.Errorf("orphaned job: %+v", orphan)
	}
	if !ts(t, rescan.CreationTimestamp).After(ts(t, prov.Timeline["lagBoundedOperatorStarted"])) {
		t.Errorf("replacement job created %s before the operator returned", rescan.CreationTimestamp)
	}
	assertJobProducedReport(t, rescan, r)
	cfg, reason := configOf(t, prov, "bounded")
	if reason != "" {
		t.Fatalf("bounded configuration rejected: %s", reason)
	}
	notBefore, _ := evaluatedNotBefore(r, cfg, reason)
	// The bound must hold for every scan job of the capture whose report survives
	// in a snapshot: the job started after the computed lower bound.
	if start := ts(t, rescan.CreationTimestamp); start.Before(notBefore) {
		t.Errorf("scan job created %s before the bound %s", start, notBefore)
	}
	if f := assessFreshness(r, cfg, reason, ts(t, r.Report.UpdateTimestamp), defaultMaxEvidenceAge); f.Status != freshStatus {
		t.Errorf("bounded configuration, fresh report: %+v", f)
	}
}

type sbomCacheReport struct {
	Metadata struct{ Name, CreationTimestamp string }
	Report   struct {
		UpdateTimestamp string
		Artifact        struct{ Repository, Tag, Digest string }
	}
}

// With the cluster SBOM cache a second workload of the same image can be scanned
// from the SBOM cached for the first instead of the image. Operator 0.36.1 finds
// the cache only for tag references: a digest-pinned image is looked up by its
// digest but cached under its tag (pkg/sbomreport ImageRef versus ArtifactRef), so
// the second digest-pinned workload is a full scan that rewrites the cached SBOM.
// The tag-only pair reuses it: its job is labelled reused-report and runs
// `trivy sbom` on the cached SBOM with a freshly downloaded database, and its
// VulnerabilityReport, stamped at processing, is indistinguishable from a full
// scan although the image analysis behind it ran for another workload earlier.
// Only the operator configuration reveals the possibility.
func TestClusterSbomCacheReuseIsIndistinguishable(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	p := evalPhases(t, "sbom")["sbom"]
	var cache struct{ ClusterSbomReports []sbomCacheReport }
	readEval(t, "sbom-cache.json", &cache)
	cached := map[string]sbomCacheReport{}
	for _, c := range cache.ClusterSbomReports {
		cached[c.Report.Artifact.Digest] = c
	}
	jobOf := func(workload string) scanJob {
		t.Helper()
		var match []scanJob
		for _, j := range jobs {
			if strings.HasPrefix(j.subject(), "sbom/ReplicaSet/"+workload+"-") {
				match = append(match, j)
			}
		}
		if len(match) != 1 {
			t.Fatalf("want one scan job for %s, got %d", workload, len(match))
		}
		return match[0]
	}
	scanCommand := func(j scanJob) string { return strings.Join(j.Scans[0].Args, " ") }
	cfg, reason := configOf(t, prov, "sbom")

	for _, pair := range []struct {
		first, second string
		reused        bool
	}{{"first", "second", false}, {"third", "fourth", true}} {
		a, b := only(t, p, "sbom/ReplicaSet/"+pair.first), only(t, p, "sbom/ReplicaSet/"+pair.second)
		ja, jb := jobOf(pair.first), jobOf(pair.second)
		if a.Report.Scanner != b.Report.Scanner || a.Report.Artifact != b.Report.Artifact || !slices.Equal(a.Report.Findings, b.Report.Findings) {
			t.Errorf("%s/%s: reports differ in fields the adapter reads: %+v vs %+v", pair.first, pair.second, a.Report, b.Report)
		}
		if !slices.Equal(slices.Sorted(maps.Keys(a.Metadata.Labels)), slices.Sorted(maps.Keys(b.Metadata.Labels))) ||
			!maps.Equal(a.Metadata.Annotations, b.Metadata.Annotations) {
			t.Errorf("%s/%s: report metadata reveals the difference: %v vs %v", pair.first, pair.second, a.Metadata.Labels, b.Metadata.Labels)
		}
		if ja.Labels["reused-report"] != "" || !strings.Contains(scanCommand(ja), "trivy image ") {
			t.Errorf("%s: want a full image scan, got %v %q", pair.first, ja.Labels, scanCommand(ja))
		}
		c, ok := cached[a.Report.Artifact.Digest]
		if !ok || c.Metadata.CreationTimestamp != a.Report.UpdateTimestamp {
			t.Errorf("%s: want the cluster SBOM created by its scan, got %+v", pair.first, c)
		}
		if pair.reused {
			if jb.Labels["reused-report"] != "true" || (!strings.Contains(scanCommand(jb), " sbom ") || strings.Contains(scanCommand(jb), "trivy image ")) {
				t.Errorf("%s: want a scan of the cached SBOM, got %v %q", pair.second, jb.Labels, scanCommand(jb))
			}
			// The cached analysis keeps its time; the report gets a new one.
			if c.Report.UpdateTimestamp != a.Report.UpdateTimestamp || !(b.Report.UpdateTimestamp > c.Report.UpdateTimestamp) {
				t.Errorf("%s: cached SBOM %s, report %s", pair.second, c.Report.UpdateTimestamp, b.Report.UpdateTimestamp)
			}
			assertDatabaseServed(t, prov, ts(t, jb.CreationTimestamp), ts(t, b.Report.UpdateTimestamp), prov.Scenario.Database.B.LayerDigest)
		} else {
			if jb.Labels["reused-report"] != "" || !strings.Contains(scanCommand(jb), "trivy image ") {
				t.Errorf("%s: want a full image scan (digest lookup misses the cache), got %v %q", pair.second, jb.Labels, scanCommand(jb))
			}
			if c.Report.UpdateTimestamp != b.Report.UpdateTimestamp {
				t.Errorf("%s: want the cluster SBOM rewritten by the second scan, got %s", pair.second, c.Report.UpdateTimestamp)
			}
		}
		if f := assessFreshness(b, cfg, reason, ts(t, b.Report.UpdateTimestamp), defaultMaxEvidenceAge); f.Status != unknownStatus || f.Reason != reasonSbomReuse {
			t.Errorf("%s under the SBOM cache configuration: %+v, want %s", pair.second, f, reasonSbomReuse)
		}
	}
}

// Every report in every snapshot satisfies the bound against the recorded scan
// jobs: the job that produced it was created no earlier than the lower bound
// computed from its updateTimestamp under the bounded configuration, and none is
// fresh without scan-time proof of that configuration. creationTimestamp never
// enters the rule.
func TestEveryScanRespectsTheBound(t *testing.T) {
	prov, jobs := evalProv(t), loadJobs(t)
	cfg, reason := configOf(t, prov, "bounded")
	checked := 0
	for _, s := range []string{"reuse", "inplace", "restore", "lag", "sbom"} {
		for _, p := range evalPhases(t, s) {
			for _, r := range p.Reports {
				var producer *scanJob
				updated := ts(t, r.Report.UpdateTimestamp)
				for i, j := range jobs {
					prefix := r.Metadata.Namespace + "/" + r.Metadata.Labels["trivy-operator.resource.kind"] + "/" + r.Metadata.Labels["trivy-operator.resource.name"]
					if j.subject() == prefix && !ts(t, j.CreationTimestamp).After(updated) &&
						(producer == nil || j.CreationTimestamp > producer.CreationTimestamp) {
						producer = &jobs[i]
					}
				}
				if producer == nil {
					t.Errorf("%s/%s: no scan job before updateTimestamp %s", p.Name, r.subject(), r.Report.UpdateTimestamp)
					continue
				}
				// Without scan-time proof of the configuration, as in production under
				// operator 0.36.1, no report is ever fresh.
				production := cfg
				production.AtScanTime = false
				if f := assessFreshness(r, production, reason, ts(t, p.At), defaultMaxEvidenceAge); f.Status == freshStatus {
					t.Errorf("%s/%s: fresh without a scan-time configuration: %+v", p.Name, r.subject(), f)
				}
				if r.workload() == "lag/ReplicaSet/unbounded" {
					continue // processed after an outage under the unbounded configuration
				}
				notBefore := updated.Add(-(cfg.ScanJobTimeout + cfg.ScanJobTTL + ttlControllerSlack))
				if reason != "" || ts(t, producer.CreationTimestamp).Before(notBefore) {
					t.Errorf("%s/%s: job %s created %s before the bound %s", p.Name, r.subject(), producer.Name, producer.CreationTimestamp, notBefore)
				}
				checked++
			}
		}
	}
	if checked < 10 {
		t.Errorf("only %d reports checked", checked)
	}
}

// ---- The rule on synthetic edge cases ----

func syntheticReport(updated, created string, managers ...managedField) evalReport {
	var r evalReport
	r.Report.UpdateTimestamp = updated
	r.Metadata.CreationTimestamp = created
	r.Metadata.ManagedFields = managers
	return r
}

func TestFreshnessRuleEdgeCases(t *testing.T) {
	bounded := map[string]string{"OPERATOR_CLUSTER_SBOM_CACHE_ENABLED": "false", "OPERATOR_SCAN_JOB_TIMEOUT": "10m", "OPERATOR_SCAN_JOB_TTL": "1m"}
	standalone := map[string]string{"trivy.mode": "Standalone"}
	cfg, reason := parseOperatorConfig(bounded, standalone)
	if reason != "" {
		t.Fatal(reason)
	}
	if cfg.AtScanTime {
		t.Fatal("parsed settings must not claim to be the scan-time configuration")
	}
	cfg.AtScanTime = true
	at := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	op := managedField{Manager: "trivy-operator", Operation: "Update", Time: "2026-12-09T09:00:00Z", Fields: []string{"f:metadata", "f:report"}}
	cases := []struct {
		name   string
		r      evalReport
		status string
		reason string
	}{
		{"fresh scan", syntheticReport("2026-12-09T11:00:00Z", "2026-12-09T11:00:00Z", op), freshStatus, reasonFresh},
		{"window counts against the age", syntheticReport("2026-12-09T10:05:00Z", "2026-12-09T10:05:00Z", op), staleStatus, reasonStale},
		{"old scan, fresh creation (copy or restore)", syntheticReport("2026-12-09T08:00:00Z", "2026-12-09T11:59:00Z"), staleStatus, reasonStale},
		{"old scan, later operator write", syntheticReport("2026-12-09T08:00:00Z", "2026-12-09T08:00:00Z",
			managedField{Manager: "trivy-operator", Operation: "Update", Time: "2026-12-09T11:59:00Z", Fields: []string{"f:metadata", "f:report"}}), staleStatus, reasonStale},
		{"old scan, fresh metadata write", syntheticReport("2026-12-09T08:00:00Z", "2026-12-09T08:00:00Z", op,
			managedField{Manager: "kubectl-annotate", Operation: "Update", Time: "2026-12-09T11:59:00Z", Fields: []string{"f:metadata"}}), staleStatus, reasonStale},
		{"body rewritten by another client", syntheticReport("2026-12-09T11:30:00Z", "2026-12-09T08:00:00Z", op,
			managedField{Manager: "kubectl-edit", Operation: "Update", Time: "2026-12-09T11:30:00Z", Fields: []string{"f:report"}}), unknownStatus, reasonForeignReportWriter},
		{"missing", syntheticReport("", "2026-12-09T11:59:00Z"), unknownStatus, reasonMissing},
		{"invalid", syntheticReport("yesterday", "2026-12-09T11:59:00Z"), unknownStatus, reasonInvalid},
		{"future", syntheticReport("2026-12-09T12:00:01Z", "2026-12-09T11:59:00Z"), unknownStatus, reasonFuture},
	}
	for _, c := range cases {
		f := assessFreshness(c.r, cfg, reason, at, defaultMaxEvidenceAge)
		if f.Status != c.status || f.Reason != c.reason {
			t.Errorf("%s: %+v, want %s/%s", c.name, f, c.status, c.reason)
		}
		// Purity: assessing again (a new collection or a restarted assessor) gives
		// the same answer; a later assessment never becomes fresher.
		if again := assessFreshness(c.r, cfg, reason, at, defaultMaxEvidenceAge); again != f {
			t.Errorf("%s: reassessment changed %+v -> %+v", c.name, f, again)
		}
		if later := assessFreshness(c.r, cfg, reason, at.Add(time.Hour), defaultMaxEvidenceAge); f.Status == staleStatus && later.Status != staleStatus {
			t.Errorf("%s: stale evidence changed later: %+v", c.name, later)
		}
	}

	// Without a proven bounded window a recent report is unknown, but a report
	// older than the maximum age by its own updateTimestamp is stale regardless.
	recent := syntheticReport("2026-12-09T11:59:00Z", "2026-12-09T11:59:00Z", op)
	old := syntheticReport("2026-12-09T09:59:00Z", "2026-12-09T11:59:00Z", op)
	for name, c := range map[string]struct {
		settings   map[string]string
		atScanTime bool
		reason     string
	}{
		"not proven at scan time": {bounded, false, reasonOperatorConfigNotAtScanTime},
		"job TTL unset":           {with(bounded, map[string]string{"OPERATOR_SCAN_JOB_TTL": ""}), true, reasonUnboundedLag},
		"job TTL unknown":         {with(bounded, nil, "OPERATOR_SCAN_JOB_TTL"), true, reasonUnknownConfig},
		"timeout unknown":         {with(bounded, nil, "OPERATOR_SCAN_JOB_TIMEOUT"), true, reasonUnknownConfig},
		"SBOM cache on":           {with(bounded, map[string]string{"OPERATOR_CLUSTER_SBOM_CACHE_ENABLED": "true"}), true, reasonSbomReuse},
		"SBOM cache unknown":      {with(bounded, nil, "OPERATOR_CLUSTER_SBOM_CACHE_ENABLED"), true, reasonUnknownConfig},
	} {
		parsed, r := parseOperatorConfig(c.settings, standalone)
		parsed.AtScanTime = c.atScanTime
		if f := assessFreshness(recent, parsed, r, at, defaultMaxEvidenceAge); f.Status != unknownStatus || f.Reason != c.reason {
			t.Errorf("%s, recent report: %+v, want unknown/%s", name, f, c.reason)
		}
		if f := assessFreshness(old, parsed, r, at, defaultMaxEvidenceAge); f.Status != staleStatus {
			t.Errorf("%s, old report: %+v, want stale", name, f)
		}
	}
	if _, r := parseOperatorConfig(bounded, map[string]string{"trivy.mode": "ClientServer"}); r != reasonUnsupportedMode {
		t.Errorf("ClientServer: %q, want %s", r, reasonUnsupportedMode)
	}
}
