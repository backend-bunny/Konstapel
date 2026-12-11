package trivy_test

// Scan-attribution investigation (owner decision 2026-12-11; design "Scan
// attribution investigation (owner 2026-12-11)"). The question: does the pinned
// Trivy Operator expose a verifiable chain from a VulnerabilityReport to the scan
// execution that produced it and to the configuration that execution consumed?
//
// These tests run against the retained live evidence under
// testdata/trivy-operator/attribution (scripts/capture-trivy-attribution.sh, run as
// the "attribution" scenario of scripts/capture-trivy-fixtures.sh). A recorder
// polled every scan Job and Pod and every version of the operator's ConfigMaps
// every 2 s: more than Konstapel could ever observe. The tests encode the verdict:
// even that observer cannot attribute a report to its scan configuration, and a
// configuration-watching rule would accept filtered reports as unfiltered. They
// never touch a cluster.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

const attributionDir = "attribution/"

type attrFinding struct {
	ID       string `json:"id"`
	Package  string `json:"package"`
	Severity string `json:"severity"`
}

type attrReport struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		CreationTimestamp string            `json:"creationTimestamp"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
		OwnerReferences   []object          `json:"ownerReferences"`
		ManagedFields     []managedField    `json:"managedFields"`
	} `json:"metadata"`
	Report struct {
		UpdateTimestamp string            `json:"updateTimestamp"`
		Scanner         map[string]string `json:"scanner"`
		OS              object            `json:"os"`
		Summary         object            `json:"summary"`
		Findings        []attrFinding     `json:"findings"`
	} `json:"report"`
	raw json.RawMessage
}

type attrScenario struct {
	Subject                string `json:"subject"`
	CapturedAt             string `json:"capturedAt"`
	ScannerConfigAtCapture struct {
		ResourceVersion string            `json:"resourceVersion"`
		Data            map[string]string `json:"data"`
	} `json:"scannerConfigAtCapture"`
	Reports []json.RawMessage `json:"reports"`
}

type envVar struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	ValueFrom *struct {
		ConfigMapKeyRef *struct {
			Name     string `json:"name"`
			Key      string `json:"key"`
			Optional bool   `json:"optional"`
		} `json:"configMapKeyRef"`
	} `json:"valueFrom"`
}

type scanContainer struct {
	Name         string   `json:"name"`
	Image        string   `json:"image"`
	Args         []string `json:"args"`
	Env          []envVar `json:"env"`
	VolumeMounts []struct {
		Name      string `json:"name"`
		MountPath string `json:"mountPath"`
		SubPath   string `json:"subPath"`
	} `json:"volumeMounts"`
}

type scanObject struct {
	Kind              string            `json:"kind"`
	Namespace         string            `json:"namespace"`
	Name              string            `json:"name"`
	UID               string            `json:"uid"`
	CreationTimestamp string            `json:"creationTimestamp"`
	FirstObservedAt   string            `json:"firstObservedAt"`
	LastObservedAt    string            `json:"lastObservedAt"`
	Labels            map[string]string `json:"labels"`
	TTL               *int              `json:"ttlSecondsAfterFinished"`
	Volumes           []scanVolume      `json:"volumes"`
	Containers        []scanContainer   `json:"containers"`
	PendingObserved   *bool             `json:"pendingObserved"`
	Status            struct {
		CompletionTime    string `json:"completionTime"`
		ContainerStatuses []struct {
			Name      string `json:"name"`
			Init      bool   `json:"init"`
			ImageID   string `json:"imageID"`
			StartedAt string `json:"startedAt"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

type scanVolume struct {
	Name      string `json:"name"`
	ConfigMap *struct {
		Name string `json:"name"`
	} `json:"configMap"`
}

func (o scanObject) subject() string {
	return o.Labels["trivy-operator.resource.namespace"] + "/" + o.Labels["trivy-operator.resource.name"]
}

type scanOutput struct {
	ScanPod struct {
		NS   string `json:"ns"`
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"scanPod"`
	Trivy     map[string]any `json:"Trivy"`
	ReportID  string         `json:"ReportID"`
	CreatedAt string         `json:"CreatedAt"`
	Findings  []attrFinding  `json:"findings"`
}

type configVersion struct {
	ObservedAt      string            `json:"observedAt"`
	Namespace       string            `json:"namespace"`
	Name            string            `json:"name"`
	ResourceVersion string            `json:"resourceVersion"`
	Data            map[string]string `json:"data"`
	DataSha256      string            `json:"dataSha256"`
}

type attribution struct {
	scenarios map[string]attrScenario
	scans     []scanObject
	outputs   map[string]scanOutput
	configs   []configVersion
	timeline  map[string]string
}

func loadAttribution(t *testing.T) attribution {
	t.Helper()
	var a attribution
	readJSON(t, attributionDir+"scenarios.json", &a.scenarios)
	readJSON(t, attributionDir+"scans.json", &a.scans)
	readJSON(t, attributionDir+"scan-outputs.json", &a.outputs)
	readJSON(t, attributionDir+"configmaps.json", &a.configs)
	readJSON(t, attributionDir+"timeline.json", &a.timeline)
	return a
}

// report returns the scenario's single report.
func (a attribution) report(t *testing.T, scenario string) attrReport {
	t.Helper()
	s, ok := a.scenarios[scenario]
	if !ok {
		t.Fatalf("scenario %s was not captured", scenario)
	}
	if len(s.Reports) != 1 {
		t.Fatalf("%s: want one report, got %d", scenario, len(s.Reports))
	}
	var r attrReport
	if err := json.Unmarshal(s.Reports[0], &r); err != nil {
		t.Fatal(err)
	}
	r.raw = s.Reports[0]
	return r
}

func (a attribution) at(t *testing.T, mark string) time.Time {
	t.Helper()
	v, ok := a.timeline[mark]
	if !ok {
		t.Fatalf("timeline has no %s", mark)
	}
	return ts(t, v)
}

// scansOf returns the scan Jobs or Pods recorded for a scenario's subject.
func (a attribution) scansOf(t *testing.T, scenario, kind string) []scanObject {
	t.Helper()
	var out []scanObject
	for _, o := range a.scans {
		if o.Kind == kind && o.subject() == a.scenarios[scenario].Subject {
			out = append(out, o)
		}
	}
	return out
}

func (a attribution) onlyScan(t *testing.T, scenario, kind string) scanObject {
	t.Helper()
	list := a.scansOf(t, scenario, kind)
	if len(list) != 1 {
		t.Fatalf("%s: want one scan %s, got %d", scenario, kind, len(list))
	}
	return list[0]
}

func (r attrReport) severities() map[string]int {
	out := map[string]int{}
	for _, f := range r.Report.Findings {
		out[f.Severity]++
	}
	return out
}

func (r attrReport) has(id string) bool {
	return slices.ContainsFunc(r.Report.Findings, func(f attrFinding) bool { return f.ID == id })
}

func (r attrReport) findingKeys() []string {
	var keys []string
	for _, f := range r.Report.Findings {
		keys = append(keys, f.ID+" "+f.Package)
	}
	slices.Sort(keys)
	return keys
}

// asOperatorReport turns a sanitized report back into the shape the 1.4 exposure
// oracle reads (findings as report.vulnerabilities with their severities).
func (r attrReport) asOperatorReport(t *testing.T) object {
	t.Helper()
	var o object
	if err := json.Unmarshal(r.raw, &o); err != nil {
		t.Fatal(err)
	}
	data := o["report"].(object)
	var list []any
	for _, f := range r.Report.Findings {
		list = append(list, object{"vulnerabilityID": f.ID, "resource": f.Package, "severity": f.Severity})
	}
	data["vulnerabilities"] = list
	delete(data, "findings")
	return o
}

func env(c scanContainer, name string) *envVar {
	for i := range c.Env {
		if c.Env[i].Name == name {
			return &c.Env[i]
		}
	}
	return nil
}

// scanContainerOf returns the scan container (named after the workload container).
func scanContainerOf(t *testing.T, pod scanObject) scanContainer {
	t.Helper()
	for _, c := range pod.Containers {
		if c.Name == "app" {
			return c
		}
	}
	t.Fatalf("%s has no scan container for app", pod.Name)
	return scanContainer{}
}

const criticalID = "CVE-2022-37434" // the only Critical finding of alpine 3.16.0 (zlib)

func TestAttributionFixturesMatchPins(t *testing.T) {
	envs := runtimeEnv(t)
	var prov object
	readJSON(t, attributionDir+"provenance.json", &prov)
	for key, want := range map[string]string{
		"operatorImage": envs["KONSTAPEL_TRIVY_OPERATOR_IMAGE"], "scannerImage": envs["KONSTAPEL_TRIVY_IMAGE"],
		"nodeImage": envs["KONSTAPEL_NODE_IMAGE"], "scannedImage": envs["KONSTAPEL_TRIVY_FIXTURE_INIT_OS_IMAGE"],
	} {
		if prov[key] != want {
			t.Errorf("provenance %s = %v, want %s", key, prov[key], want)
		}
	}
	if chart := prov["chart"].(object); chart["version"] != envs["KONSTAPEL_TRIVY_OPERATOR_CHART_VERSION"] || chart["sha256"] != envs["KONSTAPEL_TRIVY_OPERATOR_CHART_SHA256"] {
		t.Errorf("chart provenance %v does not match the pins", chart)
	}
	a := loadAttribution(t)
	scanner := digest(envs["KONSTAPEL_TRIVY_IMAGE"])
	pods := 0
	for _, o := range a.scans {
		if o.Kind != "Pod" {
			continue
		}
		pods++
		for _, s := range o.Status.ContainerStatuses {
			if s.ImageID != "" && !strings.HasSuffix(s.ImageID, "@"+scanner) {
				t.Errorf("%s/%s ran %s, not the pinned scanner", o.Name, s.Name, s.ImageID)
			}
		}
	}
	if pods == 0 {
		t.Fatal("no scan Pod recorded")
	}
}

// TestReportsNameNoScanExecution: no report carries any identity of the Job or
// Pod that produced it, nor the scanner's own scan identity (ReportID,
// CreatedAt), which the operator parses and drops. Its labels, annotations,
// owners and field managers are the same closed set for every scenario.
func TestReportsNameNoScanExecution(t *testing.T) {
	a := loadAttribution(t)
	var identities []string
	for _, o := range a.scans {
		identities = append(identities, o.UID, o.Name)
	}
	outputs := 0
	for scenario, out := range a.outputs {
		if out.ReportID == "" || out.CreatedAt == "" {
			t.Errorf("%s: the scanner's output has no scan identity (ReportID %q, CreatedAt %q)", scenario, out.ReportID, out.CreatedAt)
		}
		identities = append(identities, out.ReportID, out.CreatedAt)
		outputs++
	}
	if outputs == 0 {
		t.Fatal("no scanner output retained")
	}
	allowedLabels := []string{"app.kubernetes.io/managed-by", "resource-spec-hash", "trivy-operator.container.name",
		"trivy-operator.resource.kind", "trivy-operator.resource.name", "trivy-operator.resource.namespace"}
	for scenario := range a.scenarios {
		r := a.report(t, scenario)
		for _, id := range identities {
			if id != "" && strings.Contains(string(r.raw), id) {
				t.Errorf("%s: report names scan execution identity %q", scenario, id)
			}
		}
		for k := range r.Metadata.Labels {
			if !slices.Contains(allowedLabels, k) {
				t.Errorf("%s: unexpected label %s; re-examine attribution", scenario, k)
			}
		}
		for k := range r.Metadata.Annotations {
			if k != "trivy-operator.aquasecurity.github.io/report-ttl" {
				t.Errorf("%s: unexpected annotation %s; re-examine attribution", scenario, k)
			}
		}
		for _, o := range r.Metadata.OwnerReferences {
			if o["kind"] != "ReplicaSet" {
				t.Errorf("%s: report owned by %v", scenario, o)
			}
		}
		for _, m := range r.Metadata.ManagedFields {
			if m.Manager != "trivy-operator" {
				t.Errorf("%s: field manager %s", scenario, m.Manager)
			}
		}
	}
}

// TestScanPodsReferenceConfigurationWithoutValues: the scan Pod's filtering
// settings are references the kubelet resolves when the container starts
// (optional ConfigMap keys, ConfigMap volumes). Nothing on the Job, the Pod or the
// report records the values or the ConfigMap version that was read, and no
// configuration hash exists for vulnerability scans.
func TestScanPodsReferenceConfigurationWithoutValues(t *testing.T) {
	a := loadAttribution(t)
	for _, o := range a.scans {
		for k := range o.Labels {
			if strings.Contains(strings.ToLower(k), "config") {
				t.Errorf("%s %s: label %s", o.Kind, o.Name, k)
			}
		}
		if o.Kind != "Pod" {
			continue
		}
		c := scanContainerOf(t, o)
		for _, name := range []string{"TRIVY_SEVERITY", "TRIVY_IGNORE_UNFIXED", "TRIVY_OFFLINE_SCAN", "TRIVY_TIMEOUT"} {
			e := env(c, name)
			if e == nil || e.Value != "" || e.ValueFrom == nil || e.ValueFrom.ConfigMapKeyRef == nil ||
				e.ValueFrom.ConfigMapKeyRef.Name != "trivy-operator-trivy-config" || !e.ValueFrom.ConfigMapKeyRef.Optional {
				t.Errorf("%s: %s is not an optional reference to the scanner ConfigMap: %+v", o.Name, name, e)
			}
		}
	}
}

// TestLateFinishReportPostdatesChangeWithOldConfiguration: the scan completed
// before the configuration changed, the report was written after it, its
// findings follow the old severity setting, and its scanner version is the new
// configured tag, which never ran (the Pod ran the pinned scanner, which reported
// its own version in its output).
func TestLateFinishReportPostdatesChangeWithOldConfiguration(t *testing.T) {
	a := loadAttribution(t)
	r := a.report(t, "late-finish")
	job := a.onlyScan(t, "late-finish", "Job")
	changed := a.at(t, "lateConfigChanged")
	// Timestamps have one-second resolution: the scan completed no later than the change.
	if ts(t, job.Status.CompletionTime).After(changed) {
		t.Errorf("scan completed %s, after the change %s", job.Status.CompletionTime, changed)
	}
	if !ts(t, r.Report.UpdateTimestamp).After(changed) {
		t.Errorf("report stamped %s, not after the change %s", r.Report.UpdateTimestamp, changed)
	}
	config := a.scenarios["late-finish"].ScannerConfigAtCapture.Data
	if config["trivy.severity"] != "HIGH,CRITICAL" || config["trivy.tag"] != "0.0.0-konstapel-attribution" {
		t.Fatalf("configuration at capture %v", config)
	}
	if r.severities()["MEDIUM"] == 0 {
		t.Errorf("late report has no Medium findings; it would follow the new configuration: %v", r.severities())
	}
	if got := r.Report.Scanner["version"]; got != "0.0.0-konstapel-attribution" {
		t.Errorf("report scanner version %q; expected the configured tag at processing time", got)
	}
	if v := a.outputs["late-finish"].Trivy["Version"]; v != "0.76.1" {
		t.Errorf("scanner output version %v", v)
	}
	// The scanner's own scan time precedes the change; the operator dropped it.
	if created := ts(t, strings.Split(a.outputs["late-finish"].CreatedAt, ".")[0]+"Z"); !created.Before(changed) {
		t.Errorf("scanner output CreatedAt %s is not before the change %s", a.outputs["late-finish"].CreatedAt, changed)
	}
	if baseline := a.report(t, "baseline"); !slices.Equal(r.findingKeys(), baseline.findingKeys()) {
		t.Errorf("late report findings differ from the unfiltered baseline")
	}
}

// TestPendingPodConsumesNeitherConfiguration: the Job was built before the
// change, its Pod started after it. The Pod resolved the changed severity filter
// (environment reference) but not the changed ignore file (the Job was built
// without the mount), so the report follows neither configuration.
func TestPendingPodConsumesNeitherConfiguration(t *testing.T) {
	a := loadAttribution(t)
	r := a.report(t, "pending-pod")
	job := a.onlyScan(t, "pending-pod", "Job")
	pod := a.onlyScan(t, "pending-pod", "Pod")
	changed := a.at(t, "pendingConfigChanged")
	if !ts(t, job.CreationTimestamp).Before(changed) || pod.PendingObserved == nil || !*pod.PendingObserved {
		t.Errorf("job created %s, pending observed %v; the scenario no longer separates build and start", job.CreationTimestamp, pod.PendingObserved)
	}
	for _, s := range pod.Status.ContainerStatuses {
		if !s.Init && !ts(t, s.StartedAt).After(changed) {
			t.Errorf("scan container started %s, not after the change %s", s.StartedAt, changed)
		}
	}
	config := a.scenarios["pending-pod"].ScannerConfigAtCapture.Data
	if config["trivy.severity"] != "HIGH,CRITICAL" || config["trivy.ignoreFile"] == "" {
		t.Fatalf("configuration at capture %v", config)
	}
	if n := r.severities()["MEDIUM"]; n != 0 {
		t.Errorf("Medium findings present (%d): the changed severity filter was not consumed", n)
	}
	if !r.has(criticalID) {
		t.Errorf("%s absent: the changed ignore file was consumed after all", criticalID)
	}
	c := scanContainerOf(t, pod)
	if env(c, "TRIVY_IGNOREFILE") != nil || slices.ContainsFunc(pod.Volumes, func(v scanVolume) bool { return v.Name == "ignorefile" }) {
		t.Errorf("pending scan Pod mounts the ignore file")
	}
}

// TestReportsChangeWithoutScan: a configuration change and an operator restart
// leave the report untouched (no scan), and a client writing as field manager
// "trivy-operator" can rewrite the body and timestamp with no scan at all.
func TestReportsChangeWithoutScan(t *testing.T) {
	a := loadAttribution(t)
	base, kept, rewritten := a.report(t, "baseline"), a.report(t, "no-rescan-config"), a.report(t, "no-rescan-rewrite")
	if kept.Metadata.UID != base.Metadata.UID || kept.Metadata.ResourceVersion != base.Metadata.ResourceVersion ||
		kept.Report.UpdateTimestamp != base.Report.UpdateTimestamp || !slices.Equal(kept.findingKeys(), base.findingKeys()) {
		t.Errorf("report changed across the configuration change and operator restart")
	}
	if got := a.scenarios["no-rescan-config"].ScannerConfigAtCapture.Data["trivy.severity"]; got != "CRITICAL" {
		t.Errorf("configuration at capture: severity %q", got)
	}
	if jobs := a.scansOf(t, "baseline", "Job"); len(jobs) != 1 {
		t.Errorf("baseline subject scanned %d times; the configuration change or restart rescanned it", len(jobs))
	}
	if !ts(t, rewritten.Report.UpdateTimestamp).After(ts(t, base.Report.UpdateTimestamp)) ||
		rewritten.Metadata.UID != base.Metadata.UID || slices.Equal(rewritten.findingKeys(), base.findingKeys()) {
		t.Errorf("rewrite not observed: %s, %v", rewritten.Report.UpdateTimestamp, rewritten.severities())
	}
	if len(rewritten.Metadata.ManagedFields) != 1 || rewritten.Metadata.ManagedFields[0].Manager != "trivy-operator" {
		t.Errorf("rewritten report field managers %+v", rewritten.Metadata.ManagedFields)
	}
}

// TestDowntimeRevertIsInvisibleToConfigurationState: the scanner configuration an
// observer sees before and after its downtime is byte-identical; only the
// resourceVersion moved. The report scanned in between is filtered.
func TestDowntimeRevertIsInvisibleToConfigurationState(t *testing.T) {
	a := loadAttribution(t)
	var observer struct {
		Before, After struct {
			ResourceVersion string            `json:"resourceVersion"`
			Data            map[string]string `json:"data"`
		}
	}
	readJSON(t, attributionDir+"observer.json", &observer)
	before, _ := json.Marshal(observer.Before.Data)
	after, _ := json.Marshal(observer.After.Data)
	if string(before) != string(after) {
		t.Errorf("configuration differs across the downtime; the scenario no longer hides the change")
	}
	if observer.Before.ResourceVersion == observer.After.ResourceVersion {
		t.Errorf("resourceVersion unchanged; a persisted resourceVersion would not detect the change either")
	}
	r := a.report(t, "downtime-revert")
	if got := r.severities(); got["HIGH"] != 0 || got["MEDIUM"] != 0 || got["CRITICAL"] != 1 {
		t.Errorf("report scanned under the reverted filter: %v", got)
	}
}

// TestCachedResultsCarryNoMarker: with the cluster SBOM cache, the second
// workload's scan reused the first one's SBOM (the Job says so), matched it under
// the changed severity filter, and the report is indistinguishable in shape from
// a full scan.
func TestCachedResultsCarryNoMarker(t *testing.T) {
	a := loadAttribution(t)
	first, second := a.report(t, "sbom-first"), a.report(t, "sbom-second")
	if got := a.onlyScan(t, "sbom-second", "Job").Labels["reused-report"]; got != "true" {
		t.Errorf("second scan job reused-report = %q", got)
	}
	if got := a.onlyScan(t, "sbom-first", "Job").Labels["reused-report"]; got != "" {
		t.Errorf("first scan job reused-report = %q", got)
	}
	if got := second.severities(); got["HIGH"] != 0 || got["CRITICAL"] != 1 {
		t.Errorf("reused scan did not apply the changed filter: %v", got)
	}
	if got := first.severities(); got["MEDIUM"] == 0 {
		t.Errorf("first scan filtered: %v", got)
	}
	for k := range second.Metadata.Labels {
		if strings.Contains(k, "reuse") || strings.Contains(k, "sbom") {
			t.Errorf("reused report carries marker %s", k)
		}
	}
	if !slices.Equal(shape(first.asOperatorReport(t)), shape(second.asOperatorReport(t))) {
		t.Errorf("reused report shape differs:\n%v\n%v", shape(first.asOperatorReport(t)), shape(second.asOperatorReport(t)))
	}
}

// TestConfigurationPathsFilterSilently: every path removes exactly its findings,
// and only some of them are visible in the scanner ConfigMap at all.
func TestConfigurationPathsFilterSilently(t *testing.T) {
	a := loadAttribution(t)
	base := a.report(t, "baseline")
	sev := func(s string) map[string]int { return a.report(t, s).severities() }
	if got := sev("policy-namespace"); got["CRITICAL"] != 0 || got["HIGH"] == 0 {
		t.Errorf("namespace ignore policy: %v", got)
	}
	if got := sev("policy-workload"); got["HIGH"] != 0 || got["CRITICAL"] != 1 {
		t.Errorf("workload ignore policy (more specific than the namespace one): %v", got)
	}
	skip := a.report(t, "skip-files")
	if len(skip.Report.Findings) != 0 || skip.Report.OS["family"] != "alpine" {
		t.Errorf("skip-files annotation: %d findings, os %v", len(skip.Report.Findings), skip.Report.OS)
	}
	if !a.report(t, "hidden-before-restart").has(criticalID) {
		t.Errorf("hidden configuration applied before the operator restart")
	}
	if a.report(t, "hidden-config").has(criticalID) || len(a.report(t, "hidden-config").Report.Findings) != len(base.Report.Findings)-1 {
		t.Errorf("hidden VEX did not remove exactly %s", criticalID)
	}
	if got := sev("tenant-override"); got["HIGH"] != 0 || got["MEDIUM"] != 0 || got["CRITICAL"] != 1 {
		t.Errorf("namespace-owned scanner ConfigMap: %v", got)
	}
	// Paths outside the operator's scanner ConfigMap: at capture it held the
	// chart-default configuration, which the 1.4 support matrix accepts.
	for _, s := range []string{"skip-files", "hidden-config", "tenant-override"} {
		if got := scannerConfigReasons(a.scenarios[s].ScannerConfigAtCapture.Data); len(got) != 0 {
			t.Errorf("%s: scanner ConfigMap at capture is not the supported default: %v", s, got)
		}
	}
	if tenant := a.onlyScan(t, "tenant-override", "Pod"); tenant.Namespace != "attr-tenant" {
		t.Errorf("tenant scan Pod ran in %s", tenant.Namespace)
	}
	for _, s := range []string{"policy-namespace", "policy-workload", "skip-files", "hidden-config", "tenant-override", "downtime-revert", "sbom-second", "pending-pod"} {
		if !slices.Equal(shape(base.asOperatorReport(t)), shape(a.report(t, s).asOperatorReport(t))) {
			t.Errorf("%s: filtered report differs in shape from the baseline", s)
		}
	}
}

// configAt returns the operator-namespace scanner ConfigMap version current at
// time at, as the recorder saw it.
func (a attribution) configAt(at time.Time, t *testing.T) (configVersion, bool) {
	var current configVersion
	found := false
	for _, c := range a.configs {
		if c.Namespace == "trivy-system" && c.Name == "trivy-operator-trivy-config" && !ts(t, c.ObservedAt).After(at) {
			current, found = c, true
		}
	}
	return current, found
}

// watchedAttribution is the strongest configuration-watching rule available,
// with more access than Konstapel has: it observes the scan Job itself and every
// version of the operator's scanner ConfigMap with perfect continuity. It takes
// the configuration current when the report was written and accepts it as the
// scan configuration only if no version change was observed between the
// producing Job's creation and the report write. It returns the accepted
// configuration, or false when the window saw a change (invalidation).
func (a attribution) watchedAttribution(t *testing.T, scenario string, r attrReport) (map[string]string, bool) {
	written := ts(t, r.Report.UpdateTimestamp)
	var start time.Time
	for _, j := range a.scansOf(t, scenario, "Job") {
		if c := ts(t, j.CreationTimestamp); !c.After(written) && c.After(start) {
			start = c
		}
	}
	if start.IsZero() {
		return nil, false // no observed scan: nothing to attribute
	}
	current, ok := a.configAt(written, t)
	if !ok {
		return nil, false
	}
	// The current version appearing inside the window is a change, unless it is
	// the first version the recorder saw (it existed before observation began).
	first := true
	for _, c := range a.configs {
		if c.Namespace == "trivy-system" && c.Name == "trivy-operator-trivy-config" && ts(t, c.ObservedAt).Before(ts(t, current.ObservedAt)) {
			first = false
		}
	}
	if !first && ts(t, current.ObservedAt).After(start.Add(-2*time.Second)) {
		return nil, false
	}
	for _, c := range a.configs {
		if c.Namespace == "trivy-system" && c.Name == "trivy-operator-trivy-config" {
			if at := ts(t, c.ObservedAt); !at.Before(start.Add(-2*time.Second)) && !at.After(written) && c.ResourceVersion != current.ResourceVersion {
				return nil, false
			}
		}
	}
	return current.Data, true
}

// TestWatchingCannotEstablishProvenance is the verdict. Under perfect watching the
// rule above invalidates the reports whose scan overlapped a change (watching can
// invalidate), yet it accepts the supported default configuration for reports
// whose findings were filtered through paths the watched object does not show: a
// workload annotation, a file mounted through the operator's own settings, and a
// namespace-owned ConfigMap of the same name. Watching more objects only grows a
// model of the producer's configuration paths; it never records what the scanner
// consumed, and any path outside the model filters silently. A watched
// configuration therefore cannot establish what a scan consumed. (The downtime-revert case defeats an observer without
// continuity instead; see TestDowntimeRevertIsInvisibleToConfigurationState.)
func TestWatchingCannotEstablishProvenance(t *testing.T) {
	a := loadAttribution(t)
	baseline := a.report(t, "baseline").findingKeys()
	var wronglyAccepted, invalidated []string
	for scenario := range a.scenarios {
		r := a.report(t, scenario)
		config, accepted := a.watchedAttribution(t, scenario, r)
		filtered := !slices.Equal(r.findingKeys(), baseline)
		switch {
		case accepted && filtered && len(scannerConfigReasons(config)) == 0:
			wronglyAccepted = append(wronglyAccepted, scenario)
		case !accepted:
			invalidated = append(invalidated, scenario) // the only thing watching can do
		}
	}
	slices.Sort(wronglyAccepted)
	slices.Sort(invalidated)
	t.Logf("watching accepted the unfiltered default for filtered reports: %v; invalidated: %v", wronglyAccepted, invalidated)
	for _, want := range []string{"hidden-config", "skip-files", "tenant-override"} {
		if !slices.Contains(wronglyAccepted, want) {
			t.Errorf("%s: watching no longer attributes a filtered report to the unfiltered configuration (wrongly accepted: %v); re-examine the verdict", want, wronglyAccepted)
		}
	}
	for _, s := range []string{"late-finish", "pending-pod"} {
		if _, accepted := a.watchedAttribution(t, s, a.report(t, s)); accepted {
			t.Errorf("%s: a change inside the scan window was not detected", s)
		}
	}
}

// TestAttributionReportsUnderTheExposureRule applies the 1.4 oracle with the
// owner's 2026-12-11 rule: with filtering provenance unverified, an observed
// disallowed finding fails and an absence of findings stays incomplete. The
// skip-files report lists nothing under the supported default configuration and
// must not pass.
func TestAttributionReportsUnderTheExposureRule(t *testing.T) {
	a := loadAttribution(t)
	for scenario := range a.scenarios {
		r := a.report(t, scenario).asOperatorReport(t)
		for _, minimum := range []string{"HIGH", "CRITICAL"} {
			got := evaluateExposure(scanEvidence{report: r, scannerConfig: a.scenarios[scenario].ScannerConfigAtCapture.Data}, minimum)
			want := "incomplete"
			if disallowedFindings(r, minimum) > 0 {
				want = "fail"
			}
			if got.outcome != want || !slices.Contains(got.reasons, reasonConfigNotAtScanTime) {
				t.Errorf("%s at %s: %+v, want %s with %s", scenario, minimum, got, want, reasonConfigNotAtScanTime)
			}
		}
	}
	if got := evaluateExposure(scanEvidence{report: a.report(t, "skip-files").asOperatorReport(t), scannerConfig: a.scenarios["skip-files"].ScannerConfigAtCapture.Data}, "LOW"); got.outcome == "pass" {
		t.Errorf("skip-files report passed: %+v", got)
	}
}

// TestRetainedJobsOccupyConcurrencySlots: with the scan-job TTL the 1.3 rule
// requires, the operator no longer deletes a processed Job, and its concurrency
// limit counts every scan Job (pkg/operator/jobs/limit_checker.go). Finished
// scans therefore hold a slot until their TTL expires: these scans started only
// when the limit (3) was reached and another Job had just expired. This delays
// rescans and so bears on cadence and freshness (4.2, 4.4), not on attribution.
func TestRetainedJobsOccupyConcurrencySlots(t *testing.T) {
	a := loadAttribution(t)
	for _, scenario := range []string{"skip-files", "hidden-before-restart", "sbom-first", "sbom-second"} {
		job := a.onlyScan(t, scenario, "Job")
		created := ts(t, job.CreationTimestamp)
		alive, expiredJustBefore := 0, false
		for _, o := range a.scans {
			if o.Kind != "Job" || o.UID == job.UID || o.Namespace != "trivy-system" {
				continue
			}
			first, last := ts(t, o.FirstObservedAt), ts(t, o.LastObservedAt)
			if last.Before(created) && created.Sub(last) <= 15*time.Second {
				expiredJustBefore = true
				alive++ // it held a slot until just before this Job was created
			} else if !first.After(created.Add(-15*time.Second)) && !last.Before(created) {
				alive++
			}
			if o.Status.CompletionTime != "" && o.TTL != nil && *o.TTL != 600 {
				t.Errorf("%s: unexpected TTL %d", o.Name, *o.TTL)
			}
		}
		if !expiredJustBefore || alive < 3 {
			t.Errorf("%s: created %s with %d finished or running Jobs holding slots, expiry just before: %v", scenario, job.CreationTimestamp, alive, expiredJustBefore)
		}
	}
}

// TestChartValuesRenderFilteringPaths pins the chart 0.38.1 rendering of each
// filtering value: most become scanner ConfigMap keys, but custom scan-job
// volumes and same-namespace scan jobs live in the operator ConfigMap (read only
// at operator start), createConfig=false leaves the scanner ConfigMap to someone
// else, and valuesFromConfigMap adds operator environment from another object.
func TestChartValuesRenderFilteringPaths(t *testing.T) {
	var rendered []struct {
		Label                string `json:"label"`
		ScannerConfigChanges struct {
			Set     map[string]string `json:"set"`
			Removed []string          `json:"removed"`
		} `json:"scannerConfigChanges"`
		ScannerConfigRendered bool              `json:"scannerConfigRendered"`
		OperatorConfigChanges map[string]string `json:"operatorConfigChanges"`
		OperatorEnvFrom       []object          `json:"operatorEnvFrom"`
	}
	readJSON(t, attributionDir+"chart-values.json", &rendered)
	byLabel := map[string]int{}
	for i, r := range rendered {
		byLabel[r.Label] = i
	}
	scannerKey := map[string]string{"severity": "trivy.severity", "ignoreUnfixed": "trivy.ignoreUnfixed", "ignoreFile": "trivy.ignoreFile",
		"ignorePolicyNamespace": "trivy.ignorePolicy.attr-paths", "configFile": "trivy.configFile", "skipFiles": "trivy.skipFiles", "vulnType": "trivy.vulnType"}
	for label, key := range scannerKey {
		i, ok := byLabel[label]
		if !ok {
			t.Fatalf("chart value %s not rendered", label)
		}
		if _, set := rendered[i].ScannerConfigChanges.Set[key]; !set || len(rendered[i].OperatorConfigChanges) != 0 {
			t.Errorf("%s: scanner key %s not set, or operator ConfigMap changed: %+v", label, key, rendered[i])
		}
	}
	for label, key := range map[string]string{"customVolumes": "scanJob.customVolumes", "scanJobsInSameNamespace": "vulnerabilityReports.scanJobsInSameNamespace"} {
		r := rendered[byLabel[label]]
		if _, set := r.OperatorConfigChanges[key]; !set || len(r.ScannerConfigChanges.Set) != 0 {
			t.Errorf("%s: want only operator ConfigMap key %s, got %+v", label, key, r)
		}
	}
	if rendered[byLabel["createConfigFalse"]].ScannerConfigRendered {
		t.Errorf("createConfig=false still renders the scanner ConfigMap")
	}
	if n := len(rendered[byLabel["valuesFromConfigMap"]].OperatorEnvFrom); n != 2 {
		t.Errorf("valuesFromConfigMap: %d envFrom sources, want 2", n)
	}
}
