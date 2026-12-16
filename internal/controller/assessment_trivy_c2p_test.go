package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"
	"github.com/oscal-compass/oscal-sdk-go/extensions"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// C2P conversion of Trivy packages through the shared record path
// (add-trivy-vulnerability-assessment task 5.1, design Decision 5). A
// Trivy package is provider record version 3 with its capture; the
// konstapel-provider plugin's dispatch (c2p.Provider) converts it as
// continuous export (collector.Export) converted it: the record's
// host-built scope view and the stored evaluation, once the installed
// pure evaluator, trivy.Evaluate, has recomputed that evaluation from the
// package alone. Every test writes with Trivy in a test registry; the
// production registry installs the Trivy package reader only (task 3.14)
// and converts supported Trivy packages to the same results.

// trivyPolicy is the C2P policy of the two Trivy checks.
func trivyPolicy() policy.Policy {
	return policy.Policy{{Rule: extensions.Rule{ID: "trivy-image-checks"},
		Checks: []extensions.Check{{ID: trivyCoverage}, {ID: trivyExposure}}}}
}

// noCollect is Trivy's in-tree implementation for conversion: any
// collection, which would read reports from a cluster, counts as a call.
type noCollect struct {
	trivy.Reporting
	calls *atomic.Int32
}

func (n noCollect) Collect(context.Context, provider.ReportingCollection, provider.Sources) (json.RawMessage, []string, error) {
	n.calls.Add(1)
	return nil, nil, errors.New("conversion collected")
}

// netTrap counts every HTTP request: the kubeconfig and the proxies of
// the environment point at it, so a cluster, registry or scanner request
// from the conversion reaches it.
func netTrap(t *testing.T) *atomic.Int64 {
	t.Helper()
	hits := &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "no network access is expected", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: trap\n  cluster:\n    server: %s\ncontexts:\n- name: trap\n  context:\n    cluster: trap\n    user: trap\ncurrent-context: trap\nusers:\n- name: trap\n  user: {}\n", srv.URL)
	if err := os.WriteFile(kubeconfig, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kubeconfig)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, srv.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	return hits
}

// convertedSubject is what a C2P subject of a Trivy package claims.
type convertedSubject struct {
	Result, State, Outcome, Reason string
	Reasons                        []string
}

// converted is the plugin's GetResults by check and workload UID.
func converted(t *testing.T, r policy.PVPResult) map[string]convertedSubject {
	t.Helper()
	out := map[string]convertedSubject{}
	for _, o := range r.ObservationsByCheck {
		for _, s := range o.Subjects {
			c := convertedSubject{Result: s.Result.String(), Reason: s.Reason, Reasons: []string{}}
			var uid string
			for _, p := range s.Props {
				switch p.Name {
				case "evidence-state":
					c.State = p.Value
				case "source-outcome":
					c.Outcome = p.Value
				case "resource-uid":
					uid = p.Value
				case "evaluator-reason":
					c.Reasons = append(c.Reasons, p.Value)
				}
			}
			out[o.CheckID+" "+uid] = c
		}
	}
	return out
}

// packagedSubjects is what the package's OSCAL assessment results record,
// in the same form.
func packagedSubjects(t *testing.T, dir string) map[string]convertedSubject {
	t.Helper()
	var doc assessment.Object
	if err := assessment.Read(filepath.Join(dir, "assessment-results.json"), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]convertedSubject{}
	results, _ := assessment.At(doc, "assessment-results", "results").([]any)
	for _, r := range results {
		obs, _ := assessment.Map(r)["observations"].([]any)
		for _, o := range obs {
			var check string
			props, _ := assessment.Map(o)["props"].([]any)
			for _, p := range props {
				if m := assessment.Map(p); m["name"] == "assessment-check-id" {
					check = assessment.Str(m["value"])
				}
			}
			subjects, _ := assessment.Map(o)["subjects"].([]any)
			for _, s := range subjects {
				c := convertedSubject{Reasons: []string{}}
				var uid string
				props, _ := assessment.Map(s)["props"].([]any)
				for _, p := range props {
					m := assessment.Map(p)
					v := assessment.Str(m["value"])
					switch m["name"] {
					case "result":
						c.Result = v
					case "evidence-state":
						c.State = v
					case "source-outcome":
						c.Outcome = v
					case "reason":
						c.Reason = v
					case "resource-uid":
						uid = v
					case "evaluator-reason":
						c.Reasons = append(c.Reasons, v)
					}
				}
				out[check+" "+uid] = c
			}
		}
	}
	return out
}

// payloadOf is the package's retained Trivy payload.
func payloadOf(t *testing.T, dir string, reg *provider.Registry) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(raw, reg)
	if err != nil {
		t.Fatal(err)
	}
	return doc.Payload
}

// deciding are the reasons of an exposure observation that name a
// container whose report lists a finding at or above the threshold. Under
// owner decision A the finding of a payload version 1 report decides no
// failure (design open point O1): it is kept in the reasons beside its
// blocking reason (trivy.UnverifiedFindingLabel).
func deciding(reasons []string) []string {
	return slices.DeleteFunc(slices.Clone(reasons), func(r string) bool { return !strings.Contains(r, ": reported; freshness unverified: ") })
}

// cleanTrivyReports are correct reports with no finding for every
// container.
func cleanTrivyReports(e *trivyEnv) []client.Object {
	at := e.updated()
	return []client.Object{
		vulnReport("team-a", "replicaset-web-1-app", "web-1", "rs-uid-dep-a", "app", inTreeDigestA, at),
		vulnReport("team-a", "replicaset-web-1-setup", "web-1", "rs-uid-dep-a", "setup", inTreeDigestInit, at),
		vulnReport("team-b", "replicaset-web-1-app", "web-1", "rs-uid-dep-b", "app", inTreeDigestA, at),
	}
}

// The plugin converts a Trivy package from its files alone, and the
// result is trivy.Evaluate's on the package's frozen inputs: for each
// workload and check, the evidence state, the outcome and every reason of
// the evaluation, as evaluator-reason properties in order. An exposure
// observation names the containers that report a finding, in its reason
// and its properties, beside the containers that lack evidence. Under owner
// decision A no payload version 1 report is usable evidence (design open
// point O1), so no exposure fails: each finding at or above the threshold
// is kept in the reason and the properties of an unresolved exposure,
// with the container that reported it. The results are
// the ones continuous export packaged in the OSCAL assessment results and
// the direct conversion of the record's view and stored evaluation.
// Nothing is a pass: payload version 1 records no scan provenance (seam
// row 13). Generate is refused. The conversion collects nothing, makes no
// cluster call and no network request.
func TestTrivyPackageConvertsThroughTheSharedRecordPath(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		reports   func(e *trivyEnv) []client.Object
		namespace string
		kept      int
	}{
		"binding":   {kept: 2},
		"namespace": {namespace: "team-a", kept: 1},
		"failure beside missing evidence": {reports: func(e *trivyEnv) []client.Object {
			return []client.Object{vulnReport("team-a", "replicaset-web-1-app", "web-1", "rs-uid-dep-a", "app", inTreeDigestA, e.updated(), trivyVuln{"CVE-1", "HIGH"}),
				vulnReport("team-b", "replicaset-web-1-app", "web-1", "rs-uid-dep-b", "app", inTreeDigestA, e.updated())}
		}, kept: 1},
		"clean reports": {reports: cleanTrivyReports},
	} {
		t.Run(name, func(t *testing.T) {
			reg := trivyRunRegistry(t, nil)
			e := newTrivyEnv(t, reg, trivyOptions{})
			if tc.reports != nil {
				for _, o := range defaultTrivyReports(e.updated()) {
					if err := e.c.Delete(ctx, o); err != nil {
						t.Fatal(err)
					}
				}
				for _, o := range tc.reports(e) {
					if err := e.c.Create(ctx, o); err != nil {
						t.Fatal(err)
					}
				}
			}
			var run string
			if tc.namespace != "" {
				run = e.namespaceRun(tc.namespace)
			} else {
				run = e.started()
			}
			r, dir := e.published(run)
			if dir == "" {
				t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
			}
			rec := inTreeRecordOf(t, dir)

			// What trivy.Evaluate says on the package's frozen inputs.
			ev, err := trivy.Evaluate(rec.Input(payloadOf(t, dir, reg)))
			if err != nil {
				t.Fatal(err)
			}
			as, err := external.AssessInTree(rec.Inventory, rec.EvaluatedAt, ev)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]convertedSubject{}
			kept := 0
			for _, res := range as.Results {
				w := convertedSubject{Result: policy.ResultError.String(), State: string(res.State), Reason: string(res.State), Reasons: slices.Clone(res.Reasons)}
				if len(res.Reasons) > 0 {
					w.Reason = string(res.State) + ": " + strings.Join(res.Reasons, "; ")
				}
				if res.State == collector.Attributable || res.Outcome != "" {
					t.Fatalf("payload version 1 evidence decided %+v", res)
				}
				if len(deciding(res.Reasons)) > 0 {
					if res.Check != trivyExposure || res.State != collector.Unresolved {
						t.Fatalf("kept finding in %+v", res)
					}
					kept++
				}
				if len(w.Reason) > 512 {
					w.Reason = w.Reason[:509] + "..."
				}
				want[res.Check+" "+res.Subject] = w
			}
			if kept != tc.kept {
				t.Fatalf("%d exposures keep a finding, want %d: %+v", kept, tc.kept, as.Results)
			}

			// The plugin's conversion, with a registry whose Trivy
			// implementation cannot collect.
			calls := &atomic.Int32{}
			convReg := trivyRunRegistry(t, noCollect{calls: calls})
			cluster := recordCalls(e.assessEnv)
			hits := netTrap(t)
			t.Chdir(t.TempDir())
			p := &c2p.Provider{Readers: convReg}
			if err := p.Configure(ctx, map[string]string{"capture": filepath.Join(dir, collector.CaptureFile)}); err != nil {
				t.Fatal(err)
			}
			got, err := p.GetResults(ctx, trivyPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Generate(ctx, trivyPolicy()); err == nil || !strings.Contains(err.Error(), "never regenerated") {
				t.Fatalf("a frozen Trivy package was regenerated: %v", err)
			}
			switch {
			case calls.Load() != 0:
				t.Fatalf("the conversion collected %d times", calls.Load())
			case hits.Load() != 0:
				t.Fatalf("the conversion made %d network requests", hits.Load())
			case len(cluster.lists) != 0 || len(cluster.writes) != 0:
				t.Fatalf("the conversion reached the cluster: %v %v", cluster.lists, cluster.writes)
			}

			subjects := converted(t, got)
			if len(subjects) != len(want) {
				t.Fatalf("%d converted subjects, want %d", len(subjects), len(want))
			}
			for k, w := range want {
				g, ok := subjects[k]
				if !ok {
					t.Fatalf("%s is not converted", k)
				}
				if g.Result == policy.ResultPass.String() {
					t.Fatalf("%s converted as a pass", k)
				}
				if g.Result != w.Result || g.State != w.State || g.Outcome != w.Outcome || g.Reason != w.Reason || !slices.Equal(g.Reasons, w.Reasons) {
					t.Fatalf("%s:\n%+v\nwant\n%+v", k, g, w)
				}
				for _, d := range deciding(w.Reasons) {
					container := d[:strings.Index(d, " (")]
					if !strings.Contains(g.Reason, container) {
						t.Errorf("%s: the reason does not name the deciding %s", k, container)
					}
				}
			}
			if tc.namespace != "" {
				for k, g := range subjects {
					for _, r := range g.Reasons {
						if strings.Contains(r, "team-b") || strings.Contains(r, "other/") {
							t.Errorf("%s names a sibling namespace: %s", k, r)
						}
					}
				}
			}
			if pk := packagedSubjects(t, dir); len(pk) != len(subjects) {
				t.Fatalf("%d packaged subjects, want %d", len(pk), len(subjects))
			} else {
				for k, g := range subjects {
					if w := pk[k]; w.Result != g.Result || w.State != g.State || w.Outcome != g.Outcome || w.Reason != g.Reason || !slices.Equal(w.Reasons, g.Reasons) {
						t.Fatalf("%s packaged\n%+v\nconverted\n%+v", k, w, g)
					}
				}
			}

			// The direct conversion of the record's view and the stored
			// evaluation, as export dispatched it.
			stored, err := rec.Derive()
			if err != nil {
				t.Fatal(err)
			}
			direct := &collector.SnapshotProvider{Snapshot: collector.Snapshot{Capture: rec.View, Evaluation: stored, EvaluatorReasons: true}}
			if err := direct.Configure(ctx, nil); err != nil {
				t.Fatal(err)
			}
			d, err := direct.GetResults(ctx, trivyPolicy())
			if err != nil {
				t.Fatal(err)
			}
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(d)
			if string(a) != string(b) {
				t.Fatalf("the dispatch's results are not the direct conversion's\n%s\n%s", a, b)
			}

			// The production plugin (nil Readers: installed.Registry(),
			// which installs the Trivy package reader only, task 3.14)
			// converts the test-written package to the same results. The
			// package is a synthetic reader fixture, not evidence that
			// real Trivy assessments are ready.
			prod := &c2p.Provider{}
			if err := prod.Configure(ctx, map[string]string{"capture": filepath.Join(dir, collector.CaptureFile)}); err != nil {
				t.Fatalf("the production plugin does not convert the package: %v", err)
			}
			pr, err := prod.GetResults(ctx, trivyPolicy())
			if err != nil {
				t.Fatal(err)
			}
			if c, _ := json.Marshal(pr); string(c) != string(a) {
				t.Fatalf("the production conversion differs\n%s\n%s", c, a)
			}
			if err := prod.Generate(ctx, trivyPolicy()); err == nil || !strings.Contains(err.Error(), "never regenerated") {
				t.Fatalf("the production plugin regenerated a frozen Trivy package: %v", err)
			}
			if calls.Load() != 0 || hits.Load() != 0 || len(cluster.lists) != 0 || len(cluster.writes) != 0 {
				t.Fatalf("the production conversion collected (%d), made requests (%d) or reached the cluster (%v %v)", calls.Load(), hits.Load(), cluster.lists, cluster.writes)
			}
		})
	}
}

// What the conversion cannot read is an explicit error, never a guessed
// or empty result: a registry without Trivy, another contract version,
// another payload or evaluator version (in a test registry, and in a
// package that the production reader of payload version 1 and evaluator
// version 1 reads, task 3.14), no in-tree implementation, an unknown
// record version and a capture under another name. A package whose record and
// stored evaluation claim an exposure pass is refused, because
// trivy.Evaluate does not reproduce it: the plugin never presents a pass
// the evaluator did not make. A failed Configure leaves nothing
// configured.
func TestTrivyConversionRefusesWhatItCannotRead(t *testing.T) {
	ctx := context.Background()
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	r, dir := e.published(e.started())
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	with := func(f func(d *provider.Descriptor), impl provider.Reporting) *provider.Registry {
		d := trivy.Descriptor()
		f(&d)
		out, err := provider.New(kyverno.Contract, kyverno.Descriptor(), d)
		if err != nil {
			t.Fatal(err)
		}
		if impl != nil {
			if out, err = out.WithReporting(map[string]provider.Reporting{d.Contract(): impl}); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	kyvernoOnly, err := provider.New(kyverno.Contract, kyverno.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	copyOf := func(t *testing.T) string {
		t.Helper()
		out := filepath.Join(t.TempDir(), "package")
		if err := os.CopyFS(out, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, tc := range map[string]struct {
		readers collector.CaptureReaders
		edit    func(t *testing.T, dir string) string
		want    string
	}{
		"a registry without Trivy": {kyvernoOnly, nil, "is not installed"},
		"production, another evaluator version": {nil, func(t *testing.T, dir string) string {
			otherEvaluator(t, dir, reg)
			return filepath.Join(dir, collector.CaptureFile)
		}, "evaluator version"},
		"production, another payload version": {nil, func(t *testing.T, dir string) string {
			otherPayloadVersion(t, dir, reg)
			return filepath.Join(dir, collector.CaptureFile)
		}, "konstapel-trivy/v1"},
		"another contract version":  {with(func(d *provider.Descriptor) { d.Version = 2 }, trivy.Reporting{}), nil, "konstapel-trivy/v1 is not installed"},
		"another evaluator version": {with(func(d *provider.Descriptor) { d.EvaluatorVersion = 2 }, trivy.Reporting{}), nil, "evaluator version"},
		"another payload version": {with(func(d *provider.Descriptor) { d.Capture = provider.CaptureCompatibility{Write: 2, Read: []int{2}} }, trivy.Reporting{}),
			nil, "not 1"},
		"no in-tree implementation": {with(func(*provider.Descriptor) {}, nil), nil, provider.ErrNoReporting.Error()},
		"an unknown record version": {reg, func(t *testing.T, dir string) string {
			raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			m["version"] = 4
			b, _ := json.MarshalIndent(m, "", "  ")
			intreetest.RewriteFile(t, dir, collector.RegisteredRecordFile, b)
			return filepath.Join(dir, collector.CaptureFile)
		}, "has no C2P conversion"},
		"a capture under another name": {reg, func(t *testing.T, dir string) string {
			raw, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "trivy-capture.json")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			return path
		}, "converted as its package's capture.json"},
		"a recorded exposure pass": {reg, func(t *testing.T, dir string) string {
			// The record (written compactly, as the run writes it) and
			// its stored evaluation both claim the pass.
			// No payload version 1 exposure is attributable (owner
			// decision A, design open point O1): the edit turns an
			// unresolved exposure into an attributable pass.
			rec := inTreeRecordOf(t, dir)
			passed := false
			for i, res := range rec.Results {
				if res.Check == trivyExposure && res.State == collector.Unresolved && !passed {
					at := rec.EvaluatedAt
					rec.Results[i].State, rec.Results[i].Outcome, rec.Results[i].Evaluated, passed = collector.Attributable, "pass", &at, true
				}
			}
			if !passed {
				t.Fatal("no unresolved exposure to turn into a pass")
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			intreetest.RewriteFile(t, dir, collector.RegisteredRecordFile, raw)
			stored, err := rec.Derive()
			if err != nil {
				t.Fatal(err)
			}
			if stored.Outcomes.Pass != 1 {
				t.Fatalf("the edited evaluation has %d passes", stored.Outcomes.Pass)
			}
			raw, err = json.MarshalIndent(stored, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			intreetest.RewriteFile(t, dir, collector.EvaluationFile, append(raw, '\n'))
			return filepath.Join(dir, collector.CaptureFile)
		}, "not the provider record's results"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, collector.CaptureFile)
			if tc.edit != nil {
				path = tc.edit(t, copyOf(t))
			}
			p := &c2p.Provider{Readers: tc.readers}
			err := p.Configure(ctx, map[string]string{"capture": path})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Configure: %v, want an error naming %q", err, tc.want)
			}
			if tc.edit == nil && !errors.Is(err, collector.ErrUnsupportedCapture) {
				t.Fatalf("not an unsupported capture: %v", err)
			}
			if _, err := p.GetResults(ctx, trivyPolicy()); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("converted after a failed Configure: %v", err)
			}
		})
	}
}
