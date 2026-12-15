package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/download"
	"github.com/backend-bunny/Konstapel/internal/evidencesign"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest/intreetest"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/publication/fake"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/s3store/s3fake"
)

// Trivy packages on the shared record path (add-trivy-vulnerability-
// assessment task 5.5, design Decision 5). A Trivy run packages provider
// record version 3 (tasks 3.4 and 3.9), and the existing publication path
// publishes it: the run's pinned destination (publication.Publisher), its
// Required signing intent, the binding's retention and the verified
// download, with no Trivy-specific publication code. Record validation
// (s3store.ValidatePackageWith, task 3.7) validates the package with the
// Trivy extractor for namespace disclosure, and offline replay (task 3.8)
// recomputes it. Every test installs Trivy in a test registry; the
// production registry installs neither its descriptor nor its in-tree
// implementation and refuses every Trivy package (TestProductionRefusesTrivyPackages).

// publishedTrivyEnv is a trivyEnv whose runs pin the destination
// "primary", which requires signing with the key in Secret "signing-a".
// The binding retains its packages for 24h.
type publishedTrivyEnv struct {
	*trivyEnv
	store *fake.Publisher
	fp    string
}

func newPublishedTrivyEnv(t *testing.T, reg *provider.Registry) *publishedTrivyEnv {
	t.Helper()
	e := newTrivyEnv(t, reg, trivyOptions{assessment: &v1alpha1.BindingAssessment{CollectionTimeout: "5m", Retention: "24h"}})
	ctx := context.Background()
	key, fp := signingKeySecret(t, "signing-a", "pw-a")
	ed := evidenceDestination("primary", true)
	ed.Spec.Signing = requiredSigning("signing-a")
	status := ed.Status
	ed.Status = v1alpha1.EvidenceDestinationStatus{}
	for _, obj := range []client.Object{key, ed, defaultDestination("primary", "uid-primary")} {
		if err := e.c.Create(ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	ed.Status = status
	if err := e.c.Status().Update(ctx, ed); err != nil {
		t.Fatal(err)
	}
	store := fake.New(func() time.Time { return e.now })
	dp := &DestinationPublishers{Reader: e.c, New: func(context.Context, s3store.Destination, client.Reader, string) (publication.Publisher, error) {
		return store, nil
	}}
	e.rr.Runtime.Publisher, e.ar.Runtime.Publisher = nil, nil
	e.rr.Runtime.Destinations, e.ar.Runtime.Destinations = dp, dp
	return &publishedTrivyEnv{trivyEnv: e, store: store, fp: fp}
}

// completed steps a run to its publication and requires a signed
// completion on the pinned destination under the binding's retention.
func (e *publishedTrivyEnv) completed(name string) *v1alpha1.AssessmentRun {
	e.t.Helper()
	e.step(name)
	r := e.run(name)
	p := r.Status.Publication
	switch {
	case r.Status.Phase != v1alpha1.RunCompleted || p == nil:
		e.t.Fatalf("not completed: %s %s", r.Status.Phase, js(r.Status.Conditions))
	case r.Status.Destination == nil || r.Status.Destination.UID != "uid-primary":
		e.t.Fatalf("destination %s", js(r.Status.Destination))
	case p.Signature == nil || p.Signature.KeyFingerprint != e.fp || r.Status.SigningIntent == nil || r.Status.SigningIntent.Mode != v1alpha1.SigningRequired ||
		r.Status.SigningIntent.ArchiveSHA256 != p.PackageSHA256:
		e.t.Fatalf("not signed under %s: %s %s", e.fp, js(p.Signature), js(r.Status.SigningIntent))
	case p.Retention == nil || p.Retention.Duration != "24h0m0s" || p.PublishedAt == nil || p.ExpiresAt == nil ||
		!p.ExpiresAt.Time.Equal(p.PublishedAt.Add(24*time.Hour)):
		e.t.Fatalf("retention %s", js(p))
	}
	return r
}

// trivyReviews grants every request to one user: these tests verify the
// served bytes, not authorization (internal/download owns that).
type trivyReviews struct{}

func (trivyReviews) Authenticate(context.Context, string) (authnv1.UserInfo, error) {
	return authnv1.UserInfo{Username: "auditor"}, nil
}

func (trivyReviews) Authorize(context.Context, authnv1.UserInfo, authzv1.ResourceAttributes) (bool, error) {
	return true, nil
}

// get serves path through the existing download service with the run's
// pinned destination.
func (e *publishedTrivyEnv) get(path string) *httptest.ResponseRecorder {
	e.t.Helper()
	srv := &download.Server{Reader: e.c, Reviews: trivyReviews{}, TempDir: e.t.TempDir(), Now: func() time.Time { return e.now },
		PublisherFor: func(context.Context, *v1alpha1.AssessmentRun) (publication.Publisher, error) { return e.store, nil }}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

// downloaded downloads a run's package and its signature through the
// download service (base is the run's or the request's route without its
// last segment), verifies the signature for the archive under the run's
// pinned key, and returns the unpacked package.
func (e *publishedTrivyEnv) downloaded(r *v1alpha1.AssessmentRun, base, query string) string {
	e.t.Helper()
	w := e.get(base + "/download" + query)
	if w.Code != http.StatusOK || w.Header().Get("X-Konstapel-Signing") != "signed" || w.Header().Get("X-Konstapel-Signing-Key") != e.fp {
		e.t.Fatalf("download: %d %s %v", w.Code, w.Body.String(), w.Header())
	}
	archive := w.Body.Bytes()
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != r.Status.Publication.PackageSHA256 || w.Header().Get("X-Konstapel-Descriptor-SHA256") != r.Status.DescriptorSHA256 {
		e.t.Fatal("the downloaded archive is not the run's receipt")
	}
	s := e.get(base + "/signature" + query)
	if s.Code != http.StatusOK {
		e.t.Fatalf("signature: %d %s", s.Code, s.Body.String())
	}
	key, err := evidencesign.ParsePublicKey([]byte(r.Status.SigningIntent.Key.PublicKey))
	if err != nil {
		e.t.Fatal(err)
	}
	var digest evidencesign.ArchiveDigest
	copy(digest[:], sum[:])
	if _, err := evidencesign.Verify(s.Body.Bytes(), digest, key); err != nil {
		e.t.Fatalf("the downloaded signature does not verify: %v", err)
	}
	dir := unpackFake(e.t, archive)
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		e.t.Fatal(err)
	}
	if d.Digest() != r.Status.DescriptorSHA256 {
		e.t.Fatal("the downloaded descriptor is not the run's")
	}
	if err := publication.VerifyDir(dir, d); err != nil {
		e.t.Fatalf("the downloaded files do not match the inventory: %v", err)
	}
	return dir
}

// expired moves the clock past a run's recorded expiry and requires the
// existing retention to delete its storage, after which it is not served.
func (e *publishedTrivyEnv) expired(r *v1alpha1.AssessmentRun, path string) {
	e.t.Helper()
	e.now = r.Status.Publication.ExpiresAt.Add(time.Second)
	e.step(r.Name)
	got := e.run(r.Name)
	if p := got.Status.Publication; p.Phase != "Deleted" || p.Cleanup.State != "Deleted" || e.store.Calls(fake.OpDelete) == 0 {
		e.t.Fatalf("retention: %s", js(p))
	}
	if _, _, err := e.store.Open(context.Background(), e.ref(got)); err == nil {
		e.t.Fatal("an expired package is still stored")
	}
	if w := e.get(path); w.Code != http.StatusGone {
		e.t.Fatalf("an expired package was served: %d", w.Code)
	}
}

// refusedByProduction requires the production registry to refuse a Trivy
// package in storage validation and replay, explicitly as an unsupported
// capture.
func refusedByProduction(t *testing.T, dir string) {
	t.Helper()
	if _, err := s3store.ValidatePackage(dir); !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), trivy.Contract) {
		t.Fatalf("production storage validation: %v", err)
	}
	if _, err := c2p.ReplayPackage(dir); !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), trivy.Contract) {
		t.Fatalf("production replay: %v", err)
	}
}

// replayedAway replays a downloaded package after the run's sources are
// gone: the reports are deleted and the staging, which holds the content
// cache's frozen bundle, is evicted. The replay must recompute the stored
// evaluation (Recomputed), and nothing passes.
func (e *publishedTrivyEnv) replayedAway(dir string) c2p.Replay {
	e.t.Helper()
	for _, o := range defaultTrivyReports(e.updated()) {
		_ = e.c.Delete(context.Background(), o)
	}
	if err := os.RemoveAll(e.rr.Runtime.StagingDir); err != nil {
		e.t.Fatal(err)
	}
	rp := replayed(e.t, dir, e.reg)
	if rp.Stored.Outcomes.Pass != 0 || rp.Recomputed.Outcomes.Pass != 0 {
		e.t.Fatalf("a Trivy replay passes: %+v %+v", rp.Stored.Outcomes, rp.Recomputed.Outcomes)
	}
	return rp
}

// explained requires each workload's exposure observation to fail with
// the reason of each container that decided it, and its coverage
// observation to stay unresolved, in the stored and the recomputed
// evaluation alike.
func explained(t *testing.T, rp c2p.Replay, namespaces ...string) {
	t.Helper()
	for _, ev := range []collector.Evaluation{rp.Stored, *rp.Recomputed} {
		fails := 0
		for _, o := range ev.Observations {
			switch {
			case o.State == collector.Attributable && o.Outcome == "fail":
				fails++
				for _, ns := range namespaces {
					if strings.Contains(strings.Join(o.Reasons, "\n"), "of Pod "+ns+"/") &&
						!slices.ContainsFunc(o.Reasons, func(s string) bool {
							return strings.Contains(s, "regular container app of Pod "+ns+"/web-1-x") && strings.Contains(s, "fails: 1 findings at or above Medium (CVE-1)")
						}) {
						t.Fatalf("the exposure observation does not name its deciding container: %+v", o)
					}
				}
			case o.State == collector.Attributable:
				t.Fatalf("an attributable observation that does not fail: %+v", o)
			}
		}
		if fails != len(namespaces) || ev.Outcomes.Fail != len(namespaces) || ev.Outcomes.Pass != 0 {
			t.Fatalf("%d failing observations, outcomes %+v; want one failing workload per namespace %v", fails, ev.Outcomes, namespaces)
		}
	}
}

// A scheduled Trivy run's binding package and a namespace request's
// package go through the existing publication path unchanged: committed
// on the pinned destination with a signature that verifies under the
// pinned key and the binding's retention, served by the download service
// after its size, digest and signature checks, schema-valid OSCAL with
// its references closed, its scope metadata retained, and valid under
// record validation with the Trivy extractor. Offline replay of the
// downloaded package after report deletion and content-cache eviction
// recomputes the stored evaluation and the per-workload aggregate with
// its container explanation, and never a pass. The production registry
// refuses both packages. At expiry the existing retention deletes them.
func TestTrivyPackagesPublishThroughTheSharedPath(t *testing.T) {
	t.Run("binding", func(t *testing.T) {
		e := newPublishedTrivyEnv(t, trivyRunRegistry(t, nil))
		r := e.completed(e.started())
		base := "/v1/assessmentruns/" + string(r.UID)
		dir := e.downloaded(r, base, "")
		d, err := s3store.ValidatePackageWith(dir, e.reg)
		if err != nil {
			t.Fatal(err)
		}
		if d.PackageKind != publication.KindAssessment || d.Scope.Kind != publication.ScopeBinding || d.Scope.Request != nil ||
			d.Run != e.ref(r) || d.Evidence.Expected != 4 || d.Outcomes.Pass != 0 || d.Outcomes.Fail != 2 {
			t.Fatalf("descriptor %s %+v %+v %+v", d.PackageKind, d.Scope, d.Evidence, d.Outcomes)
		}
		schemaValid(t, dir)
		if rec := inTreeRecordOf(t, dir); rec.Provider.Contract != trivy.Contract || rec.Uncaptured != nil {
			t.Fatalf("record %+v", rec.Provider)
		}
		refusedByProduction(t, dir)
		explained(t, e.replayedAway(dir), "team-a", "team-b")
		e.expired(r, base+"/download")
	})
	t.Run("namespace", func(t *testing.T) {
		e := newPublishedTrivyEnv(t, trivyRunRegistry(t, nil))
		e.completed(e.started())
		q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "nightly", UID: "uid-request", CreationTimestamp: metav1.NewTime(e.now)},
			Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
		if err := e.c.Create(context.Background(), q); err != nil {
			t.Fatal(err)
		}
		e.assess("rep")
		st := e.requestStatus("team-a", "nightly")
		if st.Run == nil {
			t.Fatalf("request not admitted: %+v", st)
		}
		e.step(st.Run.Name)
		r := e.completed(st.Run.Name)
		if st = e.requestStatus("team-a", "nightly"); st.Phase != v1alpha1.RequestCompleted || st.ArtifactRef != r.Status.Publication.PublicationID {
			t.Fatalf("request %+v", st)
		}
		base := "/v1/namespaces/team-a/assessmentrequests/nightly"
		dir := e.downloaded(r, base, "?uid=uid-request")
		d, err := s3store.ValidatePackageWith(dir, e.reg)
		if err != nil {
			t.Fatal(err)
		}
		if d.PackageKind != publication.KindAssessment || d.Scope.Kind != publication.ScopeNamespace || d.Scope.Request == nil ||
			d.Scope.Request.Namespace != "team-a" || d.Scope.Request.NamespaceUID != "uid-team-a" || d.Scope.Request.Name != "nightly" ||
			d.Evidence.Expected != 2 || d.Outcomes.Pass != 0 || d.Outcomes.Fail != 1 {
			t.Fatalf("descriptor %s %+v %+v %+v", d.PackageKind, d.Scope, d.Evidence, d.Outcomes)
		}
		schemaValid(t, dir)
		// Namespace disclosure through the Trivy extractor: the capture
		// is the extract of team-a, and no file names a sibling.
		raw, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
		doc, err := collector.ReadCapture(raw, e.reg)
		if err != nil {
			t.Fatal(err)
		}
		x := collector.NamespaceExtractors{{Provider: trivy.Contract, Version: trivy.CaptureVersion}: trivy.Reporting{}.Extractor(trivy.CaptureVersion)}
		if err := doc.ValidateNamespace(projection.Scope{Name: "team-a", UID: "uid-team-a"}, x); err != nil {
			t.Fatal(err)
		}
		entries, _ := os.ReadDir(dir)
		for _, f := range entries {
			if f.IsDir() {
				continue
			}
			b, _ := os.ReadFile(filepath.Join(dir, f.Name()))
			for _, leak := range []string{"team-b", "uid-dep-b", "uid-team-b", "uid-dep-other", "uid-other"} {
				if bytes.Contains(b, []byte(leak)) {
					t.Errorf("%s discloses %q", f.Name(), leak)
				}
			}
		}
		refusedByProduction(t, dir)
		explained(t, e.replayedAway(dir), "team-a")
		e.expired(r, base+"/download?uid=uid-request")
	})
}

// A Trivy run that cannot export an assessment publishes an explicit
// Diagnostic through the same path: a run whose collection window passed
// reads nothing, and its Diagnostic package (CollectionIncomplete, no
// capture) is signed, served, validated and replayed as Unavailable,
// never as a result. A run whose in-process evaluation fails ends
// ExportFailed and commits nothing (design Decision 5, choice 10).
func TestTrivyExportFailuresAreExplicit(t *testing.T) {
	t.Run("diagnostic package", func(t *testing.T) {
		e := newPublishedTrivyEnv(t, trivyRunRegistry(t, nil))
		name := e.started()
		e.now = e.now.Add(5*time.Minute + time.Second)
		r := e.completed(name)
		dir := e.downloaded(r, "/v1/assessmentruns/"+string(r.UID), "")
		d, err := s3store.ValidatePackageWith(dir, e.reg)
		if err != nil {
			t.Fatal(err)
		}
		if d.PackageKind != publication.KindDiagnostic || d.Evidence.Attributable != 0 {
			t.Fatalf("descriptor %s %+v", d.PackageKind, d.Evidence)
		}
		wantDiagnostic(t, dir, external.StopDeadline)
		rp, err := c2p.ReplayPackageWith(dir, e.reg)
		if err != nil || rp.Status != c2p.Unavailable || rp.Recomputed != nil || !errors.Is(rp.Reason, collector.ErrReevaluationUnavailable) ||
			rp.Stored.Outcomes.Pass != 0 {
			t.Fatalf("replay %s %v: %v", rp.Status, rp.Reason, err)
		}
		refusedByProduction(t, dir)
	})
	t.Run("evaluation failure", func(t *testing.T) {
		e := newPublishedTrivyEnv(t, trivyRunRegistry(t, failingEvaluation{trivy.Reporting{}}))
		name := e.started()
		e.step(name)
		r := e.run(name)
		c := findCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
		if r.Status.Phase != v1alpha1.RunFailed || c == nil || c.Reason != "ExportFailed" || r.Status.Publication != nil ||
			e.store.Commits() != 0 || e.store.Calls(fake.OpStage) != 0 {
			t.Fatalf("phase %s publication %s condition %s, %d commits", r.Status.Phase, js(r.Status.Publication), js(c), e.store.Commits())
		}
	})
}

// failingEvaluation is Trivy's in-tree implementation with an evaluator
// that fails.
type failingEvaluation struct{ provider.Reporting }

func (failingEvaluation) Evaluate(provider.ReportingInput) (provider.ReportingEvaluation, error) {
	return provider.ReportingEvaluation{}, errors.New("the evaluator failed")
}

func findCondition(cs []metav1.Condition, t string) *metav1.Condition {
	for i := range cs {
		if cs[i].Type == t {
			return &cs[i]
		}
	}
	return nil
}

// A tampered Trivy package is refused by record validation and by offline
// replay, with the test registry that installs Trivy. Each edit keeps the
// file inventory consistent (intreetest.RewriteFile), so the refusal comes
// from the record path's own checks, except the one edit that leaves the
// inventory as it was.
func TestTamperedTrivyPackagesAreRefused(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	r, src := e.published(e.started())
	if src == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	raw, err := os.ReadFile(filepath.Join(src, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(raw, reg)
	if err != nil {
		t.Fatal(err)
	}
	header, payload := doc.Header, []byte(doc.Payload)
	pass := func(r *external.InTreeRecord) {
		for i := range r.Results {
			if r.Results[i].Check == trivyExposure {
				r.Results[i].Outcome, r.Results[i].Reasons = "pass", nil
			}
		}
	}
	registration := &collector.CaptureRegistration{Name: "example", UID: "u", Revision: 1, ReleaseDigest: "sha256:" + strings.Repeat("1", 64),
		Protocol: "konstapel.provider.v1", ProtocolRevision: 1}
	cases := map[string]struct {
		edit func(t *testing.T, dir string)
		want error
		text string
	}{
		"a recorded pass for a failing workload": {func(t *testing.T, dir string) { rewriteTrivyRecord(t, dir, pass) },
			nil, "the installed evaluator's results are not the provider record's results"},
		"a capture without the finding": {func(t *testing.T, dir string) {
			p := trivyPayloadOf(t, payload)
			for i := range p.Reports {
				p.Reports[i].Findings = []trivy.Finding{}
				if p.Reports[i].Summary != nil {
					p.Reports[i].Summary.High = 0
				}
			}
			intreetest.RewriteCapture(t, dir, header, mustTrivyPayload(t, p))
		}, nil, "the installed evaluator's results are not the provider record's results"},
		"a raised minimumSeverity": {func(t *testing.T, dir string) {
			rewriteTrivyRecord(t, dir, func(r *external.InTreeRecord) {
				for i := range r.Checks {
					if r.Checks[i].Name == trivyExposure {
						r.Checks[i].Parameters = json.RawMessage(`{"minimumSeverity":"Critical"}`)
					}
				}
			})
		}, nil, "the installed evaluator's results are not the provider record's results"},
		"a stored evaluation that is not the record's": {func(t *testing.T, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, collector.EvaluationFile))
			intreetest.RewriteFile(t, dir, collector.EvaluationFile, bytes.Replace(b, []byte("(CVE-1)"), []byte("(CVE-2)"), 1))
			intreetest.RebindCoverage(t, dir)
		}, nil, "is not the evaluation of the provider record's results"},
		"a capture with a registration": {func(t *testing.T, dir string) {
			h := header
			h.Registration = registration
			intreetest.RewriteCapture(t, dir, h, payload)
		}, external.ErrRemoteIdentity, ""},
		"a record with a registration": {func(t *testing.T, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
			b = bytes.Replace(b, []byte(`"version":3,`), []byte(`"version":3,"registration":{"registration":"example"},`), 1)
			intreetest.RewriteFile(t, dir, collector.RegisteredRecordFile, b)
		}, external.ErrRemoteIdentity, ""},
		"a capture header of another evaluator version": {func(t *testing.T, dir string) {
			h := header
			h.EvaluatorVersion++
			intreetest.RewriteCapture(t, dir, h, payload)
		}, collector.ErrUnsupportedCapture, ""},
		"a record of another evaluator version": {func(t *testing.T, dir string) {
			rewriteTrivyRecord(t, dir, func(r *external.InTreeRecord) { r.Provider.EvaluatorVersion++ })
		}, collector.ErrUnsupportedCapture, ""},
		"a capture of another provider": {func(t *testing.T, dir string) {
			h := header
			h.Provider = reporttest.Contract
			intreetest.RewriteCapture(t, dir, h, payload)
		}, collector.ErrUnsupportedCapture, ""},
		"a changed file outside the inventory": {func(t *testing.T, dir string) {
			path := filepath.Join(dir, collector.CaptureFile)
			b, _ := os.ReadFile(path)
			if err := os.WriteFile(path, append(b, ' '), 0o644); err != nil {
				t.Fatal(err)
			}
		}, nil, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "pkg")
			copyTree(t, src, dir)
			tc.edit(t, dir)
			if _, err := s3store.ValidatePackageWith(dir, reg); err == nil || tc.want != nil && !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("storage validation: got %v, want %v %q", err, tc.want, tc.text)
			}
			if name == "a changed file outside the inventory" {
				// Replay reads the package's files, not its inventory;
				// the capture with data after it is refused by the
				// strict reader.
				if _, err := c2p.ReplayPackageWith(dir, reg); err == nil {
					t.Fatal("replay accepted a changed capture")
				}
				return
			}
			if rp, err := c2p.ReplayPackageWith(dir, reg); err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("replay: got %s %v, want %v", rp.Status, err, tc.want)
			}
		})
	}
}

// schemaValid requires an assessment package's OSCAL documents to be
// valid against the packaged OSCAL schema, with their references closed.
func schemaValid(t *testing.T, dir string) {
	t.Helper()
	schema := filepath.Join(dir, "content/schemas/oscal-1.1.3.json")
	for _, name := range []string{"assessment-plan", "assessment-results", "system-security-plan"} {
		if err := assessment.Schema(filepath.Join(dir, name+".json"), schema); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := assessment.ValidateReferences(dir); err != nil {
		t.Fatal(err)
	}
}

// rewriteTrivyRecord edits a package's record and its stored evaluation
// to the edited record's derivation, as intreetest.RewriteRecord does, but
// encodes the record compactly: a version 3 record keeps its check
// parameters in canonical form (design Decision 5, choice 8).
func rewriteTrivyRecord(t *testing.T, dir string, f func(r *external.InTreeRecord)) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		t.Fatal(err)
	}
	var rec external.InTreeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	f(&rec)
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	intreetest.RewriteFile(t, dir, collector.RegisteredRecordFile, b)
	if ev, err := rec.Derive(); err == nil {
		b, err := json.MarshalIndent(ev, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		intreetest.RewriteFile(t, dir, collector.EvaluationFile, append(b, '\n'))
	}
	intreetest.RebindCoverage(t, dir)
}

// Under Trivy payload version 1 no report is fresh (seam row 13), so the
// recorded maxEvidenceAge changes no result, and recomputation cannot
// detect an edit of it: record validation and replay accept it and the
// replay names the edited value. Only the package's signature (and the
// run's receipt) binds it. This pins the limitation documented in the
// design (Publication as implemented, task 5.5). A payload version that
// records scan provenance makes the age decide results, and then
// recomputation refuses an edit that changes one.
func TestTrivyMaxEvidenceAgeIsBoundOnlyByItsEffect(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	r, dir := e.published(e.started())
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	before := replayed(t, dir, reg)
	rewriteTrivyRecord(t, dir, func(r *external.InTreeRecord) { r.Inputs.MaxEvidenceAge = "1m0s" })
	if _, err := s3store.ValidatePackageWith(dir, reg); err != nil {
		t.Fatalf("validation: %v", err)
	}
	after := replayed(t, dir, reg)
	if after.MaxEvidenceAge != "1m0s" || !collector.SameEvaluation(after.Stored, before.Stored) {
		t.Fatalf("replay %q %+v", after.MaxEvidenceAge, after.Stored.Outcomes)
	}
}

func trivyPayloadOf(t *testing.T, raw []byte) trivy.Payload {
	t.Helper()
	var p trivy.Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustTrivyPayload(t *testing.T, p trivy.Payload) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The production registry installs no Trivy provider, so production
// refuses every Trivy package explicitly at each reader: storage
// validation, the S3 publisher's staging (which archives nothing), and
// offline replay. Binding, namespace and Diagnostic packages alike.
func TestProductionRefusesTrivyPackages(t *testing.T) {
	reg := trivyRunRegistry(t, nil)
	e := newTrivyEnv(t, reg, trivyOptions{})
	first := e.started()
	_, binding := e.published(first)
	q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "nightly", CreationTimestamp: metav1.NewTime(e.now)},
		Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
	if err := e.c.Create(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	e.assess("rep")
	run := e.requestStatus("team-a", "nightly").Run.Name
	e.step(run)
	_, namespace := e.published(run)

	d := newTrivyEnv(t, reg, trivyOptions{})
	name := d.started()
	d.now = d.now.Add(5*time.Minute + time.Second)
	_, diagnostic := d.published(name)

	f := s3fake.New()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dest := s3store.Destination{ID: "fake", Endpoint: srv.URL, Bucket: "evidence", Region: "us-east-1", Prefix: "konstapel", Addressing: s3store.AddressingPath,
		CredentialSecret: &s3store.SecretRef{Name: "s3"}, DevelopmentFixture: true}
	cl, err := s3store.NewClient(context.Background(), dest, &s3store.StaticCredentials{AccessKeyID: "AKIAFAKE", SecretAccessKey: "fake-secret"})
	if err != nil {
		t.Fatal(err)
	}
	pub := &s3store.Publisher{Client: cl, Dest: dest}
	for kind, dir := range map[string]string{"binding": binding, "namespace": namespace, "diagnostic": diagnostic} {
		t.Run(kind, func(t *testing.T) {
			if dir == "" {
				t.Fatal("no package")
			}
			if _, err := s3store.ValidatePackageWith(dir, reg); err != nil {
				t.Fatalf("the test registry refuses the package: %v", err)
			}
			refusedByProduction(t, dir)
			desc, err := publication.LoadDescriptor(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pub.Stage(context.Background(), publication.StageRequest{Run: desc.Run, Dir: dir}); !errors.Is(err, collector.ErrUnsupportedCapture) {
				t.Fatalf("the production publisher staged a Trivy package: %v", err)
			}
		})
	}
	f.Lock()
	defer f.Unlock()
	if len(f.Objects) != 0 {
		t.Fatalf("the production publisher stored %d objects", len(f.Objects))
	}
}
