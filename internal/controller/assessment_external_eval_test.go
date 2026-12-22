package controller

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// frozenReporting serves and freezes one real reporting-only bundle of a
// registered contract: its checks of kind, each expecting Deployments.
type frozenReporting struct {
	ref            v1alpha1.BundleReference
	contract, kind string
	// kinds are the check kinds by check name, when they differ.
	kinds   map[string]string
	checks  []string
	archive *bundle.Archive
	id      bundle.FrozenIdentity
	defs    map[string]map[string]any
}

func newFrozenReporting(t testing.TB) *frozenReporting {
	return newFrozenReportingFor(t, externaltest.Provider+"/v1", externaltest.CheckKindName, "posture")
}

func newFrozenReportingFor(t testing.TB, contract, kind string, checks ...string) *frozenReporting {
	t.Helper()
	var rc []bundletest.ReportingCheck
	kinds := map[string]string{}
	for _, c := range checks {
		rc = append(rc, bundletest.ReportingCheck{Name: c})
		kinds[c] = kind
	}
	return newFrozenReportingChecks(t, contract, rc, kinds)
}

// newFrozenReportingChecks serves and freezes a reporting-only bundle of
// contract (format v2, with the one named baseline reportingBaseline that
// maps every check) with the given checks, each of its own kind (kinds by check
// name); a check without a definition gets a valid one of its kind
// expecting Deployments.
func newFrozenReportingChecks(t testing.TB, contract string, rc []bundletest.ReportingCheck, kinds map[string]string) *frozenReporting {
	t.Helper()
	var checks []string
	for _, c := range rc {
		checks = append(checks, c.Name)
	}
	kind := kinds[checks[0]]
	i := strings.LastIndex(kind, "/")
	a, err := bundletest.Reporting("../..", bundletest.ReportingOptions{Contract: contract,
		APIVersion: kind[:i], Kind: kind[i+1:], Checks: rc, V2: true})
	if err != nil {
		t.Fatal(err)
	}
	return freezeReportingArchive(t, a, contract, kind, kinds, checks)
}

// freezeReportingArchive serves and freezes the built archive a.
func freezeReportingArchive(t testing.TB, a *bundle.Archive, contract, kind string, kinds map[string]string, checks []string) *frozenReporting {
	t.Helper()
	d := a.Descriptor
	fv, err := bundle.FrozenVersionOf(d.Format)
	if err != nil {
		t.Fatal(err)
	}
	s := &frozenReporting{ref: v1alpha1.BundleReference{Name: d.Name, Digest: a.ManifestDigest}, contract: contract, kind: kind, kinds: kinds, checks: checks, archive: a,
		id: bundle.FrozenIdentity{FrozenVersion: fv, Name: d.Name, Version: d.Version, Source: d.Source,
			Digests: bundle.Digests{Revision: d.Source.Revision, Content: d.ContentDigest(), Archive: a.LayerDigest, OCI: a.ManifestDigest}},
		defs: map[string]map[string]any{}}
	f, err := bundle.WriteFrozen(filepath.Join(t.TempDir(), "f"), a.Manifest, a.Layer, s.id)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		var def map[string]any
		raw, err := yaml.YAMLToJSON(f.Payload["content/checks/"+c+".yaml"].Data)
		if err == nil {
			err = json.Unmarshal(raw, &def)
		}
		if err != nil {
			t.Fatal(err)
		}
		s.defs[c] = def
	}
	return s
}

func (s *frozenReporting) Content(ctx context.Context, ref v1alpha1.BundleReference) (*targeting.Content, error) {
	if ref != s.ref {
		return content.Content(ctx, ref)
	}
	c := &targeting.Content{Bundle: targeting.Bundle{Name: ref.Name, Digest: ref.Digest, Provider: s.contract}, Policies: map[string]targeting.PolicySource{}}
	for _, check := range s.checks {
		kind := s.kind
		if k := s.kinds[check]; k != "" {
			kind = k
		}
		c.Bundle.Policies = append(c.Bundle.Policies, targeting.BundlePolicy{Name: check, Scope: targeting.ScopeNamespaced, Kind: kind})
		c.Policies[check] = targeting.PolicySource{Manifest: s.defs[check], ParametersValidated: true, SourceDigest: "sha256:" + strings.Repeat("5", 64),
			Resources: []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}}
	}
	// The frozen archive is format v2 content whose named baselines map
	// every check (bundletest.Reporting with V2, and the repository's Trivy
	// bundle).
	for _, b := range s.archive.Descriptor.Baselines {
		c.Bundle.Baselines = append(c.Bundle.Baselines, targeting.BundleBaseline{Name: b.Name, Policies: slices.Clone(s.checks)})
	}
	return c, nil
}

func (s *frozenReporting) Freeze(_ context.Context, ref v1alpha1.BundleReference, dir string) (*bundle.Frozen, bool, error) {
	if ref != s.ref {
		return nil, false, os.ErrNotExist
	}
	f, err := bundle.WriteFrozen(dir, s.archive.Manifest, s.archive.Layer, s.id)
	return f, false, err
}

// attest is a test evaluator: every attribution of the payload is an
// attributable pass, raw "present", at the evidence's observation time.
func attest(_ *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
	res, err := providerkit.ParseCollectionResult(payload, nil)
	if err != nil {
		return nil, err
	}
	ev := &providerkit.Evaluation{}
	for _, e := range res.GetEvidence() {
		for _, a := range e.GetAttributions() {
			ev.Observations = append(ev.Observations, &providerv1.Observation{Subject: a.GetSubject(), Check: a.GetCheck(),
				State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE, Raw: "present", Outcome: providerv1.Outcome_OUTCOME_PASS, Evaluated: e.GetObserved()})
		}
	}
	return ev, nil
}

// published runs the env's run to its end and returns it and, when it
// completed, its unpacked package.
func (e *extEnv) published(name string) (*v1alpha1.AssessmentRun, string) {
	e.t.Helper()
	e.step(name)
	r := e.run(name)
	if r.Status.Phase != v1alpha1.RunCompleted {
		return r, ""
	}
	rc, _, err := e.pub.Open(context.Background(), e.ref(r))
	if err != nil {
		e.t.Fatal(err)
	}
	defer rc.Close()
	archive, err := io.ReadAll(rc)
	if err != nil {
		e.t.Fatal(err)
	}
	dir := unpackFake(e.t, archive)
	if _, err := s3store.ValidatePackage(dir); err != nil {
		e.t.Fatalf("the published package does not validate: %v", err)
	}
	return r, dir
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

// A clean capture is evaluated by the frozen registration's evaluator at
// the closure, packaged byte for byte with its provider record and the
// stored evaluation, published as an Assessment of the frozen selected
// content, and only then acknowledged. The provider's limitation is kept
// as the missing expectation's reason, in the evaluation, the OSCAL and
// the run's status; the raw outcome is kept beside the normalized one.
func TestExternalRunEvaluatesPublishesAndAcknowledges(t *testing.T) {
	doc := extDoc(t, map[string]any{
		"evidence":    []any{extEvidence("e-a", [2]string{extDepA, "posture"})},
		"limitations": []any{map[string]string{"subject": extDepB, "message": "the registry is unreachable"}},
	})
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	name := e.started()
	p := e.staged(name)
	r, dir := e.published(name)
	pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
	switch {
	case dir == "":
		t.Fatalf("run %s %+v", r.Status.Phase, r.Status.Conditions)
	case e.st.released() != 1 || !strings.Contains(pub.Message, "the provider's result is acknowledged") || strings.Contains(pub.Message, "result-1"):
		t.Fatalf("acknowledged %d times: %s", e.st.released(), pub.Message)
	case r.Status.Summary.Evidence.Attributable != 1 || r.Status.Summary.Evidence.Missing != 1 || r.Status.Summary.Outcomes.Pass != 1 ||
		r.Status.Summary.Export != "Assessment":
		t.Fatalf("summary %+v", r.Status.Summary)
	case !strings.Contains(ev.Message, "the registry is unreachable"):
		t.Fatalf("the provider's limitation was lost: %s", ev.Message)
	}
	// Evaluation went to the evaluator with the frozen scope, content
	// reference, verified definition and the closure as its time.
	if len(e.st.starts) != 1 {
		t.Fatalf("%d evaluations", len(e.st.starts))
	}
	start := e.st.starts[0]
	if c := start.GetContent(); len(c) != 1 || c[0].GetManifestDigest() != p.Bundle.Digest || len(start.GetChecks()) != 1 ||
		start.GetChecks()[0].GetKind() != externaltest.CheckKindName || !strings.Contains(string(start.GetChecks()[0].GetDefinition()), `"resources"`) ||
		!start.GetEvaluationTime().AsTime().Equal(r.Status.Window.Closed.Time) || len(start.GetScope().GetNamespaces()) != 2 {
		t.Fatalf("evaluate start %v", start)
	}

	// The package: the registered capture byte for byte, the provider
	// record, the evaluation and OSCAL from the selected (not applied)
	// bundle.
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.PackageKind != publication.KindAssessment || d.Revisions.Content == nil || d.Revisions.Content.Desired == nil ||
		len(d.Revisions.Content.Applied) != 0 || d.Revisions.Content.Desired.ManifestDigest != p.Bundle.Digest {
		t.Fatalf("package %s content %+v", d.PackageKind, d.Revisions.Content)
	}
	capture, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	h, err := collector.ReadCapture(capture, p.Frozen.CaptureReaders())
	if err != nil || string(h.Payload) != doc {
		t.Fatalf("capture %v: %s", err, h.Payload)
	}
	var stored collector.Evaluation
	readJSON(t, filepath.Join(dir, collector.EvaluationFile), &stored)
	var missing, pass int
	for _, o := range stored.Observations {
		switch {
		case o.State == collector.Attributable && o.Outcome == "pass" && o.Raw == "present":
			pass++
		case o.State == collector.Missing && len(o.Reasons) == 1 && o.Reasons[0] == "limitation: the registry is unreachable":
			missing++
		}
	}
	if pass != 1 || missing != 1 {
		t.Fatalf("stored evaluation %+v", stored.Observations)
	}
	ar, _ := os.ReadFile(filepath.Join(dir, "assessment-results.json"))
	for _, want := range []string{"source-raw-outcome", "the registry is unreachable", `"present"`} {
		if !strings.Contains(string(ar), want) {
			t.Errorf("assessment results lack %q", want)
		}
	}
	var rec external.Record
	readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
	if rec.Projected || rec.Registration.Endpoint != nil || rec.ResultSHA256 == "" || len(rec.Evaluation.Observations) != 1 {
		t.Fatalf("record %+v", rec)
	}

	// Replay without source access: the stored evaluation is retrieved and
	// never presented as recomputed.
	rp, err := c2p.ReplayPackage(dir)
	if err != nil || rp.Status != c2p.Unavailable || rp.Recomputed != nil || !collector.SameEvaluation(rp.Stored, stored) {
		t.Fatalf("replay %+v: %v", rp, err)
	}
}

// Replay recomputes a retained registered package only through an
// operator-installed, compatible evaluator: here an evaluator-only
// endpoint of an upgraded release, with the source endpoint and the
// original registration gone. An incompatible evaluator is refused
// without a call, and a changed stored evaluation is refused.
func TestExternalPackageReplaysWithoutSourceAccess(t *testing.T) {
	doc := extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"}), extEvidence("e-b", [2]string{extDepB, "posture"})}})
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	_, dir := e.published(e.started())
	if dir == "" {
		t.Fatal("not published")
	}
	e.srv.Stop() // the source is gone

	ca := externaltest.NewCA(t)
	desc := externaltest.Description()
	desc.Capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_EVALUATE}
	desc.Implementation = externaltest.OtherRelease
	evaluatorOnly := &extStager{evaluate: attest}
	srv := externaltest.Serve(t, externaltest.ServerOptions{CA: ca, Description: desc, ServerNames: []string{externaltest.EvaluatorServerName},
		Handlers: &providerkit.Handlers{Evaluator: evaluatorOnly}})
	ap := externaltest.Registration("replay", func(ap *v1alpha1.AssessmentProvider) {
		ap.Spec.Provider.ReleaseDigest = externaltest.OtherRelease
		ap.Spec.Endpoint = nil
		ap.Spec.Capabilities = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityEvaluate}
	})
	dialer := &external.Dialer{Credentials: external.CredentialsDir(externaltest.ClientDir(t, ca)),
		Trust:   func(context.Context, string, string) ([]byte, error) { return ca.PEM, nil },
		Address: func(external.Endpoint) string { return srv.Addr }}
	rp := &external.Replayer{Dialer: dialer, Frozen: external.Expected(ap), Timeout: 10 * time.Second}

	got, err := c2p.ReplayRegistered(context.Background(), dir, rp)
	if err != nil || got.Status != c2p.Recomputed || got.Recomputed == nil || !collector.SameEvaluation(*got.Recomputed, got.Stored) {
		t.Fatalf("replay %+v: %v", got, err)
	}
	if rep := got.Report(); rep.Reevaluation.Equivalent == nil || !*rep.Reevaluation.Equivalent {
		t.Fatalf("report %+v", rep)
	}

	// An evaluator of another evaluator version is refused before any call.
	calls := srv.Calls.Load()
	other := *rp
	other.Frozen.EvaluatorVersion = 2
	if _, err := c2p.ReplayRegistered(context.Background(), dir, &other); err == nil || !strings.Contains(err.Error(), "replay unavailable") || srv.Calls.Load() != calls {
		t.Fatalf("incompatible evaluator: %v", err)
	}
	// An evaluator whose results differ is not equivalent.
	evaluatorOnly.evaluate = func(start *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
		ev, err := attest(start, payload)
		if err == nil {
			ev.Observations[0].Outcome, ev.Observations[0].Raw = providerv1.Outcome_OUTCOME_FAIL, "absent"
		}
		return ev, err
	}
	if _, err := c2p.ReplayRegistered(context.Background(), dir, rp); err == nil || !strings.Contains(err.Error(), "not equivalent") {
		t.Fatalf("different results: %v", err)
	}
	// A stored evaluation that is not the record's assessment is refused.
	path := filepath.Join(dir, collector.EvaluationFile)
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"pass"`, `"fail"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c2p.ReplayPackage(dir); err == nil {
		t.Fatal("an altered stored evaluation replayed")
	}
}

// An evaluator that is not allowed, unavailable or refuses ends the run
// Failed with EvaluationUnavailable: nothing is published or acknowledged.
func TestExternalRunUnavailableEvaluatorFailsExplicitly(t *testing.T) {
	doc := `{"evidence":[{"id":"a","attributions":[{"subject":"` + extDepA + `","check":"posture"}],"observed":"2026-11-29T10:00:00Z"}]}`
	for name, tc := range map[string]struct {
		setup func(*extEnv)
		want  string
	}{
		"evaluator refuses": {func(e *extEnv) { e.st.evaluate = nil }, "(unavailable)"},
		"incompatible evaluator": {func(e *extEnv) {
			e.st.evaluate = func(*providerv1.EvaluateStart, []byte) (*providerkit.Evaluation, error) {
				return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNSUPPORTED_PAYLOAD_VERSION, "payload 1 is not read")
			}
		}, "(incompatible)"},
		"malformed evaluation": {func(e *extEnv) {
			e.st.evaluate = func(*providerv1.EvaluateStart, []byte) (*providerkit.Evaluation, error) {
				return &providerkit.Evaluation{Observations: []*providerv1.Observation{{Subject: extDepA, Check: "posture",
					State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE}}}, nil
			}
		}, "(malformed)"},
		"no evaluation allowed": {func(e *extEnv) {
			ap := &v1alpha1.AssessmentProvider{}
			if err := e.c.Get(context.Background(), clientKey(e.ap.Name), ap); err != nil {
				t.Fatal("get:", err)
			}
			ap.Spec.Capabilities, ap.Spec.EvaluatorEndpoint = []v1alpha1.AssessmentProviderCapability{v1alpha1.ProviderCapabilityCollect}, nil
			ap.Generation++
			ap.Status = readyRegistration().Status
			ap.Status.ObservedGeneration = ap.Generation
			for i := range ap.Status.Conditions {
				ap.Status.Conditions[i].ObservedGeneration = ap.Generation
			}
			// The fake client keeps a registration's status on Update.
			if err := e.c.Update(context.Background(), ap); err != nil {
				t.Fatal(err)
			}
		}, "allows no evaluation"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
			tc.setup(e)
			r, dir := e.published(e.started())
			pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
			switch {
			case dir != "" || r.Status.Phase != v1alpha1.RunFailed || pub == nil || pub.Reason != ReasonEvaluationUnavailable:
				t.Fatalf("%s %+v", r.Status.Phase, pub)
			case !strings.Contains(pub.Message, tc.want) || !strings.Contains(pub.Message, "nothing is published or acknowledged") || strings.Contains(pub.Message, "result-1"):
				t.Fatalf("message %q", pub.Message)
			case e.pub.Commits() != 0 || e.st.released() != 0:
				t.Fatalf("%d commits, %d acknowledgements", e.pub.Commits(), e.st.released())
			}
		})
	}
}

// Observations never widen the collection: an attributable observation
// of an expectation without accepted evidence is missing, and one outside
// the inventory is not used; both are diagnostics without the provider's
// identifiers. A result with withheld items is packaged as the host's
// projection, which is evaluated, and is not acknowledged.
func TestExternalEvaluationNeverWidensTheCollection(t *testing.T) {
	doc := extDoc(t, map[string]any{"evidence": []any{
		extEvidence("e-a", [2]string{extDepA, "posture"}),
		extEvidence("e-mixed", [2]string{extDepB, "posture"}, [2]string{extOutside, "posture"}),
	}})
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	var evaluated []byte
	e.st.evaluate = func(_ *providerv1.EvaluateStart, payload []byte) (*providerkit.Evaluation, error) {
		evaluated = payload
		at := timestamppb.New(time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
		pass := func(subject string) *providerv1.Observation {
			return &providerv1.Observation{Subject: subject, Check: "posture", State: providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE,
				Raw: "present", Outcome: providerv1.Outcome_OUTCOME_PASS, Evaluated: at}
		}
		return &providerkit.Evaluation{Observations: []*providerv1.Observation{pass(extDepA), pass(extDepB), pass(extOutside)}}, nil
	}
	r, dir := e.published(e.started())
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	ev := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionEvidenceComplete)
	pub := meta.FindStatusCondition(r.Status.Conditions, v1alpha1.ConditionPublished)
	switch {
	case r.Status.Summary.Evidence.Attributable != 1 || r.Status.Summary.Evidence.Missing != 1 || r.Status.Summary.Outcomes.Pass != 1:
		t.Fatalf("summary %+v", r.Status.Summary)
	case !strings.Contains(ev.Message, "UnacceptedEvidence observations[1]") || !strings.Contains(ev.Message, "ObservationOutOfScope observations[2]") ||
		strings.Contains(ev.Message, extOutside) || strings.Contains(ev.Message, extSecret):
		t.Fatalf("EvidenceComplete %s", ev.Message)
	case strings.Contains(string(evaluated), "e-mixed") || strings.Contains(string(evaluated), extOutside):
		t.Fatalf("withheld data was evaluated: %s", evaluated)
	case e.st.released() != 0 || !strings.Contains(pub.Message, "not acknowledged"):
		t.Fatalf("a projected capture was acknowledged (%d): %s", e.st.released(), pub.Message)
	}
	capture, _ := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if strings.Contains(string(capture), extOutside) || strings.Contains(string(capture), "e-mixed") {
		t.Fatal("the package retains withheld data")
	}
	var rec external.Record
	readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
	if !rec.Projected || rec.Withheld != 1 {
		t.Fatalf("record projected %v withheld %d", rec.Projected, rec.Withheld)
	}
	if _, err := c2p.ReplayPackage(dir); err != nil {
		t.Fatalf("replay of a projected package: %v", err)
	}
}

// Content: a registered capture is exported from the run's frozen
// selection only. A run whose content record names applied content is a
// Diagnostic (ContentMismatch), never an assessment of applied content.
func TestExternalRunExportsOnlyTheSelectedContent(t *testing.T) {
	doc := extDoc(t, map[string]any{"evidence": []any{extEvidence("e-a", [2]string{extDepA, "posture"})}})
	e := newExtEnv(t, func(*providerv1.CollectRequest) string { return doc })
	name := e.started()
	path := filepath.Join(e.rr.staging(e.run(name)), runContentFile)
	var rc runContent
	readJSON(t, path, &rc)
	if rc.Desired == nil || len(rc.Members) != 1 || rc.Members[0].Applied || rc.Members[0].Ref != *rc.Desired || rc.Members[0].Failure != nil {
		t.Fatalf("content record %+v", rc)
	}
	rc.Members[0].Applied = true
	raw, _ := json.Marshal(rc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	d, _ := publication.LoadDescriptor(dir)
	if d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != collector.ReasonContentMismatch {
		t.Fatalf("package %s %+v", d.PackageKind, d.Diagnostic)
	}
}

// A namespace request's run packages only its namespace: its inventory,
// view and capture name no other namespace, and its record counts no
// withheld items.
func TestExternalNamespaceRunPackagesItsNamespace(t *testing.T) {
	doc := func(req *providerv1.CollectRequest) string {
		var ev []any
		for _, s := range req.GetInventory().GetSubjects() {
			ev = append(ev, extEvidence("e-"+s.GetUid(), [2]string{s.GetUid(), "posture"}))
		}
		if len(ev) == 1 { // the namespace run: data of another namespace too
			ev = append(ev, extEvidence("e-other", [2]string{extDepB, "posture"}))
		}
		return extDoc(t, map[string]any{"evidence": ev})
	}
	e := newExtEnv(t, doc)
	name := e.namespaceRun("team-a")
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	d, _ := publication.LoadDescriptor(dir)
	if d.Scope.Kind != publication.ScopeNamespace || r.Status.Summary.Evidence.Expected != 1 || r.Status.Summary.Evidence.Attributable != 1 {
		t.Fatalf("scope %+v summary %+v", d.Scope, r.Status.Summary)
	}
	for _, f := range []string{collector.CaptureFile, collector.RegisteredRecordFile, collector.EvaluationFile, "assessment-results.json"} {
		raw, _ := os.ReadFile(filepath.Join(dir, f))
		for _, leak := range []string{extDepB, "uid-team-b", "team-b", extSecret + "x"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("%s discloses %q", f, leak)
			}
		}
	}
	var rec external.Record
	readJSON(t, filepath.Join(dir, collector.RegisteredRecordFile), &rec)
	if rec.Withheld != 0 || len(rec.Diagnostics) != 0 || rec.View.Projection == nil {
		t.Fatalf("record %+v", rec)
	}
}

// A namespace run whose collection closes without a capture publishes
// its Diagnostic package under the shared namespace contract: the fixed
// CollectionIncomplete text, no capture, no other namespace, and a request
// that completes with an Incomplete, Diagnostic summary (owner decision
// 2026-12-03).
func TestExternalNamespaceRunWithoutACaptureIsADiagnostic(t *testing.T) {
	doc := func(req *providerv1.CollectRequest) string {
		if len(req.GetInventory().GetSubjects()) == 1 { // the namespace run
			return `{"reports":[]}`
		}
		var ev []any
		for _, s := range req.GetInventory().GetSubjects() {
			ev = append(ev, extEvidence("e-"+s.GetUid(), [2]string{s.GetUid(), "posture"}))
		}
		return extDoc(t, map[string]any{"evidence": ev})
	}
	e := newExtEnv(t, doc)
	name := e.namespaceRun("team-a")
	r, dir := e.published(name)
	if dir == "" {
		t.Fatalf("%s %+v", r.Status.Phase, r.Status.Conditions)
	}
	d, _ := publication.LoadDescriptor(dir)
	if d.Scope.Kind != publication.ScopeNamespace || d.PackageKind != publication.KindDiagnostic ||
		d.Diagnostic == nil || collector.ValidateNamespaceDiagnostic(d.Diagnostic) != nil || d.Diagnostic.Reason != ReasonCollectionIncomplete || r.Status.Summary.Evidence.Completeness != "Incomplete" {
		t.Fatalf("package %s %+v summary %+v", d.PackageKind, d.Diagnostic, r.Status.Summary)
	}
	for _, f := range []string{collector.RegisteredRecordFile, collector.EvaluationFile, "diagnostic.json"} {
		raw, _ := os.ReadFile(filepath.Join(dir, f))
		for _, leak := range []string{extDepB, "uid-team-b", "team-b"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("%s discloses %q", f, leak)
			}
		}
	}
	st := e.requestStatus("team-a", "nightly")
	if st.Phase != v1alpha1.RequestCompleted || st.Summary == nil || st.Summary.Export != "Diagnostic" || st.Summary.Evidence.Completeness != "Incomplete" {
		t.Fatalf("request %+v", st)
	}
}

func clientKey(name string) client.ObjectKey { return client.ObjectKey{Name: name} }

// namespaceRun completes the binding's first scheduled run, then admits a
// request of namespace ns and returns its run.
func (e *extEnv) namespaceRun(ns string) string {
	e.t.Helper()
	first := e.started()
	if r, _ := e.published(first); r.Status.Phase != v1alpha1.RunCompleted {
		e.t.Fatalf("the scheduled run did not complete: %+v", r.Status.Conditions)
	}
	q := &v1alpha1.AssessmentRequest{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "nightly", CreationTimestamp: metav1.NewTime(e.now)},
		Spec: v1alpha1.AssessmentRequestSpec{BindingRef: v1alpha1.BindingReference{Name: "rep"}}}
	if err := e.c.Create(context.Background(), q); err != nil {
		e.t.Fatal(err)
	}
	e.assess("rep")
	st := e.requestStatus(ns, "nightly")
	if st.Run == nil {
		e.t.Fatalf("request not admitted: %+v", st)
	}
	e.step(st.Run.Name)
	return st.Run.Name
}
