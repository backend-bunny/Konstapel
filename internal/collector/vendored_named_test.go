package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// vendoredDigestOf is the digest of the vendored tree under root.
func vendoredDigestOf(t *testing.T, root string) string {
	t.Helper()
	sums, err := os.ReadFile(filepath.Join(root, "content", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(sums)
	return "sha256:" + hex.EncodeToString(h[:])
}

func packagedCaptureDoc(t *testing.T, dir string) CaptureDocument {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ReadCapture(raw, installedReaders)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// A vendored run of the tree with the named baseline (task 6.1) is
// exported for that baseline as payload 4, verifies against the packaged
// tree, and replays: the frozen inputs re-evaluate to the stored
// evaluation, which the snapshot reads back.
func TestVendoredNamedExportVerifiesAndReplays(t *testing.T) {
	req, d := exported(t)
	if d.PackageKind != publication.KindAssessment {
		t.Fatalf("%s %+v", d.PackageKind, d.Diagnostic)
	}
	digest := vendoredDigestOf(t, repo(t))
	if digest == vendoredtest.HistoricalDigest {
		t.Fatal("the repository's vendored tree is the historical tree")
	}
	doc := packagedCaptureDoc(t, req.Out)
	if doc.Header.PayloadVersion != CaptureV4Version || !doc.RecordsFrozenInputs() {
		t.Fatalf("a capture of the named vendored tree is written as %s", doc.Header)
	}
	c, err := doc.KyvernoCapture()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Contributions) == 0 || len(c.Subjects) == 0 {
		t.Fatal("the capture has no contributions or subjects")
	}
	for _, x := range c.Contributions {
		if x.Baseline != vendored.BaselineName || x.BundleDigest != digest {
			t.Fatalf("contribution %s records baseline %q of %s", x.Policy, x.Baseline, x.BundleDigest)
		}
	}
	for _, s := range c.Subjects {
		if s.Baseline != vendored.BaselineName {
			t.Fatalf("subject records baseline %q", s.Baseline)
		}
	}
	if err := VerifyPackage(req.Out); err != nil {
		t.Fatalf("the named vendored package does not verify: %v", err)
	}
	if _, err := PackageSources(req.Out, c); err != nil {
		t.Fatalf("package sources: %v", err)
	}
	again, err := doc.Reevaluate(installedReaders)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(req.Out, EvaluationFile))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ReadSnapshot(doc, installedReaders, stored)
	if err != nil {
		t.Fatal(err)
	}
	if !SameEvaluation(again, s.Evaluation) || !SameEvaluation(again, req.Evaluation) {
		t.Fatal("the frozen inputs do not reproduce the stored evaluation")
	}
	// The results link the named baseline's mapping of the assessed check,
	// which the package carries.
	links := mappingLinks(t, req.Out)
	if len(links) != 1 || links[0] != vendored.MappingPaths[0] {
		t.Fatalf("mapping links %v, want [%s]", links, vendored.MappingPaths[0])
	}
	for _, l := range links {
		if _, err := os.Stat(filepath.Join(req.Out, l)); err != nil {
			t.Errorf("linked mapping %s is not in the package: %v", l, err)
		}
	}
}

// mappingLinks are the hrefs of the authored mappings that the results of
// the package in dir link.
func mappingLinks(t *testing.T, dir string) []string {
	t.Helper()
	var doc struct {
		AR struct {
			Metadata struct {
				Links []struct{ Href, Text string } `json:"links"`
			} `json:"metadata"`
		} `json:"assessment-results"`
	}
	if err := assessment.Read(filepath.Join(dir, "assessment-results.json"), &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range doc.AR.Metadata.Links {
		if l.Text == "Authored partial mapping" {
			out = append(out, l.Href)
		}
	}
	return out
}

// A contribution of the named vendored tree must record its baseline: a
// package whose capture records none is a mismatch, never verified as the
// historical form.
func TestVendoredNamedPackageRefusesAContributionWithoutBaseline(t *testing.T) {
	req, d := exported(t)
	c, err := packagedCaptureDoc(t, req.Out).KyvernoCapture()
	if err != nil {
		t.Fatal(err)
	}
	for i := range c.Contributions {
		c.Contributions[i].Baseline = ""
	}
	for i := range c.Subjects {
		c.Subjects[i].Baseline = ""
	}
	if c.RecordsPayload4() {
		t.Fatal("the edited capture still records a baseline")
	}
	if err := assessment.Write(filepath.Join(req.Out, CaptureFile), c); err != nil {
		t.Fatal(err)
	}
	rehash(t, req.Out, d)
	err = VerifyPackage(req.Out)
	cf := requireContentFailure(t, err, ReasonContentMismatch)
	if !strings.Contains(cf.Message, "records no baseline") {
		t.Fatalf("mismatch %q", cf.Message)
	}
}

// The export's content set of the vendored tree follows the recorded
// baseline and never guesses one: the named tree needs its declared
// baseline, and the historical tree refuses any baseline.
func TestVendoredContentSet(t *testing.T) {
	named := repo(t)
	set, err := VendoredContentSet(named, "vendored", vendored.BaselineName, named)
	if err != nil {
		t.Fatal(err)
	}
	if set.Named == nil || set.Named.Name != vendored.BaselineName || set.Named.SchemaRoot != named || set.Catalog != vendored.CatalogPath {
		t.Fatalf("named set %+v", set)
	}
	if len(set.Definitions) != len(vendored.MappingPaths) || len(set.Policies) != len(assessment.ShippedPolicies) {
		t.Fatalf("named set definitions %v, %d policies", set.Definitions, len(set.Policies))
	}
	// Applies takes tree paths and resolves the mapping's source as the
	// record's closure path (oscal/...).
	const source = "../upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
	if ok, err := set.Named.Applies(vendored.MappingPaths[0], source); err != nil || !ok {
		t.Fatalf("the named set does not apply the mapping's catalog source: %v", err)
	}
	if ok, err := set.Named.Applies(vendored.MappingPaths[0], "../upstream/another-catalog.json"); err == nil && ok {
		t.Fatal("the named set applies a source outside the record")
	}
	_, err = VendoredContentSet(named, "vendored", "", named)
	requireContentFailure(t, err, ReasonContentIncompatible)
	_, err = VendoredContentSet(named, "vendored", "pci", named)
	requireContentFailure(t, err, ReasonContentMismatch)

	historical := vendoredtest.HistoricalRoot(t, repo(t))
	set, err = VendoredContentSet(historical, "vendored", "", historical)
	if err != nil || set.Named != nil || set.Catalog != assessment.Shipped.Catalog {
		t.Fatalf("historical set %+v %v", set, err)
	}
	_, err = VendoredContentSet(historical, "vendored", vendored.BaselineName, historical)
	requireContentFailure(t, err, ReasonContentMismatch)

	// A tree that lists only some files of the baseline is not historical.
	partial := vendoredtest.HistoricalRoot(t, repo(t))
	sums, err := os.ReadFile(filepath.Join(named, "content", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.SplitAfter(string(sums), "\n") {
		if !strings.HasSuffix(strings.TrimSpace(line), vendored.ResolutionPath) {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(filepath.Join(partial, "content", "SHA256SUMS"), []byte(strings.Join(kept, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = VendoredContentSet(partial, "vendored", vendored.BaselineName, partial)
	requireContentFailure(t, err, ReasonContentIncompatible)

	// A content root without a vendored tree cannot be read at all: the
	// export fails (ExportFailed, no ContentFailure), as it did before
	// the vendored content had named baselines (TestLiveIntegratedAssessments
	// restarts the controller with an empty content root).
	_, err = VendoredContentSet(t.TempDir(), "vendored", vendored.BaselineName, named)
	if cf := (*ContentFailure)(nil); err == nil || errors.As(err, &cf) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("empty content root: %v, want a plain not-exist error", err)
	}
}

// Evidence of the historical vendored tree keeps its path: a capture
// recorded against it is exported from it as the version 2 document or
// payload 3, verifies and replays as before. The same capture is not
// exported from the named tree.
func TestHistoricalVendoredPackageVerifiesAndReplays(t *testing.T) {
	req, d := historicalExported(t)
	if d.PackageKind != publication.KindAssessment {
		t.Fatalf("%s %+v", d.PackageKind, d.Diagnostic)
	}
	doc := packagedCaptureDoc(t, req.Out)
	if doc.Header.PayloadVersion != CaptureV2Version {
		t.Fatalf("the historical capture is written as %s", doc.Header)
	}
	c, err := doc.V2()
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range c.Contributions {
		if x.Baseline != "" || x.BundleDigest != vendoredtest.HistoricalDigest {
			t.Fatalf("historical contribution records baseline %q of %s", x.Baseline, x.BundleDigest)
		}
	}
	if err := VerifyPackage(req.Out); err != nil {
		t.Fatalf("the historical package does not verify: %v", err)
	}
	if links := mappingLinks(t, req.Out); len(links) != 1 || links[0] != "content/component-definition.json" {
		t.Fatalf("historical mapping links %v", links)
	}
	stored, err := os.ReadFile(filepath.Join(req.Out, EvaluationFile))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := ReadSnapshot(doc, installedReaders, stored); err != nil || !SameEvaluation(s.Evaluation, req.Evaluation) {
		t.Fatalf("the stored evaluation is not read back: %v", err)
	}
	if _, err := doc.Reevaluate(installedReaders); !errors.Is(err, ErrReevaluationUnavailable) {
		t.Fatalf("a version 2 document re-evaluated: %v", err)
	}

	// Payload 3 of the historical tree verifies and re-evaluates.
	p, closure := frozenPayload(t)
	frozen := exportReq(t, p.Capture, closure, vendoredtest.HistoricalRoot(t, repo(t)))
	frozen.Inputs = &p.EvaluationInputs
	if d, err := Export(context.Background(), frozen); err != nil || d.PackageKind != publication.KindAssessment {
		t.Fatalf("payload 3 export: %v %+v", err, d.Diagnostic)
	}
	if err := VerifyPackage(frozen.Out); err != nil {
		t.Fatalf("the historical payload 3 package does not verify: %v", err)
	}
	fdoc := packagedCaptureDoc(t, frozen.Out)
	if fdoc.Header.PayloadVersion != CaptureV3Version {
		t.Fatalf("written as %s", fdoc.Header)
	}
	if again, err := fdoc.Reevaluate(installedReaders); err != nil || !SameEvaluation(again, closure) {
		t.Fatalf("payload 3 re-evaluation: %v", err)
	}

	// The named tree does not take the historical capture: it records no
	// baseline, so the package is a Diagnostic, not a guess.
	other := exportReq(t, c, req.Evaluation, repo(t))
	d, err = Export(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if d.PackageKind != publication.KindDiagnostic || d.Diagnostic == nil || d.Diagnostic.Reason != ReasonContentIncompatible {
		t.Fatalf("a historical capture exported from the named tree: %s %+v", d.PackageKind, d.Diagnostic)
	}
}
