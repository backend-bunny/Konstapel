package provider_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// The package reader is installed separately from the runtime
// registration (add-trivy-vulnerability-assessment owner decision B, task
// 3.12): a reader capability is seen only through the reader set, and no
// runtime lookup, selection or writer sees it.

// readerOnly exposes only the package-reader methods of an
// implementation, as a reader capability holds it.
type readerOnly struct{ provider.ReportingReader }

func readerRegistry(t *testing.T) *provider.Registry {
	t.Helper()
	base, err := provider.New(kyverno.Contract, kyverno.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	r, err := base.WithReaders(provider.ReaderCapability{Descriptor: reporttest.Descriptor(), Reader: readerOnly{reporttest.Reporting{}}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A reader capability alone makes nothing selectable, compatible, watched,
// read or run: every runtime lookup treats the provider as not installed.
// Breaking the split (a reader capability added to the runtime
// registrations) fails here.
func TestReaderCapabilityIsInvisibleToTheRuntime(t *testing.T) {
	r := readerRegistry(t)
	if got := r.Contracts(); !slices.Equal(got, []string{kyverno.Contract}) {
		t.Errorf("runtime contracts %v: bundle compatibility would accept the reader's content", got)
	}
	for _, d := range r.Descriptors() {
		if d.Name != kyverno.Name {
			t.Errorf("runtime descriptor %s: readiness, watches and reads would start for it", d.Contract())
		}
	}
	if _, serr := r.Lookup(reporttest.Contract); serr == nil || serr.Reason != provider.ReasonUnknownProvider {
		t.Errorf("Lookup: %v, want %s", serr, provider.ReasonUnknownProvider)
	}
	if owner, ok := r.KindOwner(reporttest.CheckKind); ok {
		t.Errorf("the reader's check kind is owned by %s", owner)
	}
	sel := provider.Selection{Provider: reporttest.Contract, Mode: v1alpha1.ModeAudit, Checks: []provider.CheckSelection{{Name: "posture", Kind: reporttest.CheckKind}}}
	plan, errs := r.Select(sel)
	if plan != nil || !slices.ContainsFunc(errs, func(e provider.SelectionError) bool { return e.Reason == provider.ReasonUnknownProvider }) {
		t.Errorf("Select: %+v %v, want %s", plan, errs, provider.ReasonUnknownProvider)
	}
	v := r.TargetingSelector()(targeting.SelectionRequest{Provider: reporttest.Contract, Mode: v1alpha1.ModeAudit,
		Checks: []targeting.SelectedCheck{{Name: "posture", Kind: reporttest.CheckKind}}})
	if len(v.Errors) == 0 || v.Evaluator != nil || !slices.ContainsFunc(v.Errors, func(e targeting.ResolutionError) bool {
		return e.Policy == "" && string(e.Reason) == v1alpha1.ReasonContentUnavailable && strings.Contains(e.Message, "is not installed")
	}) {
		t.Errorf("TargetingSelector: %+v, want the provider unavailable", v)
	}
	if got := r.ReportingContracts(); len(got) != 0 {
		t.Errorf("ReportingContracts %v: the in-tree run would plan and write", got)
	}
	if _, err := r.Reporting(reporttest.Contract); err == nil {
		t.Error("Reporting: the runtime returns the reader")
	}
	if _, err := r.ReportingReader(reporttest.Contract); err == nil {
		t.Error("ReportingReader: the runtime returns the reader")
	}
	if _, err := r.ReportingOnly(reporttest.Contract); err == nil {
		t.Error("ReportingOnly: the runtime knows the reader")
	}
	if err := r.CheckCapture(reporttest.Contract, reporttest.PayloadVersion); err == nil {
		t.Error("CheckCapture: the runtime reads the reader's captures")
	}
	if err := r.CheckEvaluator(reporttest.Contract, reporttest.Descriptor().EvaluatorVersion); err == nil {
		t.Error("CheckEvaluator: the runtime evaluates the reader's captures")
	}
	// A reader capability is never promoted to a writer.
	if _, err := r.WithReporting(map[string]provider.Reporting{reporttest.Contract: reporttest.Reporting{}}); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("WithReporting of the reader's contract: %v", err)
	}
}

// The reader set reads the reader capability's packages: its descriptor,
// capture and evaluator versions, reporting-only kinds and package reader.
// Every other version fails explicitly, and the reader cannot collect.
func TestReaderSetReadsTheReaderCapability(t *testing.T) {
	s := readerRegistry(t).Readers()
	if got := s.Contracts(); !slices.Equal(got, []string{kyverno.Contract, reporttest.Contract}) {
		t.Fatalf("reader contracts %v", got)
	}
	d := reporttest.Descriptor()
	if got, serr := s.Lookup(reporttest.Contract); serr != nil || got.Contract() != d.Contract() || got.Inventory != d.Inventory {
		t.Fatalf("Lookup: %+v %v", got, serr)
	}
	if err := s.CheckCapture(reporttest.Contract, reporttest.PayloadVersion); err != nil {
		t.Errorf("CheckCapture: %v", err)
	}
	if err := s.CheckEvaluator(reporttest.Contract, d.EvaluatorVersion); err != nil {
		t.Errorf("CheckEvaluator: %v", err)
	}
	if only, err := s.ReportingOnly(reporttest.Contract); err != nil || !only {
		t.Errorf("ReportingOnly: %v %v", only, err)
	}
	impl, err := s.ReportingReader(reporttest.Contract)
	if err != nil || impl == nil {
		t.Fatalf("ReportingReader: %v", err)
	}
	if _, collects := impl.(provider.Reporting); collects {
		t.Error("the reader capability can collect")
	}
	for name, err := range map[string]error{
		"another payload version":   s.CheckCapture(reporttest.Contract, reporttest.PayloadVersion+1),
		"another evaluator version": s.CheckEvaluator(reporttest.Contract, d.EvaluatorVersion+1),
		"another contract version":  s.CheckCapture("konstapel-reporttest/v2", reporttest.PayloadVersion),
		"an unknown contract":       s.CheckCapture("konstapel-trivy/v1", 1),
	} {
		var serr *provider.SelectionError
		if !errors.As(err, &serr) || (serr.Reason != provider.ReasonIncompatibleVersion && serr.Reason != provider.ReasonUnknownProvider) {
			t.Errorf("%s: %v, want an explicit refusal", name, err)
		}
	}
	if _, err := s.ReportingReader(kyverno.Contract); !errors.Is(err, provider.ErrNoReporting) {
		t.Errorf("Kyverno's reader: %v", err)
	}
	if _, err := s.ReportingReader(""); err == nil {
		t.Error("an empty contract falls back")
	}
	var none *provider.ReaderSet
	if !provider.NoReaders(none) || !provider.NoReaders((*provider.Registry)(nil)) || !provider.NoReaders(nil) || provider.NoReaders(s) {
		t.Error("NoReaders")
	}
	if (*provider.Registry)(nil).Readers() != nil {
		t.Error("a nil registry has readers")
	}
	if _, serr := none.Lookup(kyverno.Contract); serr == nil {
		t.Error("a nil reader set reads")
	}
}

// Without reader capabilities, the reader set reads exactly as the
// registry does: Kyverno and runtime-registered providers are unchanged.
func TestReaderSetWithoutReadersReadsAsTheRegistry(t *testing.T) {
	base, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	full, err := base.WithReporting(map[string]provider.Reporting{reporttest.Contract: reporttest.Reporting{}})
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*provider.Registry{"descriptors": base, "with reporting": full} {
		s := r.Readers()
		if !slices.Equal(s.Contracts(), r.Contracts()) {
			t.Errorf("%s: contracts %v, registry %v", name, s.Contracts(), r.Contracts())
		}
		show := func(a ...any) string { return fmt.Sprint(a...) }
		for _, c := range []string{"", kyverno.Contract, "konstapel-kyverno/v2", reporttest.Contract, "konstapel-trivy/v1", "kyverno"} {
			d1, e1 := s.Lookup(c)
			d2, e2 := r.Lookup(c)
			if show(d1, e1) != show(d2, e2) {
				t.Errorf("%s: Lookup(%q) %v %v, registry %v %v", name, c, d1, e1, d2, e2)
			}
			for v := range 5 {
				if a, b := show(s.CheckCapture(c, v)), show(r.CheckCapture(c, v)); a != b {
					t.Errorf("%s: CheckCapture(%q, %d) %s, registry %s", name, c, v, a, b)
				}
				if a, b := show(s.CheckEvaluator(c, v)), show(r.CheckEvaluator(c, v)); a != b {
					t.Errorf("%s: CheckEvaluator(%q, %d) %s, registry %s", name, c, v, a, b)
				}
			}
			o1, e1x := s.ReportingOnly(c)
			o2, e2x := r.ReportingOnly(c)
			if show(o1, e1x) != show(o2, e2x) {
				t.Errorf("%s: ReportingOnly(%q)", name, c)
			}
			i1, e1r := s.ReportingReader(c)
			i2, e2r := r.ReportingReader(c)
			if (i1 == nil) != (i2 == nil) || show(e1r) != show(e2r) {
				t.Errorf("%s: ReportingReader(%q) %v, registry %v", name, c, e1r, e2r)
			}
		}
	}
}

func TestReaderCapabilitiesAreValidated(t *testing.T) {
	base, err := provider.New(kyverno.Contract, kyverno.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	withRuntime, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	delivering := kyverno.Descriptor()
	delivering.Name = "konstapel-engine"
	sameKind := reporttest.Descriptor()
	sameKind.Name = "konstapel-other"
	invalid := reporttest.Descriptor()
	invalid.Name = ""
	reader := readerOnly{reporttest.Reporting{}}
	for name, tc := range map[string]struct {
		r    *provider.Registry
		caps []provider.ReaderCapability
		want string
	}{
		"no reader":             {base, []provider.ReaderCapability{{Descriptor: reporttest.Descriptor()}}, "no reader is set"},
		"a runtime provider":    {withRuntime, []provider.ReaderCapability{{Descriptor: reporttest.Descriptor(), Reader: reader}}, "runtime-registered"},
		"Kyverno":               {base, []provider.ReaderCapability{{Descriptor: kyverno.Descriptor(), Reader: reader}}, "runtime-registered"},
		"a delivering provider": {base, []provider.ReaderCapability{{Descriptor: delivering, Reader: reader}}, "not reporting-only"},
		"twice": {base, []provider.ReaderCapability{{Descriptor: reporttest.Descriptor(), Reader: reader},
			{Descriptor: reporttest.Descriptor(), Reader: reader}}, "installed twice"},
		"a claimed check kind": {base, []provider.ReaderCapability{{Descriptor: reporttest.Descriptor(), Reader: reader},
			{Descriptor: sameKind, Reader: reader}}, "is claimed by"},
		"an invalid descriptor": {base, []provider.ReaderCapability{{Descriptor: invalid, Reader: reader}}, "reader capability"},
	} {
		if r, err := tc.r.WithReaders(tc.caps...); r != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	r, err := base.WithReaders(provider.ReaderCapability{Descriptor: reporttest.Descriptor(), Reader: reader})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.WithReaders(provider.ReaderCapability{Descriptor: reporttest.Descriptor(), Reader: reader}); err == nil || !strings.Contains(err.Error(), "installed twice") {
		t.Errorf("installed twice across calls: %v", err)
	}
	// The registry it was built from is unchanged.
	if got := base.Readers().Contracts(); !slices.Equal(got, []string{kyverno.Contract}) {
		t.Errorf("the base registry reads %v", got)
	}
}
