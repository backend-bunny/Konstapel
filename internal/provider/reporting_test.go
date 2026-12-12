package provider_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
)

// In-tree reporting implementations are installed beside their
// descriptors, looked up by contract, and never fall back
// (add-trivy-vulnerability-assessment design Decision 5).

type nopReporting struct{}

func (nopReporting) Collect(context.Context, provider.ReportingCollection, provider.Sources) (json.RawMessage, []string, error) {
	return nil, nil, nil
}
func (nopReporting) Evaluate(provider.ReportingInput) (provider.ReportingEvaluation, error) {
	return provider.ReportingEvaluation{}, nil
}
func (nopReporting) Extractor(int) projection.Extractor { return nil }

func TestReportingImplementationsAreLookedUpByContract(t *testing.T) {
	base, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor())
	if err != nil {
		t.Fatal(err)
	}
	r, err := base.WithReporting(map[string]provider.Reporting{reporttest.Contract: reporttest.Reporting{}})
	if err != nil {
		t.Fatal(err)
	}
	if impl, err := r.Reporting(reporttest.Contract); err != nil || impl == nil {
		t.Fatalf("installed implementation: %v", err)
	}
	// Only contracts with an implementation are in-tree reporting
	// providers; an installed reporting-only descriptor alone is not one.
	if got := r.ReportingContracts(); !slices.Equal(got, []string{reporttest.Contract}) {
		t.Fatalf("reporting contracts %v", got)
	}
	if got := base.ReportingContracts(); len(got) != 0 {
		t.Fatalf("the base registry lists reporting contracts %v", got)
	}
	// The registry it was built from is unchanged.
	if _, err := base.Reporting(reporttest.Contract); !errors.Is(err, provider.ErrNoReporting) {
		t.Fatalf("the base registry: %v", err)
	}
	for contract, want := range map[string]string{
		"":                        "no provider contract is named",
		kyverno.Contract:          provider.ErrNoReporting.Error(),
		"konstapel-reporttest/v2": "is not installed; this build installs konstapel-reporttest/v1",
		"konstapel-trivy/v1":      "is not installed",
		"reporttest":              "must look like name/vN",
	} {
		if impl, err := r.Reporting(contract); impl != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v %v, want %q", contract, impl, err, want)
		}
	}
}

func TestReportingImplementationsNeedAnInstalledReportingOnlyContract(t *testing.T) {
	engine := reporttest.Descriptor()
	engine.Name = "konstapel-engine"
	engine.Checks = []provider.CheckKind{{Kind: "engine.konstapel.io/v1/Policy", Delivery: true, Modes: []v1alpha1.EnforcementMode{v1alpha1.ModeAudit, v1alpha1.ModeDeny},
		Parameters: provider.ParameterContract{Source: provider.ParametersNone}}}
	base, err := provider.New(kyverno.Contract, kyverno.Descriptor(), reporttest.Descriptor(), engine)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		impls map[string]provider.Reporting
		want  string
	}{
		"an uninstalled contract": {map[string]provider.Reporting{"konstapel-trivy/v1": nopReporting{}}, "the contract is not installed"},
		"another version":         {map[string]provider.Reporting{"konstapel-reporttest/v2": nopReporting{}}, "the contract is not installed"},
		"a delivering provider":   {map[string]provider.Reporting{kyverno.Contract: nopReporting{}}, "not reporting-only"},
		"a partly delivering one": {map[string]provider.Reporting{engine.Contract(): nopReporting{}}, "not reporting-only"},
		"no implementation":       {map[string]provider.Reporting{reporttest.Contract: nil}, "is not set"},
		"a malformed contract":    {map[string]provider.Reporting{"reporttest": nopReporting{}}, "the contract is not installed"},
	} {
		if r, err := base.WithReporting(tc.impls); r != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	once, err := base.WithReporting(map[string]provider.Reporting{reporttest.Contract: nopReporting{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := once.WithReporting(map[string]provider.Reporting{reporttest.Contract: nopReporting{}}); err == nil || !strings.Contains(err.Error(), "installed twice") {
		t.Errorf("installed twice: %v", err)
	}
}
