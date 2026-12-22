package targeting

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored/vendoredtest"
)

// vendoredAll serves every vendored policy with the verified named
// baselines, as the controller's content source does.
func vendoredAll(t *testing.T) (*Content, v1alpha1.BundleReference) {
	t.Helper()
	lc := LocalContent{Root: "../../content", Name: "konstapel-vendored", Policies: assessment.ShippedPolicies, Baselines: vendoredBaselines("../../content")}
	ref := v1alpha1.BundleReference{Name: lc.Name, Digest: vendoredDigest(t)}
	c, err := lc.Content(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return c, ref
}

// The vendored content declares the named baseline
// nist-800-53-rev5-moderate (enable-independent-bundle-authoring 6.1),
// which maps every vendored policy. LocalContent serves it from the
// verified reader that the caller injects, so the vendored content follows
// the rules of content with named baselines: a profile without a baseline
// or with an undeclared one resolves nothing, and a profile that selects
// it resolves every selected policy under that baseline.
func TestLocalContentServesVendoredBaselines(t *testing.T) {
	c, ref := vendoredAll(t)
	want := slices.Sorted(maps.Keys(assessment.ShippedPolicies))
	if len(c.Bundle.Baselines) != 1 || c.Bundle.Baselines[0].Name != vendoredBaseline || !slices.Equal(c.Bundle.Baselines[0].Policies, want) {
		t.Fatalf("baselines %+v, want %s mapping %v", c.Bundle.Baselines, vendoredBaseline, want)
	}
	var policies []v1alpha1.ProfilePolicy
	for _, p := range want {
		policies = append(policies, selfService(p, time.Hour))
	}
	for name, tc := range map[string]struct {
		baseline string
		problem  []string
	}{
		"missing": {"", []string{"no baseline is selected", "(" + vendoredBaseline + ")", "spec.baseline must name one"}},
		"unknown": {"nist-800-53-rev5-high", []string{`baseline "nist-800-53-rev5-high" is not declared`, "it declares " + vendoredBaseline}},
		"mapped":  {vendoredBaseline, nil},
	} {
		t.Run(name, func(t *testing.T) {
			p := profile("prof", policies...)
			p.Spec.Bundle, p.Spec.Baseline = ref, tc.baseline
			br := resolveOne(c.Bundle, p, nil)
			if tc.problem == nil {
				if len(br.Errors) != 0 || !slices.Equal(contributedPolicies(br), want) {
					t.Fatalf("errors %+v, contributions %v", br.Errors, contributedPolicies(br))
				}
				for _, k := range br.Contributions {
					if k.Baseline != vendoredBaseline || k.BundleDigest != ref.Digest {
						t.Fatalf("contribution %+v", k)
					}
				}
				return
			}
			if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Reason != ReasonInvalidConfiguration || br.Errors[0].Policy != "" {
				t.Fatalf("errors %+v, contributions %v: want one binding-level InvalidConfiguration and nothing resolved", br.Errors, contributedPolicies(br))
			}
			for _, w := range tc.problem {
				if !strings.Contains(br.Errors[0].Message, w) {
					t.Errorf("message %q lacks %q", br.Errors[0].Message, w)
				}
			}
		})
	}
}

// A policy that the injected baselines do not map is rejected by policy,
// never dropped; a reader failure makes the content unavailable; and a
// historical tree without named baselines has none. Since task 6.1 such a
// tree no longer resolves: a profile of it, with or without a baseline,
// resolves nothing.
func TestLocalContentBaselineReader(t *testing.T) {
	_, ref := vendoredAll(t)
	partial := LocalContent{Root: "../../content", Name: ref.Name, Policies: assessment.ShippedPolicies,
		Baselines: func(string) ([]BundleBaseline, error) {
			return []BundleBaseline{{Name: vendoredBaseline, Policies: []string{"disallow-privileged-containers"}}}, nil
		}}
	c, err := partial.Content(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	p := profile("prof", selfService("disallow-privileged-containers", time.Hour), selfService("require-run-as-nonroot", time.Hour))
	p.Spec.Bundle, p.Spec.Baseline = ref, vendoredBaseline
	br := resolveOne(c.Bundle, p, nil)
	if !slices.Equal(contributedPolicies(br), []string{"disallow-privileged-containers"}) || len(br.Errors) != 1 ||
		br.Errors[0].Policy != "require-run-as-nonroot" || !strings.Contains(br.Errors[0].Message, "has no mapping in baseline") {
		t.Fatalf("contributions %v, errors %+v", contributedPolicies(br), br.Errors)
	}

	failing := partial
	failing.Baselines = func(string) ([]BundleBaseline, error) { return nil, errors.New("record does not verify") }
	if _, err := failing.Content(context.Background(), ref); !errors.Is(err, ErrContentUnavailable) || !strings.Contains(err.Error(), "record does not verify") {
		t.Fatalf("reader failure: %v", err)
	}

	root := vendoredtest.HistoricalRoot(t, "../..")
	historical := LocalContent{Root: filepath.Join(root, "content"), Name: ref.Name, Policies: assessment.ShippedPolicies, Baselines: vendoredBaselines(filepath.Join(root, "content"))}
	href := v1alpha1.BundleReference{Name: ref.Name, Digest: vendoredtest.HistoricalDigest}
	hc, err := historical.Content(context.Background(), href)
	if err != nil {
		t.Fatal(err)
	}
	if hc.Bundle.Baselines != nil {
		t.Fatalf("historical tree baselines %+v", hc.Bundle.Baselines)
	}
	hp := v1Profile("prof", selfService("disallow-privileged-containers", time.Hour))
	hp.Spec.Bundle = href
	if br := resolveOne(hc.Bundle, hp, nil); len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Policy != "" ||
		br.Errors[0].Reason != ReasonInvalidConfiguration || !strings.Contains(br.Errors[0].Message, "declares no named baselines") ||
		!strings.Contains(br.Errors[0].Message, "no longer resolves") {
		t.Fatalf("historical profile: errors %+v, contributions %+v", br.Errors, br.Contributions)
	}
	hp.Spec.Baseline = vendoredBaseline
	if br := resolveOne(hc.Bundle, hp, nil); len(br.Contributions) != 0 || len(br.Errors) != 1 || !strings.Contains(br.Errors[0].Message, "declares no named baselines") {
		t.Fatalf("historical profile with a baseline: errors %+v", br.Errors)
	}

	// The reader must describe the tree that LocalContent verified.
	if _, err := vendoredBaselines("../../content")("sha256:" + strings.Repeat("0", 64)); err == nil {
		t.Fatal("the reader accepted another digest")
	}
}
