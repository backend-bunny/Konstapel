package targeting

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// baselineBundle is content with named baselines (bundle format v2): custom
// maps p1 and p2, ccm maps only p1.
func baselineBundle() Bundle {
	b := testBundle()
	b.Baselines = []BundleBaseline{
		{Name: "custom", Policies: []string{"p1", "p2"}},
		{Name: "ccm", Policies: []string{"p1"}},
	}
	return b
}

func baselineProfile(baseline string, policies ...v1alpha1.ProfilePolicy) v1alpha1.ComplianceProfile {
	p := profile("prof", policies...)
	p.Spec.Baseline = baseline
	return p
}

func resolveOne(bundle Bundle, p v1alpha1.ComplianceProfile, sel ProviderSelector) BindingResult {
	r := Resolve(Input{
		Cluster: "c", Bundles: []Bundle{bundle}, Profiles: []v1alpha1.ComplianceProfile{p},
		Bindings:   []v1alpha1.ComplianceBinding{binding("bind", p.Name, v1alpha1.ModeDeny, v1alpha1.NamespaceSelector{})},
		Namespaces: []Namespace{ns("team-a"), ns("team-b")},
		Selector:   sel,
	})
	return r.Bindings[0]
}

func contributedPolicies(br BindingResult) []string {
	out := []string{}
	for _, c := range br.Contributions {
		out = append(out, c.Policy)
	}
	return out
}

// Spec: Missing or unknown baseline. A profile of content with named
// baselines that selects none, or a baseline the content does not declare,
// resolves nothing; Konstapel never chooses a first-listed, single or NIST
// baseline. Exceptions stay Forbidden.
func TestMissingOrUnknownBaseline(t *testing.T) {
	single := baselineBundle()
	single.Baselines = single.Baselines[:1]
	for name, tc := range map[string]struct {
		bundle   Bundle
		baseline string
		want     []string
	}{
		"missing":                        {baselineBundle(), "", []string{"no baseline is selected", "(ccm, custom)", "spec.baseline must name one"}},
		"missing with a single baseline": {single, "", []string{"no baseline is selected", "(custom)"}},
		"unknown":                        {baselineBundle(), "nist-moderate", []string{`baseline "nist-moderate" is not declared`, "it declares ccm, custom"}},
		"case differs":                   {baselineBundle(), "Custom", []string{`baseline "Custom" is not declared`}},
	} {
		t.Run(name, func(t *testing.T) {
			p := baselineProfile(tc.baseline, selfService("p1", time.Hour), selfService("p2", time.Hour))
			r := Resolve(Input{
				Cluster: "c", Bundles: []Bundle{tc.bundle}, Profiles: []v1alpha1.ComplianceProfile{p},
				Bindings:   []v1alpha1.ComplianceBinding{binding("bind", "prof", v1alpha1.ModeDeny, v1alpha1.NamespaceSelector{})},
				Namespaces: []Namespace{ns("team-a")},
			})
			br := r.Bindings[0]
			if len(br.Contributions) != 0 {
				t.Fatalf("contributions %v: an invalid selection must resolve nothing", contributedPolicies(br))
			}
			if len(br.Errors) != 1 || br.Errors[0].Reason != ReasonInvalidConfiguration || br.Errors[0].Policy != "" {
				t.Fatalf("errors %+v: want one binding-level InvalidConfiguration", br.Errors)
			}
			for _, w := range tc.want {
				if !strings.Contains(br.Errors[0].Message, w) {
					t.Errorf("message %q does not contain %q", br.Errors[0].Message, w)
				}
			}
			if len(br.Targets) != 1 {
				t.Errorf("targets %v: scope is still reported", br.Targets)
			}
			for _, e := range r.Eligibility {
				if e.Effective != v1alpha1.ExceptionsForbidden {
					t.Errorf("eligibility %+v: an invalid baseline must never authorize exceptions", e)
				}
			}
		})
	}
}

// Spec: Selected check has no baseline mapping. The unmapped policy is
// rejected with the selected baseline named, never dropped, never moved to
// another baseline; mapped policies resolve.
func TestUnmappedSelectedCheck(t *testing.T) {
	br := resolveOne(baselineBundle(), baselineProfile("ccm", v1alpha1.ProfilePolicy{Name: "p1"}, v1alpha1.ProfilePolicy{Name: "p2"}), nil)
	if got := contributedPolicies(br); !slices.Equal(got, []string{"p1"}) {
		t.Fatalf("contributions %v, want only the mapped p1", got)
	}
	if len(br.Errors) != 1 || br.Errors[0].Policy != "p2" || br.Errors[0].Reason != ReasonInvalidConfiguration ||
		!strings.Contains(br.Errors[0].Message, `policy "p2" has no mapping in baseline "ccm"`) {
		t.Fatalf("errors %+v", br.Errors)
	}

	// The same policies under the baseline that maps both resolve.
	br = resolveOne(baselineBundle(), baselineProfile("custom", v1alpha1.ProfilePolicy{Name: "p1"}, v1alpha1.ProfilePolicy{Name: "p2"}), nil)
	if got := contributedPolicies(br); !slices.Equal(got, []string{"p1", "p2"}) || len(br.Errors) != 0 {
		t.Fatalf("custom: contributions %v, errors %+v", got, br.Errors)
	}

	// An unmapped check never reaches provider selection, so selection
	// can neither accept it nor explain it away.
	var asked []string
	sel := func(req SelectionRequest) SelectionVerdict {
		for _, c := range req.Checks {
			asked = append(asked, c.Name)
		}
		return SelectionVerdict{Delivery: true}
	}
	b := baselineBundle()
	b.Provider = "konstapel-kyverno/v1"
	br = resolveOne(b, baselineProfile("ccm", v1alpha1.ProfilePolicy{Name: "p1"}, v1alpha1.ProfilePolicy{Name: "p2"}), sel)
	if !slices.Equal(asked, []string{"p1"}) {
		t.Fatalf("selection saw %v, want only p1", asked)
	}
	if got := contributedPolicies(br); !slices.Equal(got, []string{"p1"}) || len(br.Errors) != 1 || br.Errors[0].Policy != "p2" {
		t.Fatalf("with selection: contributions %v, errors %+v", got, br.Errors)
	}
}

// Task 6.1 removed v1 targeting: content without named baselines (bundle
// format v1) resolves no policy of a profile, with or without a selected
// baseline, and the problem names the bundle and the migration. Nothing
// falls back to the earlier unscoped resolution.
func TestContentWithoutBaselinesDoesNotResolve(t *testing.T) {
	v1 := v1Bundle()
	for _, baseline := range []string{"", "custom", "nist-800-53-rev5-moderate"} {
		p := baselineProfile(baseline, v1alpha1.ProfilePolicy{Name: "p1"}, v1alpha1.ProfilePolicy{Name: "p2"})
		br := resolveOne(v1, p, nil)
		if len(br.Contributions) != 0 || len(br.Errors) != 1 || br.Errors[0].Policy != "" ||
			br.Errors[0].Reason != ReasonInvalidConfiguration ||
			!strings.Contains(br.Errors[0].Message, "declares no named baselines") ||
			!strings.Contains(br.Errors[0].Message, "no longer resolves") ||
			!strings.Contains(br.Errors[0].Message, v1.Name+"@"+v1.Digest) {
			t.Fatalf("baseline %q: contributions %v, errors %+v", baseline, contributedPolicies(br), br.Errors)
		}
		sel := SelectBaseline(baseline, &v1)
		if sel.Problem == "" || sel.Baseline != "" || sel.Unmapped("p1") != "" {
			t.Fatalf("baseline %q: selection %+v", baseline, sel)
		}
	}
}

// Unchanged administrator authority: selecting a baseline restricts what a
// profile resolves and never adds a target, a policy or an exception
// eligibility. Two baselines that both map all policies of a profile
// resolve the same targets, policies and eligibility, apart from the
// baseline identity that each contribution records and its revision covers
// (contract version 2). Before task 6.1 the reference was the same profile
// on content without baselines, which no longer resolves.
func TestBaselineSelectionAddsNoAuthority(t *testing.T) {
	policies := []v1alpha1.ProfilePolicy{selfService("p1", time.Hour), {Name: "p2"}}
	in := func(b Bundle, p v1alpha1.ComplianceProfile) Input {
		return Input{Cluster: "c", Bundles: []Bundle{b}, Profiles: []v1alpha1.ComplianceProfile{p},
			Bindings: []v1alpha1.ComplianceBinding{binding("bind", "prof", v1alpha1.ModeAudit,
				v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "a"}})},
			Namespaces: []Namespace{ns("team-a", "team", "a"), ns("other")}}
	}
	twoFull := baselineBundle()
	twoFull.Baselines = append(twoFull.Baselines, BundleBaseline{Name: "all", Policies: []string{"p1", "p2"}})
	plain := Resolve(in(twoFull, baselineProfile("all", policies...)))
	selected := Resolve(in(twoFull, baselineProfile("custom", policies...)))
	for _, c := range selected.Bindings[0].Contributions {
		if c.Baseline != "custom" {
			t.Fatalf("contribution %s records baseline %q", c.Policy, c.Baseline)
		}
	}
	if got := contributedPolicies(selected.Bindings[0]); !slices.Equal(got, []string{"p1", "p2"}) {
		t.Fatalf("contributions %v, want p1 and p2", got)
	}
	if got := targetNames(selected, "bind"); !slices.Equal(got, []string{"team-a"}) {
		t.Fatalf("targets %v: the binding selects only team-a", got)
	}
	for _, e := range selected.Eligibility {
		want := v1alpha1.ExceptionsForbidden
		if e.Policy == "p1" {
			want = v1alpha1.ExceptionsSelfService
		}
		if e.Effective != want {
			t.Fatalf("eligibility %+v, want %s", e, want)
		}
	}
	withoutIdentity := func(r Result) Result {
		raw, _ := json.Marshal(r)
		var out Result
		_ = json.Unmarshal(raw, &out)
		for i := range out.Bindings {
			for j := range out.Bindings[i].Contributions {
				out.Bindings[i].Contributions[j].Baseline, out.Bindings[i].Contributions[j].Revision = "", ""
			}
		}
		for i := range out.Eligibility {
			for j := range out.Eligibility[i].Contributors {
				out.Eligibility[i].Contributors[j].Revision = ""
			}
		}
		return out
	}
	if equalJSON(plain, selected) {
		t.Fatal("the baseline identity does not reach the revisions")
	}
	plain, selected = withoutIdentity(plain), withoutIdentity(selected)
	if !equalJSON(plain, selected) {
		t.Fatalf("two fully mapped baselines differ apart from identity\nall    %+v\ncustom %+v", plain, selected)
	}

	// Under a baseline that does not map p2, p2 is not contributed and its
	// SelfService eligibility is not granted.
	narrowed := Resolve(in(baselineBundle(), baselineProfile("ccm", selfService("p1", time.Hour), selfService("p2", time.Hour))))
	if got := targetNames(narrowed, "bind"); !slices.Equal(got, []string{"team-a"}) {
		t.Fatalf("targets %v: a baseline never changes the namespace scope", got)
	}
	for _, e := range narrowed.Eligibility {
		if e.Policy == "p2" && e.Effective != v1alpha1.ExceptionsForbidden {
			t.Fatalf("unmapped p2 eligibility %+v, want Forbidden", e)
		}
	}
}

// Baseline-change invalidation: a baseline edit is a profile spec edit, so
// it advances metadata.generation, which every enforcement and check
// revision covers. Engine policy names and exception acceptances, bound to
// the revision, are therefore new; changing back to the earlier baseline
// is a further generation and never revives the earlier revision.
func TestBaselineChangeInvalidatesRevisions(t *testing.T) {
	revisions := func(baseline string, generation int64) map[string]string {
		p := baselineProfile(baseline, v1alpha1.ProfilePolicy{Name: "p1"})
		p.Generation = generation
		br := resolveOne(baselineBundle(), p, nil)
		if len(br.Contributions) != 1 {
			t.Fatalf("baseline %s: contributions %v errors %+v", baseline, contributedPolicies(br), br.Errors)
		}
		c := br.Contributions[0]
		return map[string]string{"revision": c.Revision, "policy": PolicyName(c)}
	}
	first := revisions("custom", 1)
	switched := revisions("ccm", 2)
	reverted := revisions("custom", 3)
	for k := range first {
		if first[k] == switched[k] || switched[k] == reverted[k] || first[k] == reverted[k] {
			t.Fatalf("%s did not change with the baseline edits: %s, %s, %s", k, first[k], switched[k], reverted[k])
		}
	}
	if again := revisions("custom", 1); again["revision"] != first["revision"] {
		t.Fatal("the same profile generation must keep its revision")
	}
}

func TestBundleCloneIsDeep(t *testing.T) {
	b := baselineBundle()
	b.Policies[0].ParameterSchema = []byte(`{}`)
	c := b.Clone()
	c.Baselines[0].Policies[0] = "changed"
	c.Policies[0].ParameterSchema[0] = 'x'
	c.Baselines = append(c.Baselines, BundleBaseline{Name: "extra"})
	if b.Baselines[0].Policies[0] != "p1" || string(b.Policies[0].ParameterSchema) != "{}" || len(b.Baselines) != 2 {
		t.Fatalf("clone shares memory with the original: %+v", b)
	}
}
