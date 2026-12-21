package targeting

import (
	"fmt"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// BundleBaseline is one named baseline of pinned content (bundle format v2)
// as targeting sees it: its name and the logical policies that have an
// authored mapping in it. The content source derives Policies from verified
// mappings (internal/bundle/baselinecheck); targeting never infers a mapping.
type BundleBaseline struct {
	Name string `json:"name"`
	// Policies are the logical policies with a mapping in this baseline,
	// sorted and unique.
	Policies []string `json:"policies"`
}

// BaselineSelection is a profile's baseline selection checked against its
// pinned content (SelectBaseline). The resolver and the profile status use
// the same check, so they always report the same problem.
type BaselineSelection struct {
	// Problem explains why the selection is invalid as a whole, or is
	// empty. An invalid selection resolves no policy of the profile.
	Problem string
	// Baseline is the selected baseline, when the content declares named
	// baselines and the selection is valid.
	Baseline string
	mapped   map[string]bool
}

// SelectBaseline checks the baseline that a profile selects against its
// content. These rules hold during the 0.7.0 transition
// (enable-independent-bundle-authoring):
//
//   - Content with named baselines (bundle.Baselines not empty, format v2)
//     requires an explicit baseline that the content declares. Nothing is
//     chosen for the profile: not a first-listed, a single or a NIST
//     baseline.
//   - Content without named baselines (format v1, LocalContent) refuses a
//     baseline, and resolves a profile without one exactly as before.
//
// Selecting a baseline never adds a target, a policy or an exception
// eligibility: it only restricts the selectable policies (Unmapped).
func SelectBaseline(baseline string, b *Bundle) BaselineSelection {
	if len(b.Baselines) == 0 {
		if baseline != "" {
			return BaselineSelection{Problem: fmt.Sprintf("baseline %q is selected, but bundle %s@%s declares no named baselines; remove spec.baseline or pin content that declares baselines", baseline, b.Name, b.Digest)}
		}
		return BaselineSelection{}
	}
	names := make([]string, 0, len(b.Baselines))
	for _, bl := range b.Baselines {
		names = append(names, bl.Name)
	}
	slices.Sort(names)
	if baseline == "" {
		return BaselineSelection{Problem: fmt.Sprintf("no baseline is selected; bundle %s@%s declares named baselines (%s), so spec.baseline must name one of them", b.Name, b.Digest, strings.Join(names, ", "))}
	}
	for _, bl := range b.Baselines {
		if bl.Name != baseline {
			continue
		}
		mapped := make(map[string]bool, len(bl.Policies))
		for _, p := range bl.Policies {
			mapped[p] = true
		}
		return BaselineSelection{Baseline: baseline, mapped: mapped}
	}
	return BaselineSelection{Problem: fmt.Sprintf("baseline %q is not declared by bundle %s@%s; it declares %s", baseline, b.Name, b.Digest, strings.Join(names, ", "))}
}

// Unmapped explains why a selected policy cannot be selected under a valid
// baseline selection: it has no mapping in the selected baseline. It is
// empty for a mapped policy and for content without named baselines. The
// policy is rejected, never dropped and never moved to another baseline.
func (s BaselineSelection) Unmapped(policy string) string {
	if s.Baseline == "" || s.mapped[policy] {
		return ""
	}
	return fmt.Sprintf("policy %q has no mapping in baseline %q; select only policies that the baseline maps, or select another baseline in another ComplianceProfile", policy, s.Baseline)
}

// ProfileBaseline is SelectBaseline for a profile.
func ProfileBaseline(p *v1alpha1.ComplianceProfile, b *Bundle) BaselineSelection {
	return SelectBaseline(p.Spec.Baseline, b)
}

// cloneBaselines deep-copies baselines.
func cloneBaselines(in []BundleBaseline) []BundleBaseline {
	if in == nil {
		return nil
	}
	out := make([]BundleBaseline, len(in))
	for i, b := range in {
		out[i] = BundleBaseline{Name: b.Name, Policies: slices.Clone(b.Policies)}
	}
	return out
}

// Clone returns a deep copy of the bundle metadata.
func (b Bundle) Clone() Bundle {
	out := b
	out.Policies = slices.Clone(b.Policies)
	for i := range out.Policies {
		out.Policies[i].ParameterTypes = slices.Clone(out.Policies[i].ParameterTypes)
	}
	out.Baselines = cloneBaselines(b.Baselines)
	return out
}

// GenericParametersUnresolved explains why a policy that declares a
// parameter schema under the generic parameter contract is rejected
// (BundlePolicy.GenericParameters): the resolver does not compute its
// effective parameters yet (enable-independent-bundle-authoring task 3.3),
// and a policy is never delivered without them.
func GenericParametersUnresolved(policy string) string {
	return fmt.Sprintf("policy %q declares parameters under the generic parameter contract; this controller does not resolve their effective values yet", policy)
}
