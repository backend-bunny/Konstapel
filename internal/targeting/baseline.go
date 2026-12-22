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
// content (enable-independent-bundle-authoring, task 6.1):
//
//   - The content must declare named baselines (format v2 content and the
//     built-in vendored content). Content without them (format v1, a
//     historical vendored tree) does not resolve, with or without a selected baseline: v1 targeting is
//     removed. Historical packages are read and replayed from their own
//     records, not through this check.
//   - The profile must select one baseline that the content declares.
//     Nothing is chosen for the profile: not a first-listed, a single or a
//     NIST baseline.
//
// Selecting a baseline never adds a target, a policy or an exception
// eligibility: it only restricts the selectable policies (Unmapped). The
// selected name is part of each contribution (Contribution.Baseline) and of
// its revision (contract version 2).
func SelectBaseline(baseline string, b *Bundle) BaselineSelection {
	if len(b.Baselines) == 0 {
		return BaselineSelection{Problem: fmt.Sprintf("bundle %s@%s declares no named baselines (bundle format v1), and content without named baselines no longer resolves; pin bundle content that declares baselines (format v2) and name one of them in spec.baseline", b.Name, b.Digest)}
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
// empty for a mapped policy. The policy is rejected, never dropped and
// never moved to another baseline. A selection with a Problem resolves no
// policy, so callers check Problem first.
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
		out.Policies[i].ParameterSchema = slices.Clone(out.Policies[i].ParameterSchema)
	}
	out.Baselines = cloneBaselines(b.Baselines)
	return out
}
