package controller

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// ReasonUnsupportedContent ends a run whose content this controller no
// longer assesses (owner decision 11, 2026-12-24): a profile without
// spec.baseline, content without named baselines (bundle format v1, a
// historical vendored tree), or an engine policy or a staged capture that
// records no baseline because a release before 0.7.0 delivered or froze it.
// Such a run is not interpreted again against other content or a baseline,
// is not retried, and publishes nothing. Packages that earlier releases
// wrote stay readable and replayable; recovery is a new assessment after the
// profile pins format v2 content with an explicit spec.baseline.
const ReasonUnsupportedContent = "UnsupportedContent"

// unsupportedRecovery is the recovery part of every UnsupportedContent
// message.
const unsupportedRecovery = "; this controller does not assess content without a named baseline, and it does not assess the run again against other content or another baseline. Move the profile to content that declares named baselines (format v2) with an explicit spec.baseline, then start a new assessment"

// unsupportedSelection explains why the binding's profile selects content
// that this controller no longer assesses, or is empty. A missing profile
// and a content error keep their own handling: only a profile that
// resolves to content without named baselines, or that names no baseline,
// is unsupported.
func (r *AssessmentRunReconciler) unsupportedSelection(ctx context.Context, b *v1alpha1.ComplianceBinding) (string, error) {
	p := &v1alpha1.ComplianceProfile{}
	if err := r.Client.Get(ctx, client.ObjectKey{Name: b.Spec.ProfileRef.Name}, p); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	if p.Spec.Baseline == "" {
		return fmt.Sprintf("profile %s selects no baseline (spec.baseline is empty, as for a profile written before 0.7.0)", p.Name), nil
	}
	if r.Assess == nil || r.Assess.Content == nil {
		return "", nil
	}
	c, err := r.Assess.Content.Content(ctx, p.Spec.Bundle)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", nil
	}
	if len(c.Bundle.Baselines) == 0 {
		return fmt.Sprintf("profile %s pins %s@%s, which declares no named baselines (bundle format v1)", p.Name, p.Spec.Bundle.Name, p.Spec.Bundle.Digest), nil
	}
	return "", nil
}

// unsupportedContributions explains why a capture assesses a contribution
// that records no baseline, or is empty. Since 0.7.0 targeting renders
// every contribution with its profile's baseline, so a contribution
// without one was delivered or frozen by an earlier release.
func unsupportedContributions(cs []targeting.Contribution, subjects []targeting.EvidenceSubject) string {
	for _, x := range cs {
		if x.Baseline == "" {
			return fmt.Sprintf("the engine policy of %s from %s@%s records no baseline: a release before 0.7.0 delivered it", x.Policy, x.BundleName, x.BundleDigest)
		}
	}
	for _, s := range subjects {
		if s.Baseline == "" {
			return fmt.Sprintf("the expected evidence of %s from %s@%s records no baseline: a release before 0.7.0 delivered it", s.LogicalPolicy, s.BundleName, s.BundleDigest)
		}
	}
	return ""
}

// failUnsupported ends the run with ReasonUnsupportedContent. Nothing was
// published, so the run's condition is Published=False.
func (r *AssessmentRunReconciler) failUnsupported(ctx context.Context, run *v1alpha1.AssessmentRun, why string) error {
	return r.fail(ctx, run, v1alpha1.ConditionPublished, ReasonUnsupportedContent, "unsupported content: "+why+unsupportedRecovery)
}

// unsupportedStaged explains why the run's staged capture is one that a
// release before 0.7.0 froze, or is empty: a contribution or a subject
// without a baseline, or a frozen profile selection without one. A
// selection record that cannot be read keeps its own handling at export.
func (r *AssessmentRunReconciler) unsupportedStaged(run *v1alpha1.AssessmentRun, c collector.CaptureV2) string {
	why := unsupportedContributions(c.Contributions, c.Subjects)
	if why == "" {
		if sel, err := r.readSelection(run); err == nil && sel.Selection != nil && sel.Selection.Baseline == "" {
			why = fmt.Sprintf("the frozen selection of profile %s names no baseline", sel.Profile.Name)
		}
	}
	if why == "" {
		return ""
	}
	return "the staged capture of this run was frozen before the upgrade: " + why
}
