package controller

// Registration changes and binding resolution (add-assessment-provider-
// contract 6.3, Decision 8 option a). A registered provider contract is
// judged during selection, never in a bundle's acceptance key, so a
// registration change re-verifies nothing: it requeues exactly the
// bindings whose content names that provider, and they select again from
// the current registrations.

import (
	"context"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// bindingsForProvider maps a registration to the bindings whose profile's
// content names its provider. Content is read through the content source
// (an acceptance under current revisions; nothing is verified again). A
// profile whose content cannot be read is included: its bindings resolve
// again and report why.
func bindingsForProvider(c client.Client, content targeting.ContentSource) handler.MapFunc {
	return func(ctx context.Context, o client.Object) []reconcile.Request {
		ap, ok := o.(*v1alpha1.AssessmentProvider)
		if !ok {
			return nil
		}
		var profiles v1alpha1.ComplianceProfileList
		if err := c.List(ctx, &profiles); err != nil {
			return nil
		}
		names := map[v1alpha1.BundleReference]bool{}
		var out []reconcile.Request
		for _, p := range profiles.Items {
			hit, seen := names[p.Spec.Bundle]
			if !seen {
				got, err := content.Content(ctx, p.Spec.Bundle)
				hit = err != nil || providerName(got.Bundle.Provider) == ap.Spec.Provider.Name
				names[p.Spec.Bundle] = hit
			}
			if !hit {
				continue
			}
			var list v1alpha1.ComplianceBindingList
			if err := c.List(ctx, &list, client.MatchingFields{ProfileRefIndex: p.Name}); err != nil {
				continue
			}
			out = append(out, requests(list.Items)...)
		}
		return out
	}
}

func providerName(contract string) string {
	name, _, _ := strings.Cut(contract, "/")
	return name
}

// providerSelectionChanged passes the registration changes selection
// depends on: creation, deletion, a new generation, deletion starting,
// and a changed Ready condition or observed identity. A re-probe that only
// refreshes the observation time does not pass; bindings selected through
// a registration are requeued within the maximum status age instead.
func providerSelectionChanged() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*v1alpha1.AssessmentProvider)
		n, ok2 := e.ObjectNew.(*v1alpha1.AssessmentProvider)
		if !ok1 || !ok2 {
			return true
		}
		if o.Generation != n.Generation || (o.DeletionTimestamp == nil) != (n.DeletionTimestamp == nil) || o.Status.ObservedGeneration != n.Status.ObservedGeneration {
			return true
		}
		or, nr := meta.FindStatusCondition(o.Status.Conditions, v1alpha1.ProviderConditionReady), meta.FindStatusCondition(n.Status.Conditions, v1alpha1.ProviderConditionReady)
		if (or == nil) != (nr == nil) || or != nil && (or.Status != nr.Status || or.Reason != nr.Reason || or.ObservedGeneration != nr.ObservedGeneration) {
			return true
		}
		oi, ni := o.Status.Identity.DeepCopy(), n.Status.Identity.DeepCopy()
		if oi != nil && ni != nil {
			oi.ObservedAt = ni.ObservedAt
		}
		return !equality.Semantic.DeepEqual(oi, ni)
	}}
}
