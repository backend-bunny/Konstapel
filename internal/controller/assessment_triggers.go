package controller

// Triggers of the last-assessment current status (add-reporting-current-
// status task 3.6, design Decision 6). The derivation runs on every
// reconciliation of a reporting-only binding. Besides the watches the
// assessment controller already has, this file adds:
//
//   - a fan-out of the bundle Trigger's binding events, so the binding
//     controller and the assessment controller each receive every event
//     (a channel source has one consumer);
//   - Pod changes, only when an installed in-tree provider declares the
//     Containers inventory shape (production has none);
//   - a bounded periodic recheck of reporting-only bindings, which catches
//     dropped events. It reads cached objects only: it never calls a
//     provider and never creates a run, a request or a scan.

import (
	"context"
	"hash/fnv"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider"
)

// assessmentTriggers are the optional inputs of the assessment controller's
// last-assessment triggers.
type assessmentTriggers struct {
	// BindingEvents carries the bundle source, trust and resolution
	// changes (one consumer of the fan-out); nil without OCI bundles.
	BindingEvents <-chan event.GenericEvent
	// Providers enables the AssessmentProvider watch (registered providers).
	Providers bool
}

// ReportingRecheck is the longest time a reporting-only binding goes
// without a reconciliation during healthy operation. It is a conservative
// implementation default, not an availability guarantee under API outages.
const ReportingRecheck = 5 * time.Minute

// reportingRecheckJitter is the largest amount the recheck of one binding
// is shortened by; the interval never exceeds ReportingRecheck.
const reportingRecheckJitter = 30 * time.Second

// recheckAfter is the recheck delay of the binding with uid: a fixed
// per-binding offset in [ReportingRecheck-jitter, ReportingRecheck], so
// bindings do not all reconcile together and the bound holds.
func recheckAfter(uid string) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(uid))
	return ReportingRecheck - time.Duration(h.Sum32())%reportingRecheckJitter
}

// fanOutEvents forwards every event of in to every channel of outs, in
// order, until ctx ends. A send blocks until its consumer takes the event,
// so no consumer misses one.
type fanOutEvents struct {
	in   <-chan event.GenericEvent
	outs []chan<- event.GenericEvent
}

// NeedLeaderElection is true: the controllers it feeds run on the leader,
// like the bundle Trigger that is its source.
func (f *fanOutEvents) NeedLeaderElection() bool { return true }

func (f *fanOutEvents) Start(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-f.in:
			for _, out := range f.outs {
				select {
				case out <- ev:
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
}

// needsPodWatch reports whether an installed provider declares the
// Containers inventory shape, which freezes Pod images.
func needsPodWatch(reg *provider.Registry) bool {
	if reg == nil {
		return false
	}
	return slices.ContainsFunc(reg.Descriptors(), func(d provider.Descriptor) bool { return d.Inventory == provider.InventoryContainers })
}

// podInventoryChanged passes the Pod updates that change the container
// inventory: a container image, an image ID or the assigned node.
func podInventoryChanged() predicate.Funcs {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		o, ok1 := e.ObjectOld.(*corev1.Pod)
		n, ok2 := e.ObjectNew.(*corev1.Pod)
		if !ok1 || !ok2 {
			return true
		}
		return podInventory(o) != podInventory(n)
	}}
}

func podInventory(p *corev1.Pod) string {
	s := p.Spec.NodeName + "\x00" + string(p.UID)
	for _, cs := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers} {
		for _, c := range cs {
			s += "\x00" + c.Name + "=" + c.Image
		}
	}
	for _, c := range p.Spec.EphemeralContainers {
		s += "\x00" + c.Name + "=" + c.Image
	}
	for _, cs := range [][]corev1.ContainerStatus{p.Status.InitContainerStatuses, p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses} {
		for _, c := range cs {
			s += "\x00" + c.Name + "@" + c.ImageID
		}
	}
	return s
}

// bindingsForPod maps a Pod to the reporting-only bindings (those that
// record a last-assessment basis) whose namespace selector selects the
// Pod's namespace. Other bindings are not enqueued.
func bindingsForPod(c client.Client) handler.MapFunc {
	return func(ctx context.Context, o client.Object) []reconcile.Request {
		ns := &corev1.Namespace{}
		if err := c.Get(ctx, client.ObjectKey{Name: o.GetNamespace()}, ns); err != nil {
			return nil
		}
		var list v1alpha1.ComplianceBindingList
		if err := c.List(ctx, &list); err != nil {
			return nil
		}
		var hit []v1alpha1.ComplianceBinding
		for _, b := range list.Items {
			if a := b.Status.Assessment; a == nil || a.Current == nil || a.Current.Basis == nil {
				continue
			}
			if sel, err := b.Spec.NamespaceSelector.AsSelector(); err != nil || sel.Matches(labels.Set(ns.Labels)) {
				hit = append(hit, b)
			}
		}
		return requests(hit)
	}
}
