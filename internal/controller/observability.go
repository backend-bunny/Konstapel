package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/sources"
	"github.com/backend-bunny/Konstapel/internal/bundle/stack"
	"github.com/backend-bunny/Konstapel/internal/capability"
	"github.com/backend-bunny/Konstapel/internal/observability"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// capabilityChecker is the capability owner's cached check.
type capabilityChecker interface {
	Check(ctx context.Context, n capability.Name) capability.Result
}

// observedCapabilities are the capabilities the manager always uses.
var observedCapabilities = map[capability.Name]observability.Capability{
	capability.Delivery:   observability.CapabilityPolicyDelivery,
	capability.Assessment: observability.CapabilityAssessment,
}

// providerEvidence is the installed providers' cached evidence results.
type providerEvidence interface {
	Name(contract string) capability.Name
	Evidence(ctx context.Context, contract string) capability.Result
}

// providerCapabilityLabels are the metric labels of in-tree providers other
// than Kyverno, whose evidence is the existing assessment capability. The
// set is fixed in code: a provider without an entry is never a label value,
// so the label cannot grow with installed or registered providers. A
// provider is observed only when it is installed (descriptor-derived
// capability.Providers), so an installation without Trivy emits nothing.
var providerCapabilityLabels = map[string]observability.Capability{
	trivy.Contract: observability.CapabilityAssessmentTrivy,
}

// capabilityStatus maps a capability result: a dependency that could not
// be asked is unknown; every definite refusal or missing API is false.
func capabilityStatus(r capability.Result) observability.Status {
	switch r.Reason {
	case capability.Available:
		return observability.StatusTrue
	case capability.Unavailable, "":
		return observability.StatusUnknown
	}
	return observability.StatusFalse
}

// publishTargeting publishes bindings from the manager's synchronized
// cache with the capability owner's current (cached) results.
func publishTargeting(c client.Reader, hub *observability.Hub, caps capabilityChecker, providers ...providerEvidence) func(context.Context, observability.Term, time.Time) error {
	return func(ctx context.Context, t observability.Term, now time.Time) error {
		var list v1alpha1.ComplianceBindingList
		if err := c.List(ctx, &list); err != nil {
			return fmt.Errorf("list bindings: %w", err)
		}
		states := map[observability.Capability]observability.Status{}
		for name, label := range observedCapabilities {
			states[label] = capabilityStatus(caps.Check(ctx, name))
		}
		for _, p := range providers {
			for contract, label := range providerCapabilityLabels {
				if p.Name(contract) != "" {
					states[label] = capabilityStatus(p.Evidence(ctx, contract))
				}
			}
		}
		return hub.PublishTargeting(t, now, observability.TargetingFrom(list.Items, states))
	}
}

// publishStorage publishes the durable backlog from retained run records
// and the signing recovery requests from their recorded status.
func publishStorage(c client.Reader, hub *observability.Hub) func(context.Context, observability.Term, time.Time) error {
	return func(ctx context.Context, t observability.Term, now time.Time) error {
		var list v1alpha1.AssessmentRunList
		if err := c.List(ctx, &list); err != nil {
			return fmt.Errorf("list assessment runs: %w", err)
		}
		var reqs v1alpha1.EvidenceSigningRequestList
		if err := c.List(ctx, &reqs); err != nil {
			return fmt.Errorf("list evidence signing requests: %w", err)
		}
		s := observability.StorageFrom(list.Items, now)
		s.RecoveryRequests = observability.RecoveryRequestsFrom(reqs.Items)
		return hub.PublishStorage(t, now, s)
	}
}

// publishAssessment publishes each binding's current evidence, latest
// closed full-binding run and scheduled obligations from the assessment
// owner's recorded status and runs. A binding whose assessment settings do
// not parse is left out: it has no effective configuration to report.
func publishAssessment(c client.Reader, hub *observability.Hub) func(context.Context, observability.Term, time.Time) error {
	return func(ctx context.Context, t observability.Term, now time.Time) error {
		var bindings v1alpha1.ComplianceBindingList
		if err := c.List(ctx, &bindings); err != nil {
			return fmt.Errorf("list bindings: %w", err)
		}
		var runs v1alpha1.AssessmentRunList
		if err := c.List(ctx, &runs); err != nil {
			return fmt.Errorf("list assessment runs: %w", err)
		}
		byBinding := map[string][]v1alpha1.AssessmentRun{}
		for _, r := range runs.Items {
			if r.Status.Binding != nil {
				byBinding[r.Status.Binding.UID] = append(byBinding[r.Status.Binding.UID], r)
			}
		}
		s := observability.AssessmentSnapshot{}
		for i := range bindings.Items {
			b := &bindings.Items[i]
			interval, timeout, _, err := bindingDurations(b)
			if err != nil {
				continue
			}
			maxAge, err := bindingMaxEvidenceAge(b)
			if err != nil {
				continue
			}
			s.Bindings = append(s.Bindings, observability.BindingAssessmentFrom(b, byBinding[string(b.UID)],
				observability.AssessmentSettings{Interval: interval, MaxEvidenceAge: maxAge, CollectionTimeout: timeout}))
		}
		return hub.PublishAssessment(t, now, s)
	}
}

// publishBundles marks bundle resolution synchronized while the sources
// Watcher's latest Sync read its configuration within bound.
func publishBundles(lastSync func() (time.Time, bool), bound time.Duration, hub *observability.Hub) func(context.Context, observability.Term, time.Time) error {
	return func(_ context.Context, t observability.Term, now time.Time) error {
		at, ok := lastSync()
		switch {
		case at.IsZero():
			return errors.New("bundle sources not synchronized yet")
		case !ok:
			return errors.New("the latest bundle source sync failed")
		case now.Sub(at) > bound:
			return fmt.Errorf("bundle sources last synchronized %s ago", now.Sub(at).Truncate(time.Second))
		}
		return hub.PublishBundleResolution(t, now)
	}
}

// bundleSyncBound is how old the Watcher's latest successful Sync may be:
// two refresh intervals plus one read timeout.
func bundleSyncBound(o stack.Options) time.Duration {
	interval := o.RefreshInterval
	if interval == 0 {
		interval = stack.DefaultRefreshInterval
	}
	return 2*interval + sources.DefaultReadTimeout
}

// setupObservability adds one leader-elected Refresher per implemented
// owner domain. Bundle resolution is observed only when bundle sources
// are enabled.
func setupObservability(mgr manager.Manager, hub *observability.Hub, caps capabilityChecker, providers *capability.Providers, bundles *bundleWiring, bundleOpts stack.Options) error {
	synced := func(ctx context.Context) bool { return mgr.GetCache().WaitForCacheSync(ctx) }
	refreshers := []*observability.Refresher{}
	var evidence []providerEvidence
	if providers != nil {
		evidence = append(evidence, providers)
	}
	for _, d := range []struct {
		name    string
		domain  observability.Domain
		objs    []client.Object
		publish func(context.Context, observability.Term, time.Time) error
	}{
		{"targeting-projection", observability.DomainTargeting, []client.Object{&v1alpha1.ComplianceBinding{}}, publishTargeting(mgr.GetClient(), hub, caps, evidence...)},
		{"assessment-projection", observability.DomainAssessment, []client.Object{&v1alpha1.ComplianceBinding{}, &v1alpha1.AssessmentRun{}}, publishAssessment(mgr.GetClient(), hub)},
		{"storage-projection", observability.DomainEvidenceStorage, []client.Object{&v1alpha1.AssessmentRun{}, &v1alpha1.EvidenceSigningRequest{}}, publishStorage(mgr.GetClient(), hub)},
	} {
		trigger, notify := observability.Notifier()
		for _, obj := range d.objs {
			inf, err := mgr.GetCache().GetInformer(context.Background(), obj)
			if err != nil {
				return err
			}
			if _, err := inf.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
				AddFunc:    func(any) { notify() },
				UpdateFunc: func(any, any) { notify() },
				DeleteFunc: func(any) { notify() },
			}); err != nil {
				return err
			}
		}
		refreshers = append(refreshers, &observability.Refresher{Name: d.name, Hub: hub, Domain: d.domain, Synced: synced, Publish: d.publish, Trigger: trigger})
	}
	if bundles != nil {
		w := bundles.stack.Watcher
		refreshers = append(refreshers, &observability.Refresher{Name: "bundle-projection", Hub: hub, Domain: observability.DomainBundleResolution,
			Publish: publishBundles(w.LastSync, bundleSyncBound(bundleOpts), hub)})
	}
	for _, r := range refreshers {
		if err := mgr.Add(r); err != nil {
			return err
		}
	}
	return nil
}

// observeOperation adapts an error outcome to the Hub's attempt metrics.
func observeOperation(hub *observability.Hub, op observability.Operation) func(error, time.Duration) {
	return func(err error, d time.Duration) {
		r := observability.ResultSuccess
		if err != nil {
			r = observability.ResultFailure
		}
		hub.ObserveOperation(op, r, d)
	}
}
