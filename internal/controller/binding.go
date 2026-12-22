// Package controller runs the targeting reconcilers: it resolves
// ComplianceProfiles and ComplianceBindings, delivers engine policies through
// internal/targeting, and reports status. Konstapel does not evaluate
// workload admission itself; the engine does.
package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/capability"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Condition reasons added by the controller.
const (
	ReasonEngineUnavailable = "EngineUnavailable"
	ReasonEngineReady       = "Ready"
	// EngineReady reasons for a delivery capability that is not available:
	// the policy API is not served, served without or with an unsupported
	// ValidatingPolicy resource, or forbidden to the controller.
	// EngineUnavailable covers transport failures.
	ReasonEngineAPINotServed    = "EngineAPINotServed"
	ReasonEngineResourceMissing = "EngineResourceMissing"
	ReasonEngineUnsupported     = "EngineResourceUnsupported"
	ReasonEngineAccessDenied    = "EngineAccessDenied"
	ReasonNoContributions       = "NoContributions"
)

// TransitionRequeue is how often a binding is re-checked while engine
// policies are not ready, are being replaced, or the engine is unavailable.
const TransitionRequeue = 5 * time.Second

// ConflictRequeue is how often a binding blocked by an ownership conflict is
// re-checked. Unmanaged engine policies are not watched, so removing the
// conflicting resource is noticed only by this re-check.
const ConflictRequeue = time.Minute

// maxMessage bounds condition messages so status stays small.
const maxMessage = 1024

// EngineAvailable reports whether the engine API is served. It is checked on
// every reconcile so a late or returning engine is picked up without restart.
type EngineAvailable func(context.Context) (bool, error)

// RBAC for the targeting reconcilers (controller-gen reads package-level markers).
// +kubebuilder:rbac:groups=compliance.erenius.io,resources=compliancebindings;complianceprofiles,verbs=get;list;watch
// +kubebuilder:rbac:groups=compliance.erenius.io,resources=compliancebindings/status;complianceprofiles/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=policies.kyverno.io,resources=validatingpolicies,verbs=get;list;watch;create;update;patch;delete

// BindingReconciler converges one ComplianceBinding's engine policies and status.
type BindingReconciler struct {
	Client  client.Client
	Reader  client.Reader // uncached reads of engine policies; defaults to Client
	Content targeting.ContentSource
	Engine  EngineAvailable
	Cluster string // assessment-loop cluster identity, "kube-system:<uid>"
	Ready   targeting.ReadyFunc
	// ValidateParameters, when set, gives rejected parameters of content
	// that declares a parameter contract a precise message
	// (content.ValidateParameters). Content without a contract
	// (LocalContent) keeps the resolver's message.
	ValidateParameters ParameterValidator
	// Now is the clock for readiness rechecks; nil is time.Now.
	Now func() time.Time
	// Providers, when set, is the provider selection every resolution uses
	// (add-assessment-provider-contract 6.3): the built-in registry and,
	// when enabled, the current registrations, read on every reconcile so
	// no earlier selection is reused. Without it the resolver's own rules
	// apply and reporting-only checks are unsupported.
	Providers *ProviderCatalog
	// Capabilities, when set, derives the status of a binding that uses an
	// installed reporting-only provider from that provider's descriptor
	// (capability.Providers): ProviderReady from its evidence prerequisites
	// and EngineReady NotApplicable from its enforcement. A binding that
	// does not use such a provider (every Kyverno binding) is unchanged.
	Capabilities *capability.Providers
}

// ReasonReportingOnly is EngineReady for a binding whose checks are
// reporting-only: nothing is delivered to the engine, and enforcement
// readiness is never claimed.
const ReasonReportingOnly = "ReportingOnly"

func (r *BindingReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	b := &v1alpha1.ComplianceBinding{}
	if err := r.Client.Get(ctx, req.NamespacedName, b); err != nil {
		// A deleted binding's engine policies carry its controller owner
		// reference, so the garbage collector removes them, including
		// superseded revisions, and nothing else.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !b.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	snap, err := r.resolveInput(ctx, b)
	if err != nil {
		return ctrl.Result{}, err
	}
	in, profile := snap.in, snap.profile
	res := targeting.Resolve(in)
	var br targeting.BindingResult
	for _, x := range res.Bindings {
		if x.Binding.UID == b.UID {
			br = x
		}
	}
	r.explain(&br, profile, snap)

	status := v1alpha1.ComplianceBindingStatus{
		ObservedGeneration: b.Generation,
		TargetCount:        ptr(int32(br.TargetCount)),
		Conditions:         slices.Clone(b.Status.Conditions),
		Assessment:         b.Status.Assessment,
	}
	if profile != nil {
		status.Profile = &v1alpha1.ResolvedProfile{Name: profile.Name, UID: profile.UID, Generation: profile.Generation, BundleDigest: profile.Spec.Bundle.Digest,
			Baseline: profile.Spec.Baseline}
	}
	resolved := metav1.Condition{Type: v1alpha1.ConditionResolved, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonResolutionSucceeded, ObservedGeneration: b.Generation,
		Message: fmt.Sprintf("%d contributions for %d namespaces", len(br.Contributions), br.TargetCount)}
	if len(br.Errors) > 0 {
		resolved.Status, resolved.Reason, resolved.Message = metav1.ConditionFalse, string(br.Errors[0].Reason), errorsMessage(br.Errors)
	}
	meta.SetStatusCondition(&status.Conditions, resolved)

	engine := metav1.Condition{Type: v1alpha1.ConditionEngineReady, ObservedGeneration: b.Generation}
	requeue := time.Duration(0)
	// recheck runs after status is written, so a recheck failure never
	// hides the diagnostic.
	var recheck func() (ctrl.Result, error)
	// Unavailable content is retried per its class; configuration and
	// trust changes also re-trigger the binding through its profile.
	contentRetry := ContentRequeue(snap.contentErr)
	available, err := r.Engine(ctx)
	switch {
	case err != nil || !available:
		// Leave whatever is applied in place; it cannot be inspected or changed.
		msg := "policies.kyverno.io/v1 ValidatingPolicy is not served"
		if err != nil {
			msg = err.Error()
		}
		engine.Status, engine.Reason, engine.Message = metav1.ConditionFalse, engineReason(err), msg
		requeue = TransitionRequeue
	default:
		desired, hold, renderErrs, contentErr, err := r.desired(ctx, b, br)
		if err != nil {
			return ctrl.Result{}, err
		}
		reader := r.Reader
		if reader == nil {
			reader = r.Client
		}
		d := &targeting.Delivery{Client: readThrough{Client: r.Client, reader: reader}, Ready: r.Ready,
			Current: r.confirmContent(r.snapshotCurrent(reader, b, profile), br, len(desired))}
		sync, err := d.Sync(ctx, b.UID, desired, hold)
		if errors.Is(err, targeting.ErrStaleSnapshot) {
			// A newer binding or profile exists than this cache snapshot (a
			// lagging cache, or a former leader resuming): resolve again
			// from the newer state instead of acting on this one.
			logger.V(1).Info("stale snapshot; resolving again", "reason", err.Error())
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		if err != nil {
			return ctrl.Result{}, err
		}
		status.ConfigurationRevision = revisionSummary(br.Contributions)
		engine.Status, engine.Reason, engine.Message, requeue = engineCondition(sync, b.UID, len(desired), len(br.Errors)+len(renderErrs) > 0 || contentErr != nil, br.TargetCount)
		if br.ReportingOnly && engine.Reason == ReasonNoContributions {
			engine.Reason, engine.Message = ReasonReportingOnly, "reporting-only checks deliver no engine policies; enforcement readiness does not apply"
		}
		switch {
		case contentErr != nil:
			// The content resolved for the snapshot but not when it was
			// read for rendering (trust revoked or content lost in
			// between): nothing new was rendered or applied.
			resolved.Status, resolved.Reason, resolved.Message = metav1.ConditionFalse, v1alpha1.ReasonContentUnavailable, contentMessage(contentErr)
			meta.SetStatusCondition(&status.Conditions, resolved)
			contentRetry = ContentRequeue(contentErr)
		case len(renderErrs) > 0:
			resolved.Status, resolved.Reason, resolved.Message = metav1.ConditionFalse, v1alpha1.ReasonInvalidConfiguration, truncate(strings.Join(renderErrs, "; "))
			meta.SetStatusCondition(&status.Conditions, resolved)
		}
		logger.V(1).Info("synced", "current", sync.Current, "notReady", sync.NotReady, "retained", sync.Retained, "removed", sync.Removed, "conflicts", sync.Conflicts)
		if len(targeting.RecheckCandidates(sync)) > 0 {
			recheck = func() (ctrl.Result, error) { return r.recheck(ctx, d, b.UID, desired, sync) }
		}
	}
	prov, overridden, retry := r.providerStatus(ctx, b, br, snap, &engine)
	if prov == nil {
		meta.RemoveStatusCondition(&status.Conditions, v1alpha1.ConditionProviderReady)
	} else {
		meta.SetStatusCondition(&status.Conditions, *prov)
	}
	if overridden {
		// Enforcement is settled (not applicable), so the engine's own
		// state is no reason to poll.
		requeue = 0
	}
	if retry > 0 && (requeue == 0 || retry < requeue) {
		requeue = retry
	}
	meta.SetStatusCondition(&status.Conditions, engine)
	// ScanReady exists only while the binding enables scans.
	scan, err := r.scanReady(ctx, b, br, snap)
	if err != nil {
		return ctrl.Result{}, err
	}
	if scan == nil {
		meta.RemoveStatusCondition(&status.Conditions, v1alpha1.ConditionScanReady)
	} else {
		meta.SetStatusCondition(&status.Conditions, *scan)
	}

	if !equality.Semantic.DeepEqual(b.Status, status) {
		b.Status = status
		if err := r.Client.Status().Update(ctx, b); err != nil {
			return ctrl.Result{}, err
		}
	}
	if recheck != nil {
		if res, err := recheck(); err != nil || res.RequeueAfter > 0 {
			return res, err
		}
	}
	if contentRetry > 0 && (requeue == 0 || contentRetry < requeue) {
		requeue = contentRetry
	}
	// A selection through a registration depends on its status, which
	// goes stale without an event: resolve again within its maximum age.
	if br.Registered && r.Providers != nil {
		if age := r.Providers.maxStatusAge(); requeue == 0 || age < requeue {
			requeue = age
		}
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// recheck asks Kyverno to evaluate RBACPermissionsGranted again on current
// policies that report it failing, within targeting.DefaultRecheckBackoff
// (see targeting.AnnotationReadinessRecheck). Kyverno 1.19 does not notice
// a repaired grant on its own. Each write is logged; a stale snapshot
// resolves again, and other errors retry the binding with the controller's
// error backoff.
func (r *BindingReconciler) recheck(ctx context.Context, d *targeting.Delivery, uid types.UID, desired []*unstructured.Unstructured, sync targeting.DeliveryResult) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	out, err := d.Recheck(ctx, uid, desired, sync, now(), targeting.DefaultRecheckBackoff)
	for _, x := range out.Rechecked {
		logger.Info("asked the engine to recheck policy readiness after a permission failure",
			"policy", x.Policy, "condition", targeting.RecheckCondition, "attempt", x.Attempt)
	}
	if len(out.Conflicted) > 0 {
		logger.V(1).Info("readiness recheck conflicted with concurrent writes; retrying later", "policies", out.Conflicted)
	}
	if errors.Is(err, targeting.ErrStaleSnapshot) {
		logger.V(1).Info("stale snapshot; resolving again before a readiness recheck", "reason", err.Error())
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("readiness recheck: %w", err)
	}
	return ctrl.Result{}, nil
}

// explain gives the resolver's errors the detail it cannot know: the class
// of unavailable content, and why parameters are rejected for content that
// declares a parameter contract. Reasons are unchanged.
func (r *BindingReconciler) explain(br *targeting.BindingResult, profile *v1alpha1.ComplianceProfile, snap bindingInput) {
	for i := range br.Errors {
		e := &br.Errors[i]
		switch {
		case e.Reason == targeting.ReasonContentUnavailable && e.Policy == "" && targeting.ContentErrorClassOf(snap.contentErr) != "":
			e.Message = contentMessage(snap.contentErr)
		case e.Reason == targeting.ReasonInvalidConfiguration && e.Policy != "" && profile != nil && snap.content != nil && !br.ReportingOnly:
			for _, pol := range profile.Spec.Policies {
				if pol.Name != e.Policy {
					continue
				}
				if targeting.ProfileBaseline(profile, &snap.content.Bundle).Unmapped(pol.Name) != "" {
					continue // the baseline rejects it; its parameters do not matter
				}
				for _, bp := range snap.content.Bundle.Policies {
					if bp.Name == pol.Name && targeting.HasParameters(pol) && !bp.Parameters && !bp.GenericParameters {
						if msg := parameterProblem(r.ValidateParameters, snap.content, bp, pol); msg != "" {
							e.Message = msg
						}
					}
				}
			}
		}
	}
}

// snapshotCurrent confirms through reader (the API server, uncached) that
// the binding and profile a reconcile resolved from are still the current
// ones: same UID and generation, and the profile still absent or present
// as it was. Status-only writes do not change generations, so assessment
// status updates never make a snapshot stale.
func (r *BindingReconciler) snapshotCurrent(reader client.Reader, b *v1alpha1.ComplianceBinding, profile *v1alpha1.ComplianceProfile) func(context.Context) error {
	return func(ctx context.Context) error {
		cur := &v1alpha1.ComplianceBinding{}
		if err := reader.Get(ctx, client.ObjectKeyFromObject(b), cur); err != nil {
			if apierrors.IsNotFound(err) {
				return fmt.Errorf("%w: binding %s was deleted", targeting.ErrStaleSnapshot, b.Name)
			}
			return err
		}
		if cur.UID != b.UID || cur.Generation != b.Generation || !cur.DeletionTimestamp.IsZero() {
			return fmt.Errorf("%w: binding %s is at generation %d, resolved from %d", targeting.ErrStaleSnapshot, b.Name, cur.Generation, b.Generation)
		}
		p := &v1alpha1.ComplianceProfile{}
		err := reader.Get(ctx, client.ObjectKey{Name: b.Spec.ProfileRef.Name}, p)
		switch {
		case apierrors.IsNotFound(err):
			if profile != nil {
				return fmt.Errorf("%w: profile %s was deleted", targeting.ErrStaleSnapshot, profile.Name)
			}
		case err != nil:
			return err
		case profile == nil || p.UID != profile.UID || p.Generation != profile.Generation:
			return fmt.Errorf("%w: profile %s changed", targeting.ErrStaleSnapshot, b.Spec.ProfileRef.Name)
		}
		return nil
	}
}

// confirmContent extends the snapshot check with the content source's
// adoption guard (ContentConfirmer), so content whose acceptance was
// withdrawn after desired() read it (trust revoked, source removed, the
// entry evicted) is never applied: the Sync stops as stale and the binding
// resolves again, keeping what is applied. Delivery calls it before its
// first write and again before any delete. Sources without the guard
// (LocalContent, whose bytes are in the image) and syncs that render
// nothing keep the snapshot check alone.
func (r *BindingReconciler) confirmContent(current func(context.Context) error, br targeting.BindingResult, desired int) func(context.Context) error {
	cf, ok := r.Content.(ContentConfirmer)
	if !ok || desired == 0 || len(br.Contributions) == 0 {
		return current
	}
	ref := v1alpha1.BundleReference{Name: br.Contributions[0].BundleName, Digest: br.Contributions[0].BundleDigest}
	return func(ctx context.Context) error {
		if err := current(ctx); err != nil {
			return err
		}
		if err := cf.Confirm(ctx, ref); err != nil {
			return fmt.Errorf("%w: content %s@%s is no longer accepted: %w", targeting.ErrStaleSnapshot, ref.Name, ref.Digest, err)
		}
		return nil
	}
}

// bindingInput is the resolver snapshot for one binding with the content
// it was resolved from, or why that content is unavailable.
type bindingInput struct {
	in         targeting.Input
	profile    *v1alpha1.ComplianceProfile
	content    *targeting.Content
	contentErr error // an ErrContentUnavailable, or nil
}

// input builds the resolver snapshot for one binding: its profile, that
// profile's content and every namespace.
func (r *BindingReconciler) input(ctx context.Context, b *v1alpha1.ComplianceBinding) (targeting.Input, *v1alpha1.ComplianceProfile, error) {
	s, err := r.resolveInput(ctx, b)
	return s.in, s.profile, err
}

func (r *BindingReconciler) resolveInput(ctx context.Context, b *v1alpha1.ComplianceBinding) (bindingInput, error) {
	in, p, content, contentErr, err := r.buildInput(ctx, b)
	return bindingInput{in: in, profile: p, content: content, contentErr: contentErr}, err
}

func (r *BindingReconciler) buildInput(ctx context.Context, b *v1alpha1.ComplianceBinding) (targeting.Input, *v1alpha1.ComplianceProfile, *targeting.Content, error, error) {
	in := targeting.Input{Cluster: r.Cluster, Bindings: []v1alpha1.ComplianceBinding{*b}}
	if r.Providers != nil {
		cat, err := r.Providers.Catalog(ctx)
		if err != nil {
			return in, nil, nil, nil, err
		}
		in.Selector = cat.TargetingSelector()
	}
	var nss corev1.NamespaceList
	if err := r.Client.List(ctx, &nss); err != nil {
		return in, nil, nil, nil, err
	}
	for _, ns := range nss.Items {
		if ns.DeletionTimestamp.IsZero() {
			in.Namespaces = append(in.Namespaces, targeting.Namespace{Name: ns.Name, UID: ns.UID, Labels: ns.Labels})
		}
	}
	p := &v1alpha1.ComplianceProfile{}
	err := r.Client.Get(ctx, client.ObjectKey{Name: b.Spec.ProfileRef.Name}, p)
	if apierrors.IsNotFound(err) {
		return in, nil, nil, nil, nil
	}
	if err != nil {
		return in, nil, nil, nil, err
	}
	in.Profiles = []v1alpha1.ComplianceProfile{*p}
	content, err := r.Content.Content(ctx, p.Spec.Bundle)
	switch {
	case errors.Is(err, targeting.ErrContentUnavailable):
		// The resolver reports ContentUnavailable for a missing bundle.
		return in, p, nil, err, nil
	case err != nil:
		return in, p, nil, nil, err
	default:
		in.Bundles = []targeting.Bundle{content.Bundle}
	}
	return in, p, content, nil, nil
}

// desired renders the binding's contributions. Policies that failed to
// resolve or render are held: what is applied for them stays in place. A
// binding-level error, or content that is unavailable when it is read for
// rendering (returned as contentErr), holds everything the binding currently
// owns and renders nothing. If what the binding owns cannot be listed, it
// fails (err) rather than hold nothing: holding nothing would let delivery
// remove applied policies while the configuration does not resolve.
func (r *BindingReconciler) desired(ctx context.Context, b *v1alpha1.ComplianceBinding, br targeting.BindingResult) (desired []*unstructured.Unstructured, hold, renderErrs []string, contentErr, err error) {
	bindingLevel := false
	for _, e := range br.Errors {
		if e.Policy == "" {
			bindingLevel = true
		} else {
			hold = append(hold, e.Policy)
		}
	}
	if bindingLevel {
		owned, err := r.ownedPolicies(ctx, b.UID)
		return nil, owned, nil, nil, err
	}
	if br.ReportingOnly {
		// Reporting-only checks are never rendered as engine policies.
		return nil, hold, nil, nil, nil
	}
	var content *targeting.Content
	if len(br.Contributions) > 0 {
		c, cerr := r.Content.Content(ctx, v1alpha1.BundleReference{Name: br.Contributions[0].BundleName, Digest: br.Contributions[0].BundleDigest})
		if cerr != nil {
			owned, err := r.ownedPolicies(ctx, b.UID)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			if errors.Is(cerr, targeting.ErrContentUnavailable) {
				return nil, owned, nil, cerr, nil
			}
			return nil, owned, []string{cerr.Error()}, nil, nil
		}
		content = c
	}
	for _, c := range br.Contributions {
		obj, err := targeting.Render(c, content.Policies[c.Policy])
		if err != nil {
			hold = append(hold, c.Policy)
			renderErrs = append(renderErrs, err.Error())
			continue
		}
		desired = append(desired, obj)
	}
	return desired, hold, renderErrs, nil, nil
}

// ownedPolicies lists the logical policies the binding currently has applied.
func (r *BindingReconciler) ownedPolicies(ctx context.Context, uid types.UID) ([]string, error) {
	reader := r.Reader
	if reader == nil {
		reader = r.Client
	}
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(targeting.ValidatingPolicyGVK.GroupVersion().WithKind("ValidatingPolicyList"))
	if err := reader.List(ctx, list, client.MatchingLabels{targeting.LabelManagedBy: targeting.ManagedByValue, targeting.LabelBindingUID: string(uid)}); err != nil {
		return nil, fmt.Errorf("listing the binding's applied policies: %w", err)
	}
	var out []string
	for _, o := range list.Items {
		if p := o.GetAnnotations()[targeting.AnnotationPolicy]; p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// engineCondition maps a delivery outcome to EngineReady. Ready means every
// desired policy is applied at the current revision and accepted by the
// engine, and nothing stale is being kept. It never asserts compliance.
// The message is diagnostic only: status, reason and requeue depend on the
// policy name lists, never on the readiness details.
func engineCondition(s targeting.DeliveryResult, binding types.UID, desired int, unresolved bool, targets int) (metav1.ConditionStatus, string, string, time.Duration) {
	switch {
	case len(s.Conflicts) > 0:
		return metav1.ConditionFalse, v1alpha1.ReasonOwnershipConflict, truncate("unmanaged resources hold desired names: " + strings.Join(s.Conflicts, ", ")), ConflictRequeue
	case unresolved && len(s.Retained) > 0:
		return metav1.ConditionFalse, v1alpha1.ReasonStaleRevision, truncate("configuration did not resolve; last applied policies kept: " + strings.Join(s.Retained, ", ")), 0
	case unresolved:
		return metav1.ConditionFalse, v1alpha1.ReasonStaleRevision, "configuration did not resolve; no current policies applied", 0
	case len(s.NotReady) > 0 || len(s.Retained) > 0:
		return metav1.ConditionFalse, v1alpha1.ReasonReplacementPending, pendingMessage(s, binding), TransitionRequeue
	case desired == 0:
		return metav1.ConditionFalse, ReasonNoContributions, "no policies to deliver", 0
	default:
		return metav1.ConditionTrue, ReasonEngineReady, fmt.Sprintf("%d policies ready at the current revision for %d namespaces; this is not a compliance result", desired, targets), 0
	}
}

// revisionSummary identifies the full set of current contribution revisions.
func revisionSummary(cs []targeting.Contribution) string {
	if len(cs) == 0 {
		return ""
	}
	revs := make([]string, 0, len(cs))
	for _, c := range cs {
		revs = append(revs, c.Revision)
	}
	slices.Sort(revs)
	if len(revs) == 1 {
		return revs[0]
	}
	return "sha256:" + sha256Hex(strings.Join(revs, "\n"))
}

// errorsMessage explains resolution errors. A single error's reason is
// already the condition reason, so only its message is repeated.
func errorsMessage(errs []targeting.ResolutionError) string {
	if len(errs) == 1 {
		return truncate(errs[0].Message)
	}
	slices.SortFunc(errs, func(a, b targeting.ResolutionError) int { return cmp.Compare(a.Reason, b.Reason) })
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		parts = append(parts, fmt.Sprintf("%s: %s", e.Reason, e.Message))
	}
	return truncate(strings.Join(parts, "; "))
}

func truncate(s string) string {
	if len(s) <= maxMessage {
		return s
	}
	return s[:maxMessage-3] + "..."
}

func ptr[T any](v T) *T { return &v }

// readThrough sends engine-policy reads to an uncached reader, so delivery
// never needs a Kyverno informer.
type readThrough struct {
	client.Client
	reader client.Reader
}

func (r readThrough) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return r.reader.Get(ctx, key, obj, opts...)
}

func (r readThrough) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return r.reader.List(ctx, list, opts...)
}

// engineReason maps a delivery capability result to an EngineReady reason.
func engineReason(err error) string {
	switch capability.ReasonOf(err) {
	case capability.APINotServed:
		return ReasonEngineAPINotServed
	case capability.ResourceMissing:
		return ReasonEngineResourceMissing
	case capability.UnsupportedResource:
		return ReasonEngineUnsupported
	case capability.AccessDenied:
		return ReasonEngineAccessDenied
	}
	return ReasonEngineUnavailable
}

// Reasons of the ProviderReady condition. Missing API, unsupported shape and
// denied access are distinct, like the engine's. Scan completeness is not
// part of them: it is an assessment dimension.
const (
	ReasonProviderReady                 = "Ready"
	ReasonProviderAPINotServed          = "ProviderAPINotServed"
	ReasonProviderResourceMissing       = "ProviderResourceMissing"
	ReasonProviderResourceUnsupported   = "ProviderResourceUnsupported"
	ReasonProviderAccessDenied          = "ProviderAccessDenied"
	ReasonProviderDependencyUnavailable = "ProviderDependencyUnavailable"
)

// providerReason maps a provider evidence capability reason.
func providerReason(r capability.Reason) string {
	switch r {
	case capability.Available:
		return ReasonProviderReady
	case capability.APINotServed:
		return ReasonProviderAPINotServed
	case capability.ResourceMissing:
		return ReasonProviderResourceMissing
	case capability.UnsupportedResource:
		return ReasonProviderResourceUnsupported
	case capability.AccessDenied:
		return ReasonProviderAccessDenied
	}
	return ReasonProviderDependencyUnavailable
}

// providerStatus reports a binding that resolved to an installed
// reporting-only provider other than Kyverno, from that provider's
// descriptor-derived capability.Providers results. It returns the
// ProviderReady condition (nil when the binding does not use such a
// provider, which leaves every Kyverno binding unchanged), whether it
// replaced EngineReady with the NotApplicable enforcement result, and how
// soon to check again while the provider is not ready.
//
// EngineReady is replaced only when it says the Kyverno delivery state or
// "no policies": an ownership conflict or a replacement still pending (left
// over from a former Kyverno selection) stays visible. Delivery is never
// consulted for the provider's own readiness.
func (r *BindingReconciler) providerStatus(ctx context.Context, b *v1alpha1.ComplianceBinding, br targeting.BindingResult, snap bindingInput, engine *metav1.Condition) (*metav1.Condition, bool, time.Duration) {
	if r.Capabilities == nil || !br.ReportingOnly || snap.content == nil {
		return nil, false, 0
	}
	contract := snap.content.Bundle.Provider
	if contract == "" || contract == kyverno.Contract || r.Capabilities.Name(contract) == "" {
		return nil, false, 0
	}
	ev := r.Capabilities.Evidence(ctx, contract)
	cond := &metav1.Condition{Type: v1alpha1.ConditionProviderReady, Status: metav1.ConditionTrue, Reason: providerReason(ev.Reason),
		ObservedGeneration: b.Generation, Message: truncate(fmt.Sprintf("%s evidence source is available; this is not a scan or compliance result", contract))}
	var retry time.Duration
	if !ev.Available() {
		cond.Status, cond.Message, retry = metav1.ConditionFalse, truncate(ev.Message), TransitionRequeue
	}
	enf := r.Capabilities.Enforcement(ctx, contract)
	if enf.Reason != capability.NotApplicable {
		return cond, false, retry
	}
	switch engine.Reason {
	case ReasonReportingOnly, ReasonEngineUnavailable, ReasonEngineAPINotServed, ReasonEngineResourceMissing, ReasonEngineUnsupported, ReasonEngineAccessDenied:
		engine.Status, engine.Reason, engine.Message = metav1.ConditionFalse, string(capability.NotApplicable), truncate(enf.Message)
		return cond, true, retry
	}
	return cond, false, retry
}
