package controller

// Continuous current-evidence status for ComplianceBindings
// (add-continuous-assessments task 3.4). The assessment reconciler resolves a
// binding's expected evidence through targeting, freezes the current scope
// with internal/collector, evaluates live PolicyReports against continuity
// boundaries, and server-side applies status.assessment.current. It never
// writes engine policies, conditions, or any other binding status field.

// +kubebuilder:rbac:groups=compliance.erenius.io,resources=compliancebindings;complianceprofiles,verbs=get;list;watch
// +kubebuilder:rbac:groups=compliance.erenius.io,resources=compliancebindings/status,verbs=get;patch
// +kubebuilder:rbac:groups="",resources=namespaces;pods;replicationcontrollers,verbs=get;list;watch
// Nodes: get by name only, uncached, for the container inventory's platform
// (listContainerInventory). No list, no watch, no write.
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get
// +kubebuilder:rbac:groups=apps,resources=deployments;daemonsets;statefulsets;replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups=batch,resources=jobs;cronjobs,verbs=get;list;watch
// +kubebuilder:rbac:groups=wgpolicyk8s.io,resources=policyreports,verbs=get;list;watch
// +kubebuilder:rbac:groups=policies.kyverno.io,resources=validatingpolicies,verbs=get;list;watch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/uuid"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/capability"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// AssessmentFieldManager owns status.assessment on ComplianceBindings.
const AssessmentFieldManager = "konstapel-assessments"

// PolicyReportGVK is the report layout the collector reads: the Kyverno
// provider's declared read (kyverno.Reports), which the report watch
// (providerWatches) uses.
var PolicyReportGVK = schema.GroupVersionKind{Group: kyverno.Reports().Group, Version: kyverno.Reports().Version, Kind: kyverno.Reports().Kind}

// workloadKinds maps the collected "group/version/resource" strings to the
// typed objects the assessment controller watches and lists. Subresources
// (pods/ephemeralcontainers) are evaluated on their parent pod.
var workloadKinds = map[string]func() (client.Object, client.ObjectList){
	"/v1/pods": func() (client.Object, client.ObjectList) { return &corev1.Pod{}, &corev1.PodList{} },
	"/v1/replicationcontrollers": func() (client.Object, client.ObjectList) {
		return &corev1.ReplicationController{}, &corev1.ReplicationControllerList{}
	},
	"apps/v1/deployments":  func() (client.Object, client.ObjectList) { return &appsv1.Deployment{}, &appsv1.DeploymentList{} },
	"apps/v1/daemonsets":   func() (client.Object, client.ObjectList) { return &appsv1.DaemonSet{}, &appsv1.DaemonSetList{} },
	"apps/v1/statefulsets": func() (client.Object, client.ObjectList) { return &appsv1.StatefulSet{}, &appsv1.StatefulSetList{} },
	"apps/v1/replicasets":  func() (client.Object, client.ObjectList) { return &appsv1.ReplicaSet{}, &appsv1.ReplicaSetList{} },
	"batch/v1/jobs":        func() (client.Object, client.ObjectList) { return &batchv1.Job{}, &batchv1.JobList{} },
	"batch/v1/cronjobs":    func() (client.Object, client.ObjectList) { return &batchv1.CronJob{}, &batchv1.CronJobList{} },
}

// BoundaryTracker remembers, per workload UID, the state this process has
// observed continuously and since when. It is process-local: a restart or a
// new leader starts with no history, so evidence must be re-established by
// evaluations after the new observation (relisting never creates history).
// It is shared by all bindings; entries not observed for PruneAfter are
// dropped, which bounds memory without one binding erasing another's history.
type BoundaryTracker struct {
	mu   sync.Mutex
	seen map[string]trackedState
}

type trackedState struct {
	boundary collector.Boundary
	lastSeen time.Time
}

// PruneAfter is how long an unobserved workload's boundary is kept.
const PruneAfter = 24 * time.Hour

// NewBoundaryTracker returns an empty tracker.
func NewBoundaryTracker() *BoundaryTracker {
	return &BoundaryTracker{seen: map[string]trackedState{}}
}

// Observe records the workloads' current states at time now and returns
// their boundaries. A changed state restarts its boundary at now.
func (t *BoundaryTracker) Observe(now time.Time, ws []collector.Workload) []collector.Boundary {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]collector.Boundary, 0, len(ws))
	for _, w := range ws {
		s, ok := t.seen[w.UID]
		if !ok || s.boundary.StateSHA256 != w.StateSHA256 {
			s.boundary = collector.Boundary{WorkloadUID: w.UID, StateSHA256: w.StateSHA256, Since: now}
		}
		s.lastSeen = now
		t.seen[w.UID] = s
		out = append(out, s.boundary)
	}
	for uid, s := range t.seen {
		if now.Sub(s.lastSeen) > PruneAfter {
			delete(t.seen, uid)
		}
	}
	return out
}

// Lookup returns the boundary for a workload only if its tracked state is
// state. It never changes the tracker.
func (t *BoundaryTracker) Lookup(uid, state string) (collector.Boundary, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.seen[uid]
	if !ok || s.boundary.StateSHA256 != state {
		return collector.Boundary{}, false
	}
	return s.boundary, true
}

// AssessmentReconciler maintains status.assessment.current and plans the
// binding's snapshot schedule.
type AssessmentReconciler struct {
	Client  client.Client
	Content targeting.ContentSource
	Engine  EngineAvailable
	// Reports checks the assessment capability (policy reports); nil means
	// available.
	Reports    EngineAvailable
	Cluster    string
	Boundaries *BoundaryTracker
	Now        func() time.Time
	// Runtime enables scheduled runs when ready; see AssessmentRuntime.
	Runtime AssessmentRuntime
	ready   readiness
	// Reader reads runs uncached. A run created moments ago may be missing
	// from the informer cache, and treating that as "finished" would free
	// the binding's slot while the run executes. It also reads Nodes by name
	// for the container inventory, so no Node informer is ever started.
	// Defaults to Client.
	Reader client.Reader
	// CollectionLimits bound each evidence collection: Options.CollectionLimits,
	// from the controller's --collection-* flags. Zero fields are
	// provider.DefaultLimits, and a zero Timeout is the binding's
	// collection timeout.
	CollectionLimits provider.Limits
	// External, when set, collects runs of registered reporting-only
	// contracts from their providers (assessment_external.go). Nil keeps
	// every run on the built-in path.
	External *ExternalCollection
	// InTree is the installed provider registry whose in-tree
	// reporting-only providers run on the shared record path
	// (assessment_intree.go): a run takes it only when its content names a
	// contract with an installed in-tree reporting implementation
	// (provider.Registry.ReportingContracts). Production installs
	// installed.Registry() (inTreeProviders), which has none (its Trivy
	// package reader is no in-tree reporting implementation), so no
	// production run takes that path or writes a provider record version
	// 3. Nil is a registry without any.
	InTree *provider.Registry
	// continuity is this process's record of the reporting-only runs it
	// started, which the last-assessment current status of a
	// reporting-only binding needs (assessment_lastassessment.go).
	continuity basisContinuity
}

// collectionLimits are the bounds of one collection for b: its collection
// timeout (spec.assessment.collectionTimeout, 5m when unset or invalid) is
// the deadline, and the host defaults bound pages, objects and bytes.
func (r *AssessmentReconciler) collectionLimits(b *v1alpha1.ComplianceBinding) provider.Limits {
	l := r.CollectionLimits
	if l.Timeout <= 0 {
		if _, timeout, _, _ := bindingDurations(b); timeout > 0 {
			l.Timeout = timeout
		}
	}
	return l.WithDefaults()
}

func (r *AssessmentReconciler) reader() client.Reader {
	if r.Reader != nil {
		return r.Reader
	}
	return r.Client
}

func (r *AssessmentReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC().Truncate(time.Second)
	}
	return time.Now().UTC().Truncate(time.Second)
}

// Reconcile computes and applies the binding's current evidence.
func (r *AssessmentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	b := &v1alpha1.ComplianceBinding{}
	if err := r.Client.Get(ctx, req.NamespacedName, b); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !b.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	now := r.now()
	current, err := r.evaluate(ctx, b, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	sched, latest, nextDue, limit, err := r.plan(ctx, b, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	if limit != "" {
		if current.Basis != nil && len(current.Limitations) > 0 {
			// The basis limitation stays first.
			current.Limitations = boundLimitations(append([]string{current.Limitations[0], limit}, current.Limitations[1:]...))
		} else {
			current.Limitations = boundLimitations(append([]string{limit}, current.Limitations...))
		}
	}
	// Destination selection is evidence readiness only; it never touches
	// enforcement status. It is not yet used to route publication (run pins
	// do that, add-s3-evidence-publishing 7.4).
	dest := selectDestination(ctx, r.reader(), r.Runtime.ControllerNamespace, b)
	if err := r.apply(ctx, b, &v1alpha1.BindingAssessmentStatus{Current: current, Schedule: sched, LatestRun: latest, Destination: dest}); err != nil {
		return ctrl.Result{}, err
	}
	// Re-evaluate when the oldest attributable evidence becomes stale or the
	// current coverage report expires (without waiting for an event or a
	// snapshot tick), or when the next run is due.
	var after time.Duration
	expiry := ptrTime(current.NextExpiry)
	if current.Basis != nil {
		// A last-assessment basis expires at its earliest expiry in every
		// state, also while it is Unknown (for example after a restart)
		// and shows no nextExpiry. An Expired basis keeps its passed
		// expiry queryable; it is never requeued again (no busy loop).
		if expiry = ptrTime(current.Basis.EarliestExpiry); !expiry.After(now) {
			expiry = time.Time{}
		}
	}
	for _, t := range []time.Time{nextDue, expiry, coverageExpiry(current.Coverage)} {
		if !t.IsZero() {
			if d := t.Sub(now) + time.Second; after == 0 || d < after {
				after = d
			}
		}
	}
	if current.Basis != nil {
		// A reporting-only binding is rechecked from cached objects at
		// least every ReportingRecheck, which catches dropped events.
		if d := recheckAfter(string(b.UID)); after == 0 || d < after {
			after = d
		}
	}
	return ctrl.Result{RequeueAfter: max(after, 0)}, nil
}

func ptrTime(t *metav1.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.Time
}

// snapshot resolves b's expected evidence at time now and freezes it into a
// capture with the current PolicyReports attached. It also returns the
// limitations found and the binding's maxEvidenceAge.
func (r *AssessmentReconciler) snapshot(ctx context.Context, b *v1alpha1.ComplianceBinding, now time.Time) (collector.CaptureV2, []string, time.Duration, error) {
	c, limits, maxAge, _, _, err := r.snapshotContent(ctx, b, now)
	return c, limits, maxAge, err
}

// snapshotContent is snapshot that also returns the binding's profile as
// it was read (nil without a profile). Its bundle is the desired content a
// run records beside the content its contributions were applied from, and
// the content its plan names when nothing was applied; its policy
// selection is the run's coverage selection.
//
// Subjects are the desired contributions whose engine policies are
// delivered and verify against the desired content, plus every other
// engine policy of the binding that is still applied (a previous revision
// enforcing while an update rolls out, or after a failed update): its
// contribution is read from the policy (targeting.AppliedEvidence) and
// verified against the content of the bundle it names when that content
// resolves. Applied content that does not resolve keeps its subjects
// unverified and is recorded as a limitation; a run then cannot freeze it
// and reports its package export-unavailable instead of substituting other
// content.
//
// awaiting reports that a desired engine policy is not delivered (or not yet
// cached) while nothing of the same logical policy is applied in its
// namespace: the binding's first delivery, or a newly added policy, is
// still rolling out, as opposed to an update whose previous revision keeps
// enforcing and is assessed meanwhile.
func (r *AssessmentReconciler) snapshotContent(ctx context.Context, b *v1alpha1.ComplianceBinding, now time.Time) (_ collector.CaptureV2, _ []string, _ time.Duration, selectedProfile *v1alpha1.ComplianceProfile, awaiting bool, _ error) {
	maxAge, err := bindingMaxEvidenceAge(b)
	if err != nil {
		return collector.CaptureV2{}, nil, 0, nil, false, err
	}
	var limits []string
	if b.Spec.EnforcementEpoch == 0 {
		limits = append(limits, "binding has no enforcementEpoch: install the konstapel-binding-enforcement-epoch admission policy, or every edit rotates engine policies")
	}

	in, profile, err := (&BindingReconciler{Client: r.Client, Content: r.Content, Cluster: r.Cluster}).input(ctx, b)
	if err != nil {
		return collector.CaptureV2{}, nil, 0, nil, false, err
	}
	selectedProfile = profile
	res := targeting.Resolve(in)
	content := map[v1alpha1.BundleReference]*targeting.Content{}
	if profile != nil && len(in.Bundles) > 0 {
		c, err := r.Content.Content(ctx, profile.Spec.Bundle)
		if err != nil {
			return collector.CaptureV2{}, nil, 0, nil, false, err
		}
		content[c.Bundle.Ref()] = c
	}
	subjects, stale, err := targeting.ExpectedEvidence(res, content)
	if err != nil {
		return collector.CaptureV2{}, nil, 0, nil, false, err
	}

	engineUp := false
	var engineErr error
	if r.Engine != nil {
		engineUp, engineErr = r.Engine(ctx)
		// An unavailable capability is a limitation, not a failure.
		if engineErr != nil && capability.ReasonOf(engineErr) == "" {
			return collector.CaptureV2{}, nil, 0, nil, false, engineErr
		}
	}
	var rendered []assessment.Object
	var reports []assessment.Object
	if engineUp {
		if rendered, err = r.listUnstructured(ctx, targeting.ValidatingPolicyGVK, "", client.MatchingLabels{
			targeting.LabelManagedBy: targeting.ManagedByValue, targeting.LabelBindingUID: string(b.UID)}); err != nil {
			return collector.CaptureV2{}, nil, 0, nil, false, err
		}
	} else {
		msg := "policy engine API is not served"
		if engineErr != nil {
			msg = capabilityMessage(engineErr)
		}
		limits = append(limits, msg+"; no engine policies or reports can be read")
	}

	// Subjects whose engine policy is not delivered cannot have evidence; they
	// count as stale scope rather than disappearing from the denominator.
	// Subjects whose engine policy is not delivered, or does not match what
	// targeting renders from the verified content (drift), cannot have
	// evidence; they count as stale scope instead of leaving the denominator.
	byName := map[string]assessment.Object{}
	for _, p := range rendered {
		byName[assessment.Str(assessment.At(p, "metadata", "name"))] = p
	}
	var contributions []targeting.Contribution
	for _, br := range res.Bindings {
		contributions = append(contributions, br.Contributions...)
	}
	sources := collector.SourcesOf(slices.Collect(maps.Values(content))...)
	desired := map[string]bool{}
	for _, s := range subjects {
		desired[s.EnginePolicy] = true
	}
	desiredSubjects := slices.Clone(subjects)
	kept := subjects[:0]
	unusable := map[string]string{}
	var used []targeting.Contribution
	for _, s := range subjects {
		p, delivered := byName[s.EnginePolicy]
		if !delivered {
			unusable[s.EnginePolicy] = reasonEngineNotDelivered
			continue
		}
		i := slices.IndexFunc(contributions, func(x targeting.Contribution) bool {
			return x.Binding.UID == s.BindingUID && x.Policy == s.LogicalPolicy && x.Revision == s.Revision
		})
		if i < 0 {
			unusable[s.EnginePolicy] = "EnginePolicyDrift"
			continue
		}
		if err := collector.VerifyEnginePolicy(p, contributions[i], sources[s.SourceDigest]); err != nil {
			unusable[s.EnginePolicy] = "EnginePolicyDrift"
			continue
		}
		if !slices.ContainsFunc(used, func(x targeting.Contribution) bool {
			return x.Revision == contributions[i].Revision && x.Policy == contributions[i].Policy
		}) {
			used = append(used, contributions[i])
		}
		kept = append(kept, s)
	}
	subjects = kept
	applied, appliedUsed, appliedLimits, err := r.appliedSubjects(ctx, rendered, desired, in.Namespaces, unusable)
	if err != nil {
		return collector.CaptureV2{}, nil, 0, nil, false, err
	}
	limits = append(limits, appliedLimits...)
	for _, s := range desiredSubjects {
		if unusable[s.EnginePolicy] != reasonEngineNotDelivered {
			continue
		}
		if !slices.ContainsFunc(applied, func(a targeting.EvidenceSubject) bool {
			return a.BindingUID == s.BindingUID && a.LogicalPolicy == s.LogicalPolicy && a.NamespaceUID == s.NamespaceUID
		}) {
			awaiting = true
			break
		}
	}
	if len(applied) > 0 {
		subjects = append(subjects, applied...)
		targeting.SortSubjects(subjects)
		used = append(used, appliedUsed...)
	}
	for _, p := range sortedKeys(unusable) {
		msg := "engine policy " + p + " is not delivered"
		if unusable[p] == "EnginePolicyDrift" {
			msg = "engine policy " + p + " differs from the policy rendered from the pinned content"
		}
		stale = append(stale, targeting.StaleScope{Binding: targeting.ObjectRevision{Name: b.Name, UID: b.UID, Generation: b.Generation},
			Reason: targeting.Reason(unusable[p]), Message: msg})
	}

	// The host owns the collection scope: the namespace instances of the
	// subjects, and the workloads they can match, listed in those
	// namespaces only.
	scope, resources := collectionScope(r.Cluster, subjects)
	listed, unlisted, err := r.listWorkloads(ctx, scope, resources)
	if err != nil {
		return collector.CaptureV2{}, nil, 0, nil, false, err
	}
	limits = append(limits, unlisted...)
	reportsUp := engineUp
	if engineUp && r.Reports != nil {
		if ok, err := r.Reports(ctx); !ok {
			// Without reports nothing is attributable: evidence is missing,
			// never compliant. Delivered policies are untouched.
			reportsUp = false
			limits = append(limits, "policy reports unavailable: "+capabilityMessage(err))
		}
	}
	if reportsUp {
		// The Kyverno collection adapter reads only its declared report
		// read, inside the scope, under the host's bounds. A canceled
		// reconcile (leadership loss, shutdown) is an error, so nothing
		// from this pass is recorded; a bound that stopped collection is a
		// limitation and no report is used.
		collected, collectLimits, err := provider.Collect(ctx, r.Client, kyverno.Descriptor(), scope, r.collectionLimits(b),
			func(ctx context.Context, src provider.Sources) ([]assessment.Object, []string, error) {
				return kyverno.Collect(ctx, scope, src)
			})
		if err != nil {
			return collector.CaptureV2{}, nil, 0, nil, false, err
		}
		reports = collected
		limits = append(limits, collectLimits...)
	}

	capture, err := kyverno.Inventory(kyverno.InventoryInput{Cluster: r.Cluster, Started: now, MappingSHA256: mappingDigest(subjects),
		Subjects: subjects, Stale: stale, EnginePolicies: rendered, Workloads: listed})
	if err != nil {
		return collector.CaptureV2{}, nil, 0, nil, false, err
	}
	capture.Reports = reports
	capture.Contributions = used
	return capture, limits, maxAge, selectedProfile, awaiting, nil
}

// appliedSubjects derives the subjects of the binding's applied engine
// policies that are not desired subjects (desired names every engine policy
// a desired subject expects, delivered or not). Each policy's contribution
// is read from the policy and, when the bundle it names resolves, verified
// against that bundle's source; a policy that does not verify, or does not
// identify its contribution, is unusable (EnginePolicyDrift) and never
// assessed. A bundle that does not resolve leaves its policies' subjects
// unverified with a limitation: their run reports the content unavailable.
func (r *AssessmentReconciler) appliedSubjects(ctx context.Context, rendered []assessment.Object, desired map[string]bool, namespaces []targeting.Namespace,
	unusable map[string]string) ([]targeting.EvidenceSubject, []targeting.Contribution, []string, error) {
	var subjects []targeting.EvidenceSubject
	var used []targeting.Contribution
	var limits []string
	resolved := map[v1alpha1.BundleReference]*targeting.Content{}
	failed := map[v1alpha1.BundleReference]bool{}
	for _, p := range rendered {
		name := assessment.Str(assessment.At(p, "metadata", "name"))
		if desired[name] {
			continue
		}
		c, ss, err := targeting.AppliedEvidence(p, namespaces)
		if err != nil || c.Cluster != r.Cluster {
			unusable[name] = "EnginePolicyDrift"
			continue
		}
		ref := v1alpha1.BundleReference{Name: c.BundleName, Digest: c.BundleDigest}
		bc, ok := resolved[ref]
		if !ok && !failed[ref] {
			bc, err = r.Content.Content(ctx, ref)
			switch {
			case err == nil:
				resolved[ref] = bc
			case ctx.Err() != nil:
				return nil, nil, nil, ctx.Err()
			default:
				failed[ref] = true
				limits = append(limits, fmt.Sprintf("applied bundle %s@%s does not resolve, so its engine policies cannot be verified and a run cannot freeze it: %s", ref.Name, ref.Digest, contentMessage(err)))
			}
		}
		if bc != nil {
			src, ok := bc.Policies[c.Policy]
			if !ok || len(ss) > 0 && src.SourceDigest != ss[0].SourceDigest || collector.VerifyEnginePolicy(p, c, src) != nil {
				unusable[name] = "EnginePolicyDrift"
				continue
			}
		}
		if len(ss) == 0 {
			continue // its selector matches no namespace now
		}
		subjects = append(subjects, ss...)
		used = append(used, c)
	}
	return subjects, used, limits, nil
}

// collectionScope is the host-frozen collection scope of subjects: their
// namespace instances in name order (a name maps to the UID of its last
// subject) and the resources they match.
func collectionScope(cluster string, subjects []targeting.EvidenceSubject) (provider.Scope, []string) {
	namespaces, resources := map[string]string{}, map[string]bool{}
	for _, s := range subjects {
		namespaces[s.Namespace] = string(s.NamespaceUID)
		for _, res := range s.Resources {
			resources[res] = true
		}
	}
	scope := provider.Scope{Cluster: cluster, Namespaces: []provider.Namespace{}}
	for _, ns := range sortedKeys(namespaces) {
		scope.Namespaces = append(scope.Namespaces, provider.Namespace{Name: ns, UID: namespaces[ns]})
	}
	return scope, sortedKeys(resources)
}

// listWorkloads lists, for the expected inventory, the workloads of every
// collected resource in every scope namespace. Workload listing is the
// host's, not a provider read. A resource the controller does not collect
// is a limitation (an unsupported subject has no expected observations);
// ephemeral containers are assessed on their pod.
func (r *AssessmentReconciler) listWorkloads(ctx context.Context, scope provider.Scope, resources []string) ([]collector.ListedObject, []string, error) {
	var listed []collector.ListedObject
	var limits []string
	for _, res := range resources {
		mk, ok := workloadKinds[res]
		if !ok {
			if !strings.HasSuffix(res, "/ephemeralcontainers") {
				limits = append(limits, "resource "+res+" is not collected")
			}
			continue
		}
		for _, ns := range scope.Namespaces {
			_, list := mk()
			if err := r.Client.List(ctx, list, client.InNamespace(ns.Name)); err != nil {
				return nil, nil, err
			}
			items, err := meta.ExtractList(list)
			if err != nil {
				return nil, nil, err
			}
			for _, it := range items {
				o, err := runtime.DefaultUnstructuredConverter.ToUnstructured(it)
				if err != nil {
					return nil, nil, err
				}
				if ts := assessment.Str(assessment.At(o, "metadata", "deletionTimestamp")); ts != "" {
					continue
				}
				listed = append(listed, collector.ListedObject{Resource: res, NamespaceUID: ns.UID, Object: o})
			}
		}
	}
	return listed, limits, nil
}

// listContainerInventory freezes the container and image inventory of the
// listed workloads for a provider that declares
// provider.InventoryContainers (add-trivy-vulnerability-assessment 3.1),
// and nothing for any other provider, which then makes no further read.
// Pods, ReplicaSets and Jobs are host reads in the scope namespaces only,
// through the same listing as the workloads (and the same RBAC and
// watches); no report or provider source is read. Each Pod's platform is
// resolved from its own assigned Node (owner decision 2026-12-11): the
// Nodes the Pods name are read one by one, by name, through the uncached
// API reader (RBAC get on nodes only). Nothing lists, watches or caches
// Nodes, so a controller whose providers do not declare the container
// inventory never reads a Node. A Node not found is recorded as such; any
// other failed read fails the inventory. The in-tree reporting run that
// consumes it is task 3.3/3.4 (design seam rows 4 and 5).
func (r *AssessmentReconciler) listContainerInventory(ctx context.Context, d provider.Descriptor, scope provider.Scope, workloads []collector.ListedObject) (*collector.ContainerInventory, error) {
	if d.Inventory != provider.InventoryContainers {
		return nil, nil
	}
	host, unlisted, err := r.listWorkloads(ctx, scope, collector.ContainerHostResources)
	if err != nil {
		return nil, err
	}
	if len(unlisted) > 0 {
		return nil, fmt.Errorf("container inventory reads are not collected: %s", strings.Join(unlisted, "; "))
	}
	var nodes []assessment.Object
	for _, name := range collector.AssignedNodes(workloads, host) {
		n := &corev1.Node{}
		switch err := r.reader().Get(ctx, client.ObjectKey{Name: name}, n); {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, fmt.Errorf("reading node %s for the container inventory: %w", name, err)
		}
		o, err := runtime.DefaultUnstructuredConverter.ToUnstructured(n)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, o)
	}
	inv, err := collector.FreezeContainers(workloads, host, nodes)
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

// evaluate builds the current-evidence status for b at time now.
//
// A binding whose content names a reporting-only contract, registered or
// in-tree, takes the last-assessment derivation instead
// (assessment_lastassessment.go). Every other binding takes
// evaluatePolicyEngine, the unchanged policy-engine evaluation, which never
// sets a basis.
func (r *AssessmentReconciler) evaluate(ctx context.Context, b *v1alpha1.ComplianceBinding, now time.Time) (*v1alpha1.CurrentEvidence, error) {
	switch kind, why, err := r.reportingContract(ctx, b); {
	case err != nil:
		return nil, err
	case kind != notReporting:
		return r.lastAssessment(ctx, b, now, kind, why)
	}
	return r.evaluatePolicyEngine(ctx, b, now)
}

// evaluatePolicyEngine is the continuous current evidence of a binding on
// the policy-engine path at time now.
func (r *AssessmentReconciler) evaluatePolicyEngine(ctx context.Context, b *v1alpha1.ComplianceBinding, now time.Time) (*v1alpha1.CurrentEvidence, error) {
	capture, limits, maxAge, profile, _, err := r.snapshotContent(ctx, b, now)
	if err != nil {
		return nil, err
	}
	capture.Window.Closed = now
	boundaries := r.Boundaries.Observe(now, capture.Workloads)
	// The current projection evaluates at the current assessment boundary.
	ev, err := kyverno.Evaluate(kyverno.EvaluationInput{Capture: capture, Boundaries: boundaries, MaxEvidenceAge: maxAge}, now)
	if err != nil {
		return nil, err
	}

	for _, s := range capture.Stale {
		limits = append(limits, fmt.Sprintf("stale scope %s: %s", s.Reason, s.Message))
	}
	if n := ev.Evidence.Expected - ev.Evidence.Attributable; n > 0 {
		limits = append(limits, fmt.Sprintf("%d of %d expected observations lack attributable evidence (missing %d, rejected %d, unresolved %d)",
			n, ev.Evidence.Expected, ev.Evidence.Missing, ev.Evidence.Rejected, ev.Evidence.Unresolved))
	}
	cur := &v1alpha1.CurrentEvidence{EvaluatedAt: metav1.NewTime(now), Limitations: boundLimitations(limits), OldestEvaluation: metaTime(ev.OldestEvaluated())}
	cur.Evidence = v1alpha1.EvidenceSummary{Completeness: v1alpha1.EvidenceCompleteness(ev.Evidence.Completeness), Expected: int32(ev.Evidence.Expected),
		Attributable: int32(ev.Evidence.Attributable), Missing: int32(ev.Evidence.Missing), Rejected: int32(ev.Evidence.Rejected),
		Unresolved: int32(ev.Evidence.Unresolved), StaleScopes: int32(ev.Evidence.StaleScopes)}
	o := ev.Outcomes
	cur.Outcomes = v1alpha1.OutcomeCounts{Pass: int32(o.Pass), Fail: int32(o.Fail), Error: int32(o.Error), Skip: int32(o.Skip),
		AcceptedRisk: int32(o.AcceptedRisk), NotApplicable: int32(o.NotApplicable), Unknown: int32(o.Unknown)}
	if ev.NextExpiry != nil {
		t := metav1.NewTime(*ev.NextExpiry)
		cur.NextExpiry = &t
	}
	if cur.Coverage, err = r.currentCoverage(ctx, b, now, currentCoverageInputs(b, capture, profile)); err != nil {
		return nil, err
	}
	return cur, nil
}

// apply server-side applies status.assessment when it changed. evaluatedAt
// alone never causes a write.
func (r *AssessmentReconciler) apply(ctx context.Context, b *v1alpha1.ComplianceBinding, a *v1alpha1.BindingAssessmentStatus) error {
	if b.Status.Assessment != nil {
		old, next := b.Status.Assessment.DeepCopy(), a.DeepCopy()
		// The scan reservation is the run controller's, written with its
		// own resourceVersion precondition; this apply never owns, writes
		// or removes it.
		next.ScanReservation = old.ScanReservation
		if old.Current != nil && next.Current != nil {
			old.Current.EvaluatedAt, next.Current.EvaluatedAt = metav1.Time{}, metav1.Time{}
		}
		if equalJSON(old, next) {
			return nil
		}
	}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(a)
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"assessment": raw}}}
	u.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("ComplianceBinding"))
	u.SetName(b.Name)
	// Compare-and-swap: a plan computed from a stale binding (for example a
	// cache that has not yet seen the schedule this controller just wrote)
	// gets a Conflict and is recomputed, instead of overwriting the newer
	// schedule and releasing an executing run's slot.
	u.SetResourceVersion(b.ResourceVersion)
	return r.Client.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(AssessmentFieldManager), client.ForceOwnership)
}

func (r *AssessmentReconciler) listUnstructured(ctx context.Context, gvk schema.GroupVersionKind, ns string, opts ...client.ListOption) ([]assessment.Object, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
	if ns != "" {
		opts = append(opts, client.InNamespace(ns))
	}
	if err := r.Client.List(ctx, list, opts...); err != nil {
		return nil, err
	}
	out := make([]assessment.Object, 0, len(list.Items))
	for _, it := range list.Items {
		out = append(out, it.Object)
	}
	return out, nil
}

// mappingDigest identifies the content revisions the subjects were resolved
// against; the bundle carries the OSCAL mapping.
func mappingDigest(subjects []targeting.EvidenceSubject) string {
	seen := map[string]bool{}
	for _, s := range subjects {
		seen[s.BundleDigest] = true
	}
	h := sha256.Sum256([]byte(strings.Join(sortedKeys(seen), "\n")))
	return "sha256:" + hex.EncodeToString(h[:])
}

func boundLimitations(l []string) []string {
	out := make([]string, 0, min(len(l), 8))
	for _, s := range l {
		if len(out) == 8 {
			out[7] = fmt.Sprintf("%d further limitations not shown", len(l)-7)
			break
		}
		if len(s) > 256 {
			s = s[:253] + "..."
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// workloadStateChanged passes creates, deletes, and updates that change what
// policies or exception selectors can read; status-only churn is dropped.
func workloadStateChanged() predicate.Funcs {
	state := func(o client.Object) string {
		u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		if err != nil {
			return ""
		}
		return collector.WorkloadState(u)
	}
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		return state(e.ObjectOld) != state(e.ObjectNew) || e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
	}}
}

// allBindings enqueues every binding.
func allBindings(c client.Client) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		var list v1alpha1.ComplianceBindingList
		if err := c.List(ctx, &list); err != nil {
			return nil
		}
		return requests(list.Items)
	})
}

// bindingForPolicy enqueues the binding named by an engine policy's labels.
func bindingForPolicy(c client.Client) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		uid := o.GetLabels()[targeting.LabelBindingUID]
		var list v1alpha1.ComplianceBindingList
		if uid == "" || c.List(ctx, &list) != nil {
			return nil
		}
		return requests(slices.DeleteFunc(list.Items, func(b v1alpha1.ComplianceBinding) bool { return string(b.UID) != uid }))
	})
}

// setupAssessments registers the assessment reconciler with the manager.
func setupAssessments(mgr manager.Manager, content targeting.ContentSource, engine, reports EngineAvailable, watches []providerWatch, capabilityEvents <-chan event.GenericEvent, cluster string, poll time.Duration, observe RunObserver,
	attachmentStore *AttachmentStorage, limits provider.Limits, ext *ExternalCollection, triggers assessmentTriggers) error {
	rt := currentRuntime()
	r := &AssessmentReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Content: content, Engine: engine, Reports: reports, Cluster: cluster, Boundaries: NewBoundaryTracker(), Runtime: rt,
		CollectionLimits: limits, External: ext, InTree: inTreeProviders()}
	b := builder.ControllerManagedBy(mgr).Named("assessment").
		For(&v1alpha1.ComplianceBinding{}).
		Watches(&v1alpha1.ComplianceProfile{}, handler.EnqueueRequestsFromMapFunc(bindingsForProfile(mgr.GetClient())), builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Namespace{}, namespaceHandler(mgr.GetClient())).
		Watches(&v1alpha1.AssessmentRun{}, bindingForRun()).
		Watches(&v1alpha1.AssessmentRequest{}, bindingForRequest()).
		Watches(&v1alpha1.EvidenceDestination{}, allBindings(mgr.GetClient()))
	if capabilityEvents != nil {
		b = b.WatchesRawSource(source.Channel(capabilityEvents, &handler.EnqueueRequestForObject{}))
	}
	// Triggers of the last-assessment status (task 3.6, design Decision 6).
	if triggers.Providers {
		b = b.Watches(&v1alpha1.AssessmentProvider{}, handler.EnqueueRequestsFromMapFunc(bindingsForProvider(mgr.GetClient(), content)),
			builder.WithPredicates(providerSelectionChanged()))
	}
	if triggers.BindingEvents != nil {
		b = b.WatchesRawSource(source.Channel(triggers.BindingEvents, handler.EnqueueRequestsFromMapFunc(bindingsForProfile(mgr.GetClient()))))
	}
	if needsPodWatch(r.InTree) {
		b = b.Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(bindingsForPod(mgr.GetClient())), builder.WithPredicates(podInventoryChanged()))
	}
	for _, res := range sortedKeys(workloadKinds) {
		obj, _ := workloadKinds[res]()
		b = b.Watches(obj, allBindings(mgr.GetClient()), builder.WithPredicates(workloadStateChanged()))
	}
	c, err := b.Build(r)
	if err != nil {
		return err
	}
	// Runs execute with bounded concurrency across all bindings; each binding
	// has at most one admitted run.
	if err := builder.ControllerManagedBy(mgr).Named("assessmentrun").
		For(&v1alpha1.AssessmentRun{}).
		Watches(&v1alpha1.ComplianceBinding{}, runsForBinding(mgr.GetClient())).
		Watches(&v1alpha1.EvidenceDestination{}, runsForDestination(mgr.GetClient())).
		WithOptions(controller.Options{MaxConcurrentReconciles: rt.Workers}).
		Complete(&AssessmentRunReconciler{Client: mgr.GetClient(), Assess: r, Runtime: rt, Instance: string(uuid.NewUUID()), Observe: observe, Attachments: attachmentStore}); err != nil {
		return err
	}
	if err := builder.ControllerManagedBy(mgr).Named("evidencedestination").
		For(&v1alpha1.EvidenceDestination{}).
		Watches(&v1alpha1.AssessmentRun{}, destinationForRun(mgr.GetClient())).
		Watches(&v1alpha1.EvidenceAttachment{}, destinationForLabel(mgr.GetClient(), v1alpha1.LabelAttachmentDestination)).
		Complete(&DestinationReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Namespace: rt.ControllerNamespace, Destinations: rt.Destinations}); err != nil {
		return err
	}
	// Signing recovery requests (add-evidence-signing-recovery): eligibility
	// and the per-run claim read runs, destinations and holders uncached.
	if err := builder.ControllerManagedBy(mgr).Named("evidencesigningrequest").
		For(&v1alpha1.EvidenceSigningRequest{}).
		Watches(&v1alpha1.AssessmentRun{}, signingRequestsForRun(mgr.GetClient()), builder.WithPredicates(signingRecoveryChanged())).
		Complete(&SigningRecoveryReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Runtime: rt}); err != nil {
		return err
	}
	// Engine policies and each provider's watchable evidence sources (the
	// Kyverno provider's PolicyReports) are watched once their own
	// capabilities are available, each independently.
	policy := &unstructured.Unstructured{}
	policy.SetGroupVersionKind(targeting.ValidatingPolicyGVK)
	managed := predicate.NewPredicateFuncs(func(o client.Object) bool {
		return o.GetLabels()[targeting.LabelManagedBy] == targeting.ManagedByValue
	})
	if err := mgr.Add(&deferredWatch{name: "assessment-engine-policies", available: engine, poll: poll, register: func() error {
		return c.Watch(source.Kind(mgr.GetCache(), client.Object(policy), bindingForPolicy(mgr.GetClient()), managed))
	}}); err != nil {
		return err
	}
	for _, w := range watches {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(w.gvk)
		available := w.available
		if available == nil {
			available = engine
		}
		if err := mgr.Add(&deferredWatch{name: w.name, available: available, poll: poll, register: func() error {
			return c.Watch(source.Kind(mgr.GetCache(), client.Object(obj), allBindings(mgr.GetClient())))
		}}); err != nil {
			return err
		}
	}
	return nil
}

// destinationForRun requeues the destination a run is pinned to, so
// retirement accounting follows run progress.
func destinationForRun(c client.Client) handler.EventHandler {
	return destinationForLabel(c, LabelRunDestination)
}

// destinationForLabel enqueues the EvidenceDestination whose UID an object
// records in label.
func destinationForLabel(c client.Client, label string) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		uid := o.GetLabels()[label]
		if uid == "" {
			return nil
		}
		var list v1alpha1.EvidenceDestinationList
		if err := c.List(ctx, &list); err != nil {
			return nil
		}
		for _, d := range list.Items {
			if string(d.UID) == uid {
				return []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(&d)}}
			}
		}
		return nil
	})
}

// metaTime converts an optional time to its API form.
func metaTime(t *time.Time) *metav1.Time {
	if t == nil {
		return nil
	}
	v := metav1.NewTime(*t)
	return &v
}

// bindingMaxEvidenceAge is the binding's effective evidence-age limit.
func bindingMaxEvidenceAge(b *v1alpha1.ComplianceBinding) (time.Duration, error) {
	if b.Spec.Assessment == nil || b.Spec.Assessment.MaxEvidenceAge == "" {
		return 2 * time.Hour, nil
	}
	d, err := time.ParseDuration(string(b.Spec.Assessment.MaxEvidenceAge))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("binding %s: maxEvidenceAge %q", b.Name, b.Spec.Assessment.MaxEvidenceAge)
	}
	return d, nil
}
