package targeting

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// FieldOwner identifies Konstapel's writes to engine policies.
const FieldOwner = client.FieldOwner("konstapel")

// ReadyFunc reports whether the engine has accepted a delivered policy.
type ReadyFunc func(*unstructured.Unstructured) bool

// KyvernoReady matches the assessment loop's readiness rule. A ValidatingPolicy
// is ready when Kyverno reports RBACPermissionsGranted and WebhookConfigured.
func KyvernoReady(o *unstructured.Unstructured) bool {
	conditions, _, _ := unstructured.NestedSlice(o.Object, "status", "conditionStatus", "conditions")
	ready := map[string]bool{}
	for _, c := range conditions {
		m, _ := c.(map[string]any)
		if m["status"] == "True" {
			t, _ := m["type"].(string)
			ready[t] = true
		}
	}
	return ready["RBACPermissionsGranted"] && ready["WebhookConfigured"]
}

// KyvernoReadinessConditions are the condition types KyvernoReady requires.
// Only these are inspected for diagnostics.
var KyvernoReadinessConditions = []string{"RBACPermissionsGranted", "WebhookConfigured"}

// ReadinessState classifies an expected readiness condition that is not True.
type ReadinessState string

const (
	// ReadinessFalse: the engine reports the condition False.
	ReadinessFalse ReadinessState = "False"
	// ReadinessUnknown: the engine reports the condition Unknown, or the
	// policy is not ready although no expected condition says why.
	ReadinessUnknown ReadinessState = "Unknown"
	// ReadinessMissing: the engine has not reported the condition.
	ReadinessMissing ReadinessState = "Missing"
	// ReadinessMalformed: the condition, or the list holding it, cannot be
	// read. It is treated as unknown, never as ready.
	ReadinessMalformed ReadinessState = "Malformed"
)

// Byte bounds for engine-supplied readiness text carried in a DeliveryResult.
// Engine status is untrusted input of any size; the controller applies the
// display budget.
const (
	maxReadinessReason  = 256
	maxReadinessMessage = 1024
)

// ReadinessDetail explains why one current, owned policy is not ready: one
// expected condition that does not report True. Reason and Message are the
// engine's, truncated to a byte bound and otherwise unsanitized. Condition is
// empty when the policy is not ready but every expected condition is True
// (a stricter ReadyFunc).
type ReadinessDetail struct {
	// Policy is the engine policy name.
	Policy    string
	Condition string
	State     ReadinessState
	Reason    string
	Message   string
}

// KyvernoReadiness reports the expected readiness conditions of o that do not
// report True, in KyvernoReadinessConditions order. It is empty exactly when
// KyvernoReady(o) is true. It never fails: missing or unreadable status is
// reported as Missing or Malformed. It is diagnostic only; readiness
// decisions use the ReadyFunc.
func KyvernoReadiness(o *unstructured.Unstructured) []ReadinessDetail {
	raw, found, err := unstructured.NestedFieldNoCopy(o.Object, "status", "conditionStatus", "conditions")
	conditions, isList := raw.([]any)
	listMalformed := err != nil || (found && raw != nil && !isList)
	unreadable := false
	for _, c := range conditions {
		m, ok := c.(map[string]any)
		if _, typed := m["type"].(string); !ok || !typed {
			unreadable = true
		}
	}
	var out []ReadinessDetail
	for _, want := range KyvernoReadinessConditions {
		d := ReadinessDetail{Policy: o.GetName(), Condition: want, State: ReadinessMissing}
		if listMalformed || unreadable {
			d.State = ReadinessMalformed
		}
		ready, seen := false, false
		for _, c := range conditions {
			m, _ := c.(map[string]any)
			if t, _ := m["type"].(string); t != want {
				continue
			}
			status, _ := m["status"].(string)
			if status == "True" {
				ready = true
				break
			}
			// The first False wins over Unknown, which wins over an
			// unreadable entry; within a rank, the first entry.
			next := ReadinessMalformed
			switch status {
			case "False":
				next = ReadinessFalse
			case "Unknown":
				next = ReadinessUnknown
			}
			if !seen || stateRank(next) < stateRank(d.State) {
				reason, _ := m["reason"].(string)
				message, _ := m["message"].(string)
				d.State, d.Reason, d.Message = next, clipUTF8(reason, maxReadinessReason), clipUTF8(message, maxReadinessMessage)
				seen = true
			}
		}
		if !ready {
			out = append(out, d)
		}
	}
	return out
}

func stateRank(s ReadinessState) int {
	switch s {
	case ReadinessFalse:
		return 0
	case ReadinessUnknown:
		return 1
	}
	return 2
}

// clipUTF8 bounds s to max bytes without splitting a valid rune.
func clipUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && cut > max-utf8.UTFMax && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// readinessDetails explains why the ReadyFunc rejected o. A policy that
// KyvernoReady would accept still gets an Unknown detail without a
// condition, so every NotReady policy is attributed.
func readinessDetails(o *unstructured.Unstructured) []ReadinessDetail {
	if ds := KyvernoReadiness(o); len(ds) > 0 {
		return ds
	}
	return []ReadinessDetail{{Policy: o.GetName(), State: ReadinessUnknown}}
}

// Delivery writes one binding's engine policies and retires superseded ones.
type Delivery struct {
	Client client.Client
	Ready  ReadyFunc
	// Current, when set, confirms against the API server that the snapshot
	// desired was resolved from is still current. Sync calls it before its
	// first write, again immediately before each create, and again after
	// listing owned policies, immediately before any delete; an error
	// aborts the Sync. Leader election is not fencing: a former leader
	// resuming a delayed attempt must not create superseded revisions or
	// withdraw what a newer snapshot desires. The check before each create
	// also keeps a Sync that was in flight when its binding was deleted from
	// recreating a policy the garbage collector already removed.
	Current func(context.Context) error
}

// ErrStaleSnapshot reports that the binding or profile changed after the
// snapshot a Sync was resolved from. The caller resolves again.
var ErrStaleSnapshot = errors.New("the binding or its profile changed; resolve again")

// DeliveryResult is the observable outcome of one Sync. Names are sorted.
type DeliveryResult struct {
	// Current lists the desired policies that exist and are owned by the binding.
	Current []string
	// NotReady lists current policies the engine has not accepted yet.
	NotReady []string
	// Readiness explains each NotReady policy: at least one detail per
	// policy, sorted by policy then condition. It is diagnostic only and
	// never changes which policies are ready, retained or removed.
	Readiness []ReadinessDetail
	// Retained lists superseded or held owned policies that are still
	// enforcing, because their replacement is not ready or their policy
	// failed to resolve.
	Retained []string
	// Removed lists owned policies deleted by this Sync.
	Removed []string
	// Conflicts lists desired names held by resources Konstapel does not own.
	// They are left untouched.
	Conflicts []string
}

// Ready reports whether every desired policy is current and engine-ready.
func (r DeliveryResult) Ready(desired int) bool {
	return len(r.Conflicts) == 0 && len(r.NotReady) == 0 && len(r.Current) == desired
}

// Sync converges the binding's owned engine policies to desired. It is
// idempotent. Owned policies whose logical policy is in hold are never
// removed: hold carries policies that failed to resolve, so working
// enforcement is not withdrawn because of a configuration error. A superseded
// policy is removed only when every desired instance of the same logical
// policy is ready. Policies owned by other bindings, and unmanaged resources,
// are never modified.
func (d *Delivery) Sync(ctx context.Context, bindingUID types.UID, desired []*unstructured.Unstructured, hold []string) (DeliveryResult, error) {
	ready := d.Ready
	if ready == nil {
		ready = KyvernoReady
	}
	var res DeliveryResult
	if err := d.current(ctx); err != nil {
		return res, err
	}
	desiredNames := map[string]bool{}
	// Per policy hash: whether every desired instance is current and ready.
	replacementReady := map[string]bool{}
	for _, want := range desired {
		if want.GetLabels()[LabelBindingUID] != string(bindingUID) {
			return res, fmt.Errorf("desired policy %s does not belong to binding %s", want.GetName(), bindingUID)
		}
		name, hash := want.GetName(), want.GetLabels()[LabelPolicyHash]
		desiredNames[name] = true
		if _, seen := replacementReady[hash]; !seen {
			replacementReady[hash] = true
		}
		current, err := d.apply(ctx, bindingUID, want)
		switch {
		case err == errConflict:
			res.Conflicts = append(res.Conflicts, name)
			replacementReady[hash] = false
			continue
		case err != nil:
			return res, err
		}
		res.Current = append(res.Current, name)
		if !ready(current) {
			res.NotReady = append(res.NotReady, name)
			res.Readiness = append(res.Readiness, readinessDetails(current)...)
			replacementReady[hash] = false
		}
	}

	held := map[string]bool{}
	for _, p := range hold {
		held[PolicyHash(p)] = true
	}
	owned, err := d.owned(ctx, bindingUID)
	if err != nil {
		return res, err
	}
	// Listed first, checked second: an owned policy created for a newer
	// snapshot implies that snapshot was committed before the list, so the
	// check below sees it and no delete is sent.
	if err := d.current(ctx); err != nil {
		return res, err
	}
	for _, o := range owned {
		if desiredNames[o.GetName()] {
			continue
		}
		hash := o.GetLabels()[LabelPolicyHash]
		replaced, stillDesired := replacementReady[hash]
		switch {
		case held[hash], stillDesired && !replaced:
			res.Retained = append(res.Retained, o.GetName())
		default:
			if err := d.delete(ctx, &o); err != nil {
				return res, err
			}
			res.Removed = append(res.Removed, o.GetName())
		}
	}
	for _, l := range [][]string{res.Current, res.NotReady, res.Retained, res.Removed, res.Conflicts} {
		slices.Sort(l)
	}
	slices.SortStableFunc(res.Readiness, func(a, b ReadinessDetail) int {
		return cmp.Or(cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.Condition, b.Condition))
	})
	return res, nil
}

// Withdraw deletes every engine policy owned by the binding, including
// superseded revisions. Use it when the binding is deleted.
func (d *Delivery) Withdraw(ctx context.Context, bindingUID types.UID) ([]string, error) {
	owned, err := d.owned(ctx, bindingUID)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, o := range owned {
		if err := d.delete(ctx, &o); err != nil {
			return removed, err
		}
		removed = append(removed, o.GetName())
	}
	slices.Sort(removed)
	return removed, nil
}

var errConflict = fmt.Errorf("ownership conflict")

func (d *Delivery) current(ctx context.Context) error {
	if d.Current == nil {
		return nil
	}
	return d.Current(ctx)
}

// delete removes exactly the listed object: a policy recreated or changed
// since it was listed (another UID or resourceVersion) is a conflict, not
// a deletion, and the caller resolves again.
func (d *Delivery) delete(ctx context.Context, o *unstructured.Unstructured) error {
	uid, rv := o.GetUID(), o.GetResourceVersion()
	err := d.Client.Delete(ctx, o, client.Preconditions{UID: &uid, ResourceVersion: &rv})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// apply creates want, or repairs drift on an existing policy the binding owns.
func (d *Delivery) apply(ctx context.Context, bindingUID types.UID, want *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(ValidatingPolicyGVK)
	err := d.Client.Get(ctx, client.ObjectKey{Name: want.GetName()}, current)
	if apierrors.IsNotFound(err) {
		// The policy can be absent because the binding was deleted after
		// the Sync's first check and the garbage collector removed it.
		// Confirm the snapshot again, so a deleted binding's policy is not
		// created again with an owner reference to an absent binding.
		if err := d.current(ctx); err != nil {
			return nil, err
		}
		obj := want.DeepCopy()
		if err := d.Client.Create(ctx, obj, FieldOwner); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return nil, errConflict
			}
			return nil, err
		}
		return obj, nil
	}
	if err != nil {
		return nil, err
	}
	if !ownedBy(current, bindingUID) || current.GetAnnotations()[AnnotationRevision] != want.GetAnnotations()[AnnotationRevision] {
		return nil, errConflict
	}
	if equality.Semantic.DeepEqual(current.Object["spec"], want.Object["spec"]) &&
		equality.Semantic.DeepEqual(current.GetOwnerReferences(), want.GetOwnerReferences()) &&
		subset(want.GetLabels(), current.GetLabels()) && subset(want.GetAnnotations(), current.GetAnnotations()) {
		return current, nil
	}
	repaired := current.DeepCopy()
	repaired.Object["spec"] = want.DeepCopy().Object["spec"]
	repaired.SetOwnerReferences(want.GetOwnerReferences())
	repaired.SetLabels(merge(current.GetLabels(), want.GetLabels()))
	repaired.SetAnnotations(merge(current.GetAnnotations(), want.GetAnnotations()))
	if err := d.Client.Update(ctx, repaired, FieldOwner); err != nil {
		return nil, err
	}
	return repaired, nil
}

func (d *Delivery) owned(ctx context.Context, bindingUID types.UID) ([]unstructured.Unstructured, error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(ValidatingPolicyGVK.GroupVersion().WithKind(ValidatingPolicyGVK.Kind + "List"))
	if err := d.Client.List(ctx, list, client.MatchingLabels{LabelManagedBy: ManagedByValue, LabelBindingUID: string(bindingUID)}); err != nil {
		return nil, err
	}
	out := list.Items[:0]
	for _, o := range list.Items {
		if ownedBy(&o, bindingUID) {
			out = append(out, o)
		}
	}
	return out, nil
}

// OwnedBy reports whether o is an engine policy the binding owns: it needs
// both the ownership labels and a controller reference to the binding UID, so
// a copied label alone does not confer ownership. Read-only consumers (the
// policy-change preview) use the same rule as delivery.
func OwnedBy(o *unstructured.Unstructured, bindingUID types.UID) bool { return ownedBy(o, bindingUID) }

// ownedBy requires both the ownership labels and a controller reference to
// the binding UID, so a copied label alone does not confer ownership.
func ownedBy(o *unstructured.Unstructured, bindingUID types.UID) bool {
	l := o.GetLabels()
	if l[LabelManagedBy] != ManagedByValue || l[LabelBindingUID] != string(bindingUID) {
		return false
	}
	for _, ref := range o.GetOwnerReferences() {
		if ref.UID == bindingUID && ref.Controller != nil && *ref.Controller {
			return true
		}
	}
	return false
}

func subset(want, have map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func merge(base, over map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		out[k] = v
	}
	return out
}
