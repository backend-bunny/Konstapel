package crdtest_test

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

func binding(mode v1alpha1.EnforcementMode) *v1alpha1.ComplianceBinding {
	return &v1alpha1.ComplianceBinding{ObjectMeta: metav1.ObjectMeta{Name: "b"},
		Spec: v1alpha1.ComplianceBindingSpec{ProfileRef: v1alpha1.ProfileReference{Name: "p"}, Mode: mode,
			NamespaceSelector: &v1alpha1.NamespaceSelector{MatchLabels: map[string]v1alpha1.LabelValue{"team": "a"}}}}
}

// badStatus has a condition without a reason, which the CRD rejects.
var badStatus = v1alpha1.ComplianceBindingStatus{Conditions: []metav1.Condition{{Type: v1alpha1.ConditionResolved,
	Status: metav1.ConditionTrue, LastTransitionTime: metav1.Now()}}}

func newClient(t *testing.T) (client.Client, client.Client) {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	raw := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&v1alpha1.ComplianceBinding{}).Build()
	return crdtest.NewClient(raw, crdtest.LoadShared(t, "../../config/crd/bases")), raw
}

// Every write path of the wrapped client applies the CRD schema, as the
// API server does with the status subresource: create and spec writes
// ignore status, status writes ignore everything else, and a rejected
// write changes nothing.
func TestClientValidatesEveryWrite(t *testing.T) {
	ctx := context.Background()
	c, raw := newClient(t)
	if err := c.Create(ctx, binding("Sometimes")); !apierrors.IsInvalid(err) {
		t.Fatalf("create with an invalid spec: %v", err)
	}
	b := binding(v1alpha1.ModeAudit)
	b.Status = badStatus
	if err := c.Create(ctx, b); err != nil {
		t.Fatalf("create ignores status: %v", err)
	}

	cur := &v1alpha1.ComplianceBinding{}
	if err := c.Get(ctx, client.ObjectKey{Name: "b"}, cur); err != nil {
		t.Fatal(err)
	}
	upd := cur.DeepCopy()
	upd.Spec.Mode = "Sometimes"
	if err := c.Update(ctx, upd); !apierrors.IsInvalid(err) {
		t.Fatalf("update with an invalid spec: %v", err)
	}
	patched := cur.DeepCopy()
	patched.Spec.Mode = "Sometimes"
	if err := c.Patch(ctx, patched, client.MergeFrom(cur)); !apierrors.IsInvalid(err) {
		t.Fatalf("merge patch with an invalid spec: %v", err)
	}

	// The API server drops status on create; the fake client keeps it.
	// Clear it, so that ratcheting does not accept the same bad status.
	cur.Status = v1alpha1.ComplianceBindingStatus{}
	if err := raw.Status().Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKey{Name: "b"}, cur); err != nil {
		t.Fatal(err)
	}
	st := cur.DeepCopy()
	st.Status = badStatus
	if err := c.Status().Update(ctx, st); !apierrors.IsInvalid(err) {
		t.Fatalf("status update with an invalid status: %v", err)
	}
	st = cur.DeepCopy()
	st.Status = badStatus
	if err := c.Status().Patch(ctx, st, client.MergeFrom(cur)); !apierrors.IsInvalid(err) {
		t.Fatalf("status merge patch with an invalid status: %v", err)
	}
	// A stale write gets the conflict, which the API server reports
	// before it validates.
	stale := st.DeepCopy()
	stale.ResourceVersion = "1"
	if err := c.Status().Update(ctx, stale); !apierrors.IsConflict(err) {
		t.Fatalf("stale status update: %v", err)
	}
	base := cur.DeepCopy()
	base.ResourceVersion = "1"
	if err := c.Status().Patch(ctx, stale, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); !apierrors.IsConflict(err) {
		t.Fatalf("stale optimistic status patch: %v", err)
	}
	// The stored status (written unvalidated) does not block a valid spec
	// edit: the update keeps it, as the API server does, with ratcheting.
	if err := raw.Status().Update(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKey{Name: "b"}, cur); err != nil {
		t.Fatal(err)
	}
	upd = cur.DeepCopy()
	upd.Spec.Mode = v1alpha1.ModeDeny
	if err := c.Update(ctx, upd); err != nil {
		t.Fatalf("a valid spec edit with stored status: %v", err)
	}

	got := &v1alpha1.ComplianceBinding{}
	if err := c.Get(ctx, client.ObjectKey{Name: "b"}, got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Mode != v1alpha1.ModeDeny {
		t.Fatalf("mode %q", got.Spec.Mode)
	}
}
