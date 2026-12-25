package controller

import (
	"context"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

// The fake client does not apply the CRD schema, so a status write that the
// API server rejects (such as a partial status.scope without sha256) passes
// in a unit test and loops forever in a cluster. statusSchemaKinds are the
// kinds whose status writes the run test environment checks against the
// generated CRDs, as the API server does for the status subresource.
var statusSchemaKinds = map[string]bool{"AssessmentRun": true, "AssessmentRequest": true}

var (
	crdOnce       sync.Once
	crdValidators map[string]*crdtest.Validator
)

func loadCRDValidators(t testing.TB) map[string]*crdtest.Validator {
	crdOnce.Do(func() { crdValidators = crdtest.Load(t, "../../config/crd/bases") })
	if crdValidators == nil {
		t.Fatal("CRD validators were not loaded")
	}
	return crdValidators
}

// validatedStatusUpdate is an interceptor SubResourceUpdate that rejects a
// status write of a statusSchemaKinds kind as the API server does: the
// stored object with the written status must pass update validation of
// the CRD schema (with ratcheting against the stored object).
func validatedStatusUpdate(t testing.TB) func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
	crds := loadCRDValidators(t)
	return func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
		gvk, err := apiutil.GVKForObject(obj, c.Scheme())
		if err != nil {
			return err
		}
		if v := crds[gvk.Kind]; sub == "status" && gvk.Group == v1alpha1.GroupVersion.Group && statusSchemaKinds[gvk.Kind] && v != nil {
			stored, ok := obj.DeepCopyObject().(client.Object)
			if !ok {
				return c.SubResource(sub).Update(ctx, obj, opts...)
			}
			if err := c.Get(ctx, client.ObjectKeyFromObject(obj), stored); err != nil {
				return err
			}
			old, err := runtime.DefaultUnstructuredConverter.ToUnstructured(stored)
			if err != nil {
				return err
			}
			written, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
			if err != nil {
				return err
			}
			updated := runtime.DeepCopyJSON(old)
			if s, has := written["status"]; has {
				updated["status"] = runtime.DeepCopyJSONValue(s)
			} else {
				delete(updated, "status")
			}
			for _, m := range []map[string]any{old, updated} {
				m["apiVersion"], m["kind"] = gvk.GroupVersion().String(), gvk.Kind
			}
			if errs := v.ValidateUpdate(updated, old); len(errs) > 0 {
				return apierrors.NewInvalid(gvk.GroupKind(), obj.GetName(), errs)
			}
		}
		return c.SubResource(sub).Update(ctx, obj, opts...)
	}
}

// seedStatus writes obj's status as stored state for a test fixture,
// without CRD validation: a fixture may hold a reduced or historical
// status that the controller never writes. Writes of the code under test
// go through e.c and are validated.
func (e *assessEnv) seedStatus(obj client.Object) {
	e.t.Helper()
	if err := e.raw.Status().Update(context.Background(), obj); err != nil {
		e.t.Fatal(err)
	}
}
