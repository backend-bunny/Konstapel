package crdtest

import (
	"context"
	"fmt"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/json"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

var (
	sharedMu sync.Mutex
	shared   = map[string]map[string]*Validator{}
)

// LoadShared returns Load(t, dir), loaded once for each dir in the test
// binary. The validators are safe for concurrent use.
func LoadShared(t testing.TB, dir string) map[string]*Validator {
	t.Helper()
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if crds, ok := shared[dir]; ok {
		return crds
	}
	crds := Load(t, dir)
	shared[dir] = crds
	return crds
}

// NewClient wraps c so that it rejects a write of a compliance.erenius.io
// object that the API server rejects for the CRD schema, as Funcs
// describes. Writes through c itself stay unvalidated, so a test can seed
// fixture state (such as a reduced or historical status) that the code
// under test never writes.
func NewClient(c client.WithWatch, crds map[string]*Validator) client.WithWatch {
	return interceptor.NewClient(c, Funcs(crds))
}

// Funcs returns interceptor functions that apply the CRD schema to a write
// of a kind in crds, as the API server does with the status subresource
// enabled (every kind in config/crd/bases has it):
//
//   - Create validates the object without status, which the API server
//     drops on create.
//   - Update and Patch validate the stored object with the written spec
//     and metadata, and the stored status, with ratcheting.
//   - A status Update or Patch validates the stored object with the
//     written status, with ratcheting.
//
// A stale write (a resourceVersion other than the stored one) is left to
// the client, which reports the conflict the API server reports first. A
// JSON merge patch (client.MergeFrom) is applied to the stored object
// before validation. Other patch types and other subresources pass through
// unvalidated. A rejected write returns an Invalid error and changes
// nothing.
func Funcs(crds map[string]*Validator) interceptor.Funcs {
	return interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if gvk, v := validatorFor(c, obj, crds); v != nil {
				u, err := toMap(obj, gvk)
				if err != nil {
					return err
				}
				delete(u, "status")
				if errs := v.Validate(u); len(errs) > 0 {
					return apierrors.NewInvalid(gvk.GroupKind(), obj.GetName(), errs)
				}
			}
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := validateWrite(ctx, c, obj, nil, false, crds); err != nil {
				return err
			}
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if err := validateWrite(ctx, c, obj, patch, false, crds); err != nil {
				return err
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if sub == "status" {
				if err := validateWrite(ctx, c, obj, nil, true, crds); err != nil {
					return err
				}
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if sub == "status" {
				if err := validateWrite(ctx, c, obj, patch, true, crds); err != nil {
					return err
				}
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	}
}

func validatorFor(c client.Client, obj client.Object, crds map[string]*Validator) (schema.GroupVersionKind, *Validator) {
	gvk, err := apiutil.GVKForObject(obj, c.Scheme())
	if err != nil || gvk.Group != v1alpha1.GroupVersion.Group {
		return gvk, nil
	}
	return gvk, crds[gvk.Kind]
}

// validateWrite checks an update (patch nil) or a patch of obj against the
// stored object. status selects the status subresource: the write then
// changes only status, else it changes everything but status.
func validateWrite(ctx context.Context, c client.Client, obj client.Object, patch client.Patch, status bool, crds map[string]*Validator) error {
	gvk, v := validatorFor(c, obj, crds)
	if v == nil {
		return nil
	}
	if patch != nil && patch.Type() != types.MergePatchType {
		return nil
	}
	stored, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		return nil
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), stored); err != nil {
		// The write fails the same way; let the client report it.
		return nil
	}
	old, err := toMap(stored, gvk)
	if err != nil {
		return err
	}
	var written map[string]any
	if patch == nil {
		if written, err = toMap(obj, gvk); err != nil {
			return err
		}
	} else {
		data, err := patch.Data(obj)
		if err != nil {
			return err
		}
		// The apimachinery decoder keeps integers as int64, as the
		// unstructured converter does.
		var p any
		if err := json.Unmarshal(data, &p); err != nil {
			return fmt.Errorf("crdtest: merge patch: %w", err)
		}
		merged, ok := mergePatch(runtime.DeepCopyJSON(old), p).(map[string]any)
		if !ok {
			return apierrors.NewBadRequest("crdtest: the merge patch does not produce an object")
		}
		written = merged
	}
	// The API server refuses a stale write with a conflict before it
	// validates; let the client report it.
	if rv, _, _ := unstructured.NestedString(written, "metadata", "resourceVersion"); rv != "" && rv != stored.GetResourceVersion() {
		return nil
	}
	updated := runtime.DeepCopyJSON(old)
	if status {
		if s, has := written["status"]; has {
			updated["status"] = runtime.DeepCopyJSONValue(s)
		} else {
			delete(updated, "status")
		}
	} else {
		updated = written
		if s, has := old["status"]; has {
			updated["status"] = runtime.DeepCopyJSONValue(s)
		} else {
			delete(updated, "status")
		}
	}
	for _, m := range []map[string]any{old, updated} {
		m["apiVersion"], m["kind"] = gvk.GroupVersion().String(), gvk.Kind
	}
	if errs := v.ValidateUpdate(updated, old); len(errs) > 0 {
		return apierrors.NewInvalid(gvk.GroupKind(), obj.GetName(), errs)
	}
	return nil
}

func toMap(obj client.Object, gvk schema.GroupVersionKind) (map[string]any, error) {
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj.DeepCopyObject())
	if err != nil {
		return nil, err
	}
	u["apiVersion"], u["kind"] = gvk.GroupVersion().String(), gvk.Kind
	return u, nil
}

// mergePatch applies a JSON merge patch (RFC 7386) to target.
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
			continue
		}
		t[k] = mergePatch(t[k], v)
	}
	return t
}
