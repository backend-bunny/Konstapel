package controller

import (
	"context"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/internal/crdtest"
)

func loadCRDValidators(t testing.TB) map[string]*crdtest.Validator {
	return crdtest.LoadShared(t, "../../config/crd/bases")
}

// validated wraps a test environment's fake client raw so that every write
// of a compliance kind (create, update, patch, and status update and patch)
// is checked against the generated CRDs, as the API server does
// (crdtest.Funcs). The fake client alone does not apply the CRD schema, so
// a write that the API server rejects (such as a partial status.scope
// without sha256) passes in a unit test and loops forever in a cluster.
// Fixtures that seed state the controller never writes go through raw.
func validated(t testing.TB, raw client.WithWatch) client.WithWatch {
	return crdtest.NewClient(raw, loadCRDValidators(t))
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
