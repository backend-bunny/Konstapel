package installed_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// The container inventory (add-trivy-vulnerability-assessment 3.1) is
// opt-in: every production provider keeps the workload-level inventory, so
// its frozen scopes, digests and packages are unchanged, and its encoded
// descriptor carries no inventory member. Trivy, which is not registered,
// is the only provider that declares the container inventory.
func TestProductionProvidersKeepWorkloadInventory(t *testing.T) {
	for _, d := range installed.Registry().Descriptors() {
		if d.Inventory != provider.InventoryWorkloads {
			t.Errorf("%s declares inventory %q", d.Contract(), d.Inventory)
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), `"inventory"`) {
			t.Errorf("%s descriptor encodes an inventory member: %s", d.Contract(), b)
		}
		if d.Contract() == trivy.Contract {
			t.Errorf("%s is registered; registration waits for task 6.2", trivy.Contract)
		}
	}
	if trivy.Descriptor().Inventory != provider.InventoryContainers {
		t.Error("Trivy must declare the container inventory")
	}
}
