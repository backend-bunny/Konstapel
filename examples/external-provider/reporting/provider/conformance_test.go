package provider_test

import (
	"encoding/json"
	"testing"
	"time"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
	"github.com/backend-bunny/Konstapel/pkg/providerkit/conformance"

	"example.com/konstapel-reporting/host"
	"example.com/konstapel-reporting/provider"
)

// reporting is the reference provider's conformance case: the quickstart's
// combined process over its synthetic source, assessing team-a (labeled)
// and team-c (absent from the source). team-b is in the source but
// outside the inventory, so nothing about it may reach a result.
func reporting(t *testing.T) conformance.Reporting {
	t.Helper()
	scope := &providerv1.Scope{Cluster: host.Scope().GetCluster()}
	inv := &providerv1.Inventory{Supplements: host.Inventory().GetSupplements()}
	var outside []*providerv1.InventorySubject
	for i, s := range host.Inventory().GetSubjects() {
		if s.GetName() == "team-b" {
			outside = append(outside, s)
			continue
		}
		scope.Namespaces = append(scope.Namespaces, host.Scope().GetNamespaces()[i])
		inv.Subjects = append(inv.Subjects, s)
	}
	def, err := json.Marshal(map[string]string{"label": "owner"})
	if err != nil {
		t.Fatal(err)
	}
	return conformance.Reporting{
		Expect: providerkit.Compatibility{Provider: provider.Name, ContractVersion: provider.ContractVersion,
			PayloadVersion: provider.PayloadVersion, EvaluatorVersion: provider.EvaluatorVersion,
			Capabilities: []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_EVALUATE}},
		Target: conformance.Kit(provider.Description(), func() providerkit.Handlers {
			return provider.New(provider.Source()).Handlers()
		}),
		Scope:     scope,
		Inventory: inv,
		Outside:   outside,
		Checks:    []*providerv1.CheckDefinition{{Kind: provider.CheckKind, Name: host.Check, Definition: def}},
		Content:   []*providerv1.ContentReference{{Bundle: "quickstart", ManifestDigest: providerkit.Digest([]byte("quickstart"))}},
		At:        time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		Timeout:   10 * time.Second,
	}
}

// TestReferenceProviderConforms runs the reusable conformance suite
// against the reference provider, as a provider author runs it against
// theirs.
func TestReferenceProviderConforms(t *testing.T) {
	conformance.Run(t, reporting(t))
}

// TestConformanceCatchesBrokenReferenceProviders breaks the reference
// provider once per mutation of the suite's catalogue and requires the
// suite to report each break.
func TestConformanceCatchesBrokenReferenceProviders(t *testing.T) {
	conformance.RunMutations(t, reporting(t))
}
