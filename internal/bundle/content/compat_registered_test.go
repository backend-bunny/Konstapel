package content

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// Owner decision 2026-11-28 (add-assessment-provider-contract Decision 8,
// option a): without registered providers the revision is exactly the
// revision before they existed, so no acceptance key changes.
func TestCompatibilityRevisionUnchangedWithoutRegisteredProviders(t *testing.T) {
	before := func(controller string, providers []string) string {
		b, _ := json.Marshal(struct {
			Rules      string   `json:"rules"`
			Controller string   `json:"controller"`
			Providers  []string `json:"providers"`
			OSCAL      []string `json:"oscal"`
			OS         string   `json:"os"`
		}{"konstapel.compatibility/v1", controller, providers, []string{"1.1.3", "1.2.3"}, "linux"})
		s := sha256.Sum256(b)
		return "sha256:" + hex.EncodeToString(s[:])
	}
	for _, c := range []Compatibility{{Controller: "0.3.0"}, {Controller: "0.3.0", Providers: []string{DefaultProvider}}} {
		got, err := c.Revision()
		if err != nil || got != before("0.3.0", []string{DefaultProvider}) {
			t.Fatalf("%+v: revision %s %v changed", c, got, err)
		}
	}
	reg, err := Compatibility{Controller: "0.3.0", Registered: true}.Revision()
	if err != nil || reg == before("0.3.0", []string{DefaultProvider}) {
		t.Fatalf("enabling registered providers keeps the revision: %s %v", reg, err)
	}
}

// With registered providers enabled, a contract that is not a built-in
// provider's passes the bundle check and is left to selection; another
// version of a built-in provider never does. Without them, nothing but a
// built-in contract passes, as before.
func TestRegisteredContractsAreJudgedDuringSelection(t *testing.T) {
	d := bundle.Descriptor{Compatibility: bundle.Compatibility{Konstapel: "0.1.0"}, Scope: bundle.Scope{Workloads: []string{"Deployment"}, OS: []string{"linux"}}}
	for _, c := range []struct {
		contract   string
		registered bool
		want       bool
	}{
		{"konstapel-kyverno/v1", false, true},
		{"konstapel-kyverno/v1", true, true},
		{"example-reporting/v1", false, false},
		{"example-reporting/v1", true, true},
		{"konstapel-kyverno/v2", true, false},
		{"konstapel-kyverno/v2", false, false},
	} {
		d.Compatibility.Provider = c.contract
		v := Compatibility{Controller: "0.3.0", Providers: []string{DefaultProvider}, Registered: c.registered}.Check(&d)
		if v.Compatible != c.want {
			t.Errorf("%s registered=%v: compatible %v %v", c.contract, c.registered, v.Compatible, v.Reasons)
		}
		if !v.Compatible && !strings.Contains(strings.Join(v.Reasons, ";"), c.contract) {
			t.Errorf("%s: reasons %v do not name the contract", c.contract, v.Reasons)
		}
	}
}
