package collector

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"sigs.k8s.io/yaml"
)

// The five host-isolation checks short-circuit explicit Windows workloads
// through variables.isWindowsPod. Assessment reads that from the captured
// engine policy, so a Windows workload's raw pass is recorded as not
// applicable and never as Linux coverage (expand-workload-policy-bundles,
// task 2.2). The check is on the shipped variant files, not on a copy.
func TestHostIsolationChecksAreLinuxOnly(t *testing.T) {
	names := []string{"disallow-host-network", "disallow-host-pid", "disallow-host-ipc", "disallow-host-path", "disallow-host-ports"}
	var policies []assessment.Object
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join("../..", "content/host-isolation/variants", n+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var p assessment.Object
		if err := yaml.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		policies = append(policies, p)
	}
	scoped := linuxOnly(policies)
	for _, n := range names {
		if !scoped[n][0] || len(scoped[n]) != 1 {
			t.Errorf("%s: Linux-only validations %v, want exactly validation 0", n, scoped[n])
		}
	}
}
