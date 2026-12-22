package collector

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"sigs.k8s.io/yaml"
)

// Neither image-source check tests the operating system (task 6.1 of
// enable-independent-bundle-authoring): an image reference does not depend
// on it. Assessment reads Linux-only validations from the captured engine
// policy (variables.isWindowsPod), so no image-source validation is Linux
// only and a Windows workload's outcome is applicable evidence like any
// other. The check is on the shipped variant files, not on a copy.
func TestImageSourceChecksApplyToWindows(t *testing.T) {
	names := []string{"restrict-image-registries", "require-image-digest"}
	var policies []assessment.Object
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join("../..", "content/image-sources/variants", n+".yaml"))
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
		if len(scoped[n]) != 0 {
			t.Errorf("%s: Linux-only validations %v, want none", n, scoped[n])
		}
	}
}
