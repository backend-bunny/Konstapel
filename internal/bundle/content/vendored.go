package content

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// Vendored is the content source of the image's vendored content tree: a
// targeting.LocalContent of the directory dir (the content/ directory that
// holds SHA256SUMS) served under name, with every vendored policy and the
// named baselines that the shared vendored reader verifies
// (VendoredBaselines). The controller and the preview use it, so both
// select the vendored baseline from the same verified mappings.
func Vendored(dir, name string) targeting.LocalContent {
	return targeting.LocalContent{Root: dir, Name: name, Policies: assessment.ShippedPolicies, Baselines: VendoredBaselines(dir)}
}

// VendoredBaselines reads the named baselines of the vendored tree whose
// content/ directory is dir with vendored.Read, for
// targeting.LocalContent.Baselines: each baseline with the logical
// policies that its verified mappings map. A tree without named baselines
// (a historical tree) has none. The tree must still have the digest that
// LocalContent verified.
func VendoredBaselines(dir string) func(digest string) ([]targeting.BundleBaseline, error) {
	return func(digest string) ([]targeting.BundleBaseline, error) {
		t, err := vendored.Read(os.DirFS(filepath.Dir(dir)))
		if err != nil {
			return nil, err
		}
		if t.Digest != digest {
			return nil, fmt.Errorf("the vendored content changed from %s to %s while it was read", digest, t.Digest)
		}
		var out []targeting.BundleBaseline
		for _, b := range t.Baselines {
			out = append(out, targeting.BundleBaseline{Name: b.Name, Policies: append([]string{}, b.Policies...)})
		}
		return out, nil
	}
}
