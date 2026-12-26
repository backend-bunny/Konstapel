package projectbuild

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest/projecttest"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/verify"
)

// TestBuildBindsTheResolvedBytes: the resolution record pins the bytes
// that the resolver read, and the build refuses to ship other bytes
// (owner decision 2026-12-26 on #822: "Build must check the recorded
// document digests against the bytes actually used"). A resolver wrapper
// changes the local import oscal/catalog.json in the private export of the
// build while the pinned resolver runs, after the closure was read. The
// build compares the recorded digest with the bytes that it would pack
// and refuses them.
func TestBuildBindsTheResolvedBytes(t *testing.T) {
	_, project := newRepo(t)
	pinned, err := exec.LookPath(oscalresolve.ToolName)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	wrapper := filepath.Join(t.TempDir(), oscalresolve.ToolName)
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = resolve-profile ] && [ -e %[1]q/tamper ]; then
  for f in %[1]q/konstapel-bundle-build-*/oscal/catalog.json; do
    printf '\n' >> "$f"
  done
fi
exec %[2]q "$@"
`, tmp, pinned)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := oscalresolve.Resolver{Path: wrapper}

	// The wrapper alone changes nothing.
	clean, err := Build(t.Context(), Options{Dir: project, Builder: builder, Resolver: r})
	if err != nil {
		t.Fatal(err)
	}
	if want := mustBuild(t, project).Archive.ManifestDigest; clean.Archive.ManifestDigest != want {
		t.Fatalf("the wrapper changed the build: %s, want %s", clean.Archive.ManifestDigest, want)
	}

	write(t, filepath.Join(tmp, "tamper"), "")
	_, err = Build(t.Context(), Options{Dir: project, Builder: builder, Resolver: r})
	if err == nil || !strings.Contains(err.Error(), "source oscal/catalog.json changed during the build") {
		t.Fatalf("a closure document that changed after the resolver read it: %v", err)
	}
}

// TestProvenanceMaterialLimit: the provenance contract allows at most
// verify.MaxMaterials materials (owner decision 2026-12-26 on #796:
// "Exceeding 1024 materials fails explicitly; nothing is silently
// omitted"). The predicate of a build lists the source, the definition,
// the content, the fixture result, every fixture file that the result read
// and three tools. A build with exactly the limit gets a predicate with
// every material. One fixture file more fails with ErrTooManyMaterials,
// and the predicate is not written.
func TestProvenanceMaterialLimit(t *testing.T) {
	// The synthetic project has 6 fixture files: 3 + 1 + 6 + 3 materials.
	const base = 13
	withFixtures := func(t *testing.T, extra int) (*bundle.Descriptor, []byte, error) {
		t.Helper()
		a, err := projecttest.Project(projecttest.ProjectOptions{Mutate: func(files map[string][]byte, _ *Record, res *buildrecord.Result) {
			for i := range extra {
				rel := fmt.Sprintf("%s/%s/extra-%04d.yaml", buildrecord.TestsDir, bundletest.V2TeamPolicy, i)
				data := fmt.Appendf(nil, "apiVersion: v1\nkind: Pod\nmetadata:\n  name: extra-%d\n", i)
				files[ContentDir+rel] = data
				res.Inputs = append(res.Inputs, buildrecord.Input{Path: rel, SHA256: sum(data)})
			}
			slices.SortFunc(res.Inputs, func(a, b buildrecord.Input) int { return strings.Compare(a.Path, b.Path) })
		}})
		if err != nil {
			t.Fatal(err)
		}
		d, payload, err := bundle.Unpack(a.Layer)
		if err != nil {
			t.Fatal(err)
		}
		pred, err := Provenance(d, payload)
		return d, pred, err
	}

	_, pred, err := withFixtures(t, verify.MaxMaterials-base)
	if err != nil {
		t.Fatalf("a build with %d materials: %v", verify.MaxMaterials, err)
	}
	if n := strings.Count(string(pred), `"name": "test"`); n != verify.MaxMaterials-base+7 {
		t.Fatalf("%d test materials, want %d", n, verify.MaxMaterials-base+7)
	}

	_, pred, err = withFixtures(t, verify.MaxMaterials-base+1)
	if !errors.Is(err, ErrTooManyMaterials) || pred != nil ||
		!strings.Contains(err.Error(), fmt.Sprintf("the build has %d materials", verify.MaxMaterials+1)) ||
		!strings.Contains(err.Error(), "omits none") {
		t.Fatalf("a build with %d materials: %v", verify.MaxMaterials+1, err)
	}
}
