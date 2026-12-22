package bundle_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

// The manifest artifact type and the descriptor format agree: a v1 reader
// refuses a v2 bundle by artifact type, so they must never differ.
func TestCheckManifestFormat(t *testing.T) {
	a, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bundle.ValidateManifest(a.Manifest); err != nil {
		t.Fatalf("v2 manifest: %v", err)
	}
	if err := bundle.CheckManifestFormat(a.Manifest, d); err != nil {
		t.Fatal(err)
	}
	v1Type := bytes.Replace(a.Manifest, []byte(bundle.ArtifactTypeV2), []byte(bundle.ArtifactType), 1)
	if err := bundle.CheckManifestFormat(v1Type, d); err == nil || !strings.Contains(err.Error(), "does not match descriptor format") {
		t.Fatalf("v1 artifact type, v2 descriptor: %v", err)
	}
	other := bytes.Replace(a.Manifest, []byte(bundle.ArtifactTypeV2), []byte("application/vnd.konstapel.policy.bundle.v3+json"), 1)
	if _, _, err := bundle.ValidateManifest(other); err == nil || !strings.Contains(err.Error(), "artifactType") {
		t.Fatalf("unknown artifact type: %v", err)
	}
	future := *d
	future.Format = "konstapel.policy.bundle/v3"
	if err := bundle.CheckManifestFormat(a.Manifest, &future); !errors.Is(err, bundle.ErrUnsupportedFormat) {
		t.Fatalf("unknown format: %v", err)
	}
}

// frozenVersion 1 holds format v1 content only: a frozen copy of v2
// content under frozenVersion 1 is refused and nothing is written. A
// frozenVersion 2 copy (task 4.3) verifies its baseline closure, so without
// the baseline verifier linked (this test binary does not link
// internal/bundle/baselinecheck) it fails closed. The accepted case is
// tested in internal/bundle/baselinecheck (frozen_test.go).
func TestFrozenRefusesFormatV2(t *testing.T) {
	a, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := a.Descriptor
	id := bundle.FrozenIdentity{
		FrozenVersion: bundle.FrozenVersion, Name: d.Name, Version: d.Version, Source: d.Source,
		Digests: bundle.Digests{Revision: d.Source.Revision, Content: d.ContentDigest(), Archive: a.LayerDigest, OCI: a.ManifestDigest},
	}
	for version, want := range map[int]string{
		bundle.FrozenVersion:   "frozenVersion 1 holds only format konstapel.policy.bundle/v1 content",
		bundle.FrozenVersionV2: "needs the baseline verifier",
		3:                      "frozenVersion 3 is not supported: this build reads frozenVersion 1 and 2",
	} {
		id.FrozenVersion = version
		dir := filepath.Join(t.TempDir(), "frozen")
		if _, err := bundle.WriteFrozen(dir, a.Manifest, a.Layer, id); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("frozenVersion %d: got %v, want %q", version, err, want)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("WriteFrozen left %s: %v", dir, err)
		}
	}
	if v, err := bundle.FrozenVersionOf(bundle.FormatV2); err != nil || v != bundle.FrozenVersionV2 {
		t.Fatalf("FrozenVersionOf(v2) = %d, %v", v, err)
	}
	if v, err := bundle.FrozenVersionOf(bundle.FormatV1); err != nil || v != bundle.FrozenVersion {
		t.Fatalf("FrozenVersionOf(v1) = %d, %v", v, err)
	}
	if _, err := bundle.FrozenVersionOf("konstapel.policy.bundle/v3"); err == nil {
		t.Fatal("FrozenVersionOf accepted an unknown format")
	}
}
