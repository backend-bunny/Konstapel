package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"
)

// An OCI image layout is the frozen, pushable form of a bundle: the exact
// manifest and layer bytes that publication will upload and sign. Any OCI
// tool can copy it to a registry without rewriting a byte.

const (
	layoutVersion = `{"imageLayoutVersion":"1.0.0"}`
	// AnnotationName and AnnotationVersion label the layout's index entry.
	AnnotationName    = "io.konstapel.bundle.name"
	AnnotationVersion = "io.konstapel.bundle.version"
)

func blobPath(dir, digest string) string {
	return filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
}

// WriteLayout writes a to dir, which must not exist: frozen inputs are never
// replaced.
func WriteLayout(dir string, a *Archive) error {
	if _, err := os.Lstat(dir); err == nil {
		return fmt.Errorf("%s exists; frozen bundle inputs are never replaced", dir)
	}
	artifactType, err := ArtifactTypeOf(a.Descriptor.Format)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o755); err != nil {
		return err
	}
	index, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []any{map[string]any{
			"mediaType":    manifestMediaType,
			"digest":       a.ManifestDigest,
			"size":         len(a.Manifest),
			"artifactType": artifactType,
			"annotations": map[string]string{
				AnnotationName: a.Descriptor.Name, AnnotationVersion: a.Descriptor.Version,
			},
		}},
	})
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{"oci-layout": []byte(layoutVersion), "index.json": index} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	for digest, data := range map[string][]byte{
		a.ManifestDigest: a.Manifest, a.LayerDigest: a.Layer, EmptyConfigDigest: []byte("{}"),
	} {
		if err := os.WriteFile(blobPath(dir, digest), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// VerifyLayout re-reads a layout written by WriteLayout and checks it end to
// end: the index names one bundle manifest, every blob matches its digest and
// size, the manifest has the bundle shape, and the unpacked payload matches
// its descriptor. It is the check run before anything is signed or pushed.
// It reads the runtime descriptor formats (RuntimeFormats).
func VerifyLayout(dir string) (*Descriptor, string, error) {
	a, _, err := verifyLayout(dir, RuntimeFormats)
	if err != nil {
		return nil, "", err
	}
	return a.Descriptor, a.ManifestDigest, nil
}

// OpenLayout verifies a layout as VerifyLayout does, for the descriptor
// formats named, and also returns the verified payload. The manifest must
// have the artifact type of the descriptor's format. The standalone bundle
// build uses it for the format v2 layouts that it writes.
func OpenLayout(dir string, formats ...string) (*Descriptor, fs.FS, string, error) {
	a, payload, err := verifyLayout(dir, formats)
	if err != nil {
		return nil, nil, "", err
	}
	return a.Descriptor, payload, a.ManifestDigest, nil
}

// ReadLayout verifies a layout as OpenLayout does and also returns the
// exact manifest and layer bytes that it verified. A push sends these
// bytes, so that it sends what was verified and not a later state of the
// files.
func ReadLayout(dir string, formats ...string) (*Archive, fs.FS, error) {
	a, payload, err := verifyLayout(dir, formats)
	if err != nil {
		return nil, nil, err
	}
	return a, payload, nil
}

func verifyLayout(dir string, formats []string) (*Archive, fstest.MapFS, error) {
	read := func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, p)) }
	if v, err := read("oci-layout"); err != nil || string(v) != layoutVersion {
		return nil, nil, errors.New("oci-layout is missing or has an unsupported version")
	}
	raw, err := read("index.json")
	if err != nil {
		return nil, nil, err
	}
	var index struct {
		Manifests []ociDescriptor `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, nil, fmt.Errorf("index.json: %w", err)
	}
	if len(index.Manifests) != 1 {
		return nil, nil, fmt.Errorf("index.json must name exactly one manifest, found %d", len(index.Manifests))
	}
	blob := func(want ociDescriptor) ([]byte, error) {
		data, err := os.ReadFile(blobPath(dir, want.Digest))
		if err != nil {
			return nil, err
		}
		if digestOf(data) != want.Digest || int64(len(data)) != want.Size {
			return nil, fmt.Errorf("blob %s does not match its digest or size", want.Digest)
		}
		return data, nil
	}
	manifest, err := blob(index.Manifests[0])
	if err != nil {
		return nil, nil, err
	}
	layerDigest, layerSize, err := ValidateManifest(manifest)
	if err != nil {
		return nil, nil, err
	}
	// The manifest names a format that this caller reads, before the
	// descriptor is read; then the descriptor must have that format.
	var m struct {
		ArtifactType string `json:"artifactType"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, nil, fmt.Errorf("decode manifest: %w", err)
	}
	var accepted []string
	for _, f := range formats {
		t, err := ArtifactTypeOf(f)
		if err != nil {
			return nil, nil, err
		}
		accepted = append(accepted, t)
	}
	if !slices.Contains(accepted, m.ArtifactType) {
		return nil, nil, fmt.Errorf("artifactType %q: want %s", m.ArtifactType, quoteList(accepted))
	}
	layer, err := blob(ociDescriptor{Digest: layerDigest, Size: layerSize})
	if err != nil {
		return nil, nil, err
	}
	if _, err := blob(ociDescriptor{Digest: EmptyConfigDigest, Size: 2}); err != nil {
		return nil, nil, err
	}
	d, payload, err := unpack(layer, formats)
	if err != nil {
		return nil, nil, err
	}
	if err := CheckManifestFormat(manifest, d); err != nil {
		return nil, nil, err
	}
	if err := d.VerifyPayload(payload); err != nil {
		return nil, nil, err
	}
	return &Archive{Descriptor: d, Layer: layer, LayerDigest: layerDigest, Manifest: manifest, ManifestDigest: index.Manifests[0].Digest}, payload, nil
}
