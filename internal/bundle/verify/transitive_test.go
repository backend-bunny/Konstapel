package verify

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest/projecttest"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
)

// TestProjectTransitiveBinding: the provenance of a project build binds
// each document of the OSCAL import closure transitively, not as a
// material of its own (docs/policy-bundles.md, "Transitive binding of the
// OSCAL closure"; owner decision 2026-12-26 on #822). The chain is:
//
//	closure document bytes
//	  -> its path, size and SHA-256 in the resolution record of the baseline
//	  -> the inventory entries of the documents and of the record
//	  -> the content digest (Descriptor.ContentDigest)
//	  -> the bundle-content material of the predicate
//	payload -> layer digest -> manifest digest = the pushed digest
//	  -> the subject of the signed statement
//
// The valid case walks the chain. Each other case changes one link and
// leaves the next one as it was; Accept refuses it with the error of that
// link.
func TestProjectTransitiveBinding(t *testing.T) {
	ctx := context.Background()
	f := newProjectFixture(t, projecttest.ProjectOptions{})
	var custom bundle.Baseline
	for _, b := range f.d.Baselines {
		if b.Name == bundletest.V2Custom {
			custom = b
		}
	}
	if custom.Resolution == "" {
		t.Fatalf("no baseline %s in %+v", bundletest.V2Custom, f.d.Baselines)
	}
	profile := custom.Profile // a document of the closure, content/oscal/custom/profile.json
	closurePath := strings.TrimPrefix(profile, buildrecord.ContentDir)

	// signed is the retrieval of a with a signature of a's digest and an
	// attestation of pred for subject, both by the key of the rule.
	signed := func(t *testing.T, a *bundle.Archive, subject string, pred []byte) *registry.Result {
		t.Helper()
		return &registry.Result{Repository: f.src.Repository, Digest: a.ManifestDigest, Manifest: a.Manifest,
			LayerDigest: a.LayerDigest, Layer: a.Layer, Proofs: []registry.Proof{
				referrerProof(t, registry.ProofSignature, a.ManifestDigest, keyBundle(t, f.priv, statementFor(a.ManifestDigest, registry.CosignSignPredicateType), "")),
				referrerProof(t, registry.ProofProvenance, subject, keyBundle(t, f.priv, provenanceStatement(t, subject, pred), "")),
			}}
	}
	// project builds a project payload with a changed closure document and,
	// when record is true, a resolution record that pins the changed bytes.
	// The inventory, the content digest and the manifest follow the files.
	project := func(t *testing.T, record bool) *bundle.Archive {
		t.Helper()
		a, err := projecttest.Project(projecttest.ProjectOptions{Mutate: func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files[profile] = append(bytes.Clone(files[profile]), '\n')
			if record {
				files[custom.Resolution] = repin(t, files[custom.Resolution], closurePath, files[profile])
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	// restate is the predicate of the build with the content digest of a, as
	// a writer that skipped the build record check would write it.
	restate := func(t *testing.T, a *bundle.Archive) []byte {
		t.Helper()
		return editPredicate(t, f.pred, func(p map[string]any) {
			pDep(t, p, MaterialContent)["digest"] = map[string]any{"sha256": strings.TrimPrefix(a.Descriptor.ContentDigest(), "sha256:")}
		})
	}

	t.Run("valid chain", func(t *testing.T) {
		acc, err := newVerifier(t, f.reader, nil).Accept(ctx, f.src, signed(t, f.a, f.a.ManifestDigest, f.pred))
		wantErr(t, err)
		_, payload, err := bundle.Unpack(f.a.Layer)
		if err != nil {
			t.Fatal(err)
		}
		inventory := payloadFiles(f.d)
		closure := 0
		for _, b := range f.d.Baselines {
			raw, err := fs.ReadFile(payload, b.Resolution)
			if err != nil {
				t.Fatal(err)
			}
			if inventory[b.Resolution].SHA256 != bundletestSum(raw) || inventory[b.Resolution].Role != bundle.RoleResolution {
				t.Errorf("%s is not in the inventory with its bytes", b.Resolution)
			}
			r, err := baselinecheck.ParseRecord(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range r.Sources {
				data, err := fs.ReadFile(payload, buildrecord.ContentDir+s.Path)
				if err != nil {
					t.Fatal(err)
				}
				if s.SHA256 != bundletestSum(data) || s.Size != int64(len(data)) || inventory[buildrecord.ContentDir+s.Path].SHA256 != s.SHA256 {
					t.Errorf("baseline %s: source %s is not bound by its record and the inventory", b.Name, s.Path)
				}
				closure++
			}
		}
		if closure == 0 {
			t.Fatal("no closure document")
		}
		var pred map[string]any
		if err := json.Unmarshal(f.pred, &pred); err != nil {
			t.Fatal(err)
		}
		content := "sha256:" + pDep(t, pred, MaterialContent)["digest"].(map[string]any)["sha256"].(string)
		if content != f.d.ContentDigest() || acc.Provenance.ContentDigest != content {
			t.Errorf("content digest: predicate %s, payload %s, verified %s", content, f.d.ContentDigest(), acc.Provenance.ContentDigest)
		}
		layer, _, err := bundle.ValidateManifest(f.a.Manifest)
		if err != nil || layer != sha(f.a.Layer) {
			t.Errorf("the manifest names the layer %s, the layer is %s: %v", layer, sha(f.a.Layer), err)
		}
		if sha(f.a.Manifest) != f.a.ManifestDigest || acc.Provenance.Subject != f.a.ManifestDigest || acc.Receipt.Subject.Digest != f.a.ManifestDigest {
			t.Errorf("subject: manifest %s, provenance %s, receipt %s", sha(f.a.Manifest), acc.Provenance.Subject, acc.Receipt.Subject.Digest)
		}
		// The predicate names no closure document: the binding is
		// transitive, through the content digest.
		for _, d := range pDeps(pred) {
			if uri, _ := d.(map[string]any)["uri"].(string); strings.Contains(uri, "oscal/") {
				t.Errorf("the predicate names the closure document %s", uri)
			}
		}
	})

	cases := []struct {
		name string
		res  func(t *testing.T) *registry.Result
		want []error
		msg  string
	}{
		// Link 1: closure document -> resolution record.
		{name: "closure document changed without its resolution record", res: func(t *testing.T) *registry.Result {
			a := project(t, false)
			return signed(t, a, a.ManifestDigest, restate(t, a))
		}, want: []error{ErrProvenanceMaterial}, msg: "source " + closurePath + " does not match its resolution record"},
		// Link 2: documents and record -> inventory.
		{name: "closure document changed in the layer without the inventory", res: func(t *testing.T) *registry.Result {
			a := relayer(t, f.a, func(files map[string][]byte) { files[profile] = append(files[profile], '\n') })
			return signed(t, a, a.ManifestDigest, f.pred)
		}, want: []error{ErrContent}, msg: profile + ": size"},
		{name: "resolution record changed in the layer without the inventory", res: func(t *testing.T) *registry.Result {
			a := relayer(t, f.a, func(files map[string][]byte) {
				files[profile] = append(files[profile], '\n')
				files[custom.Resolution] = repin(t, files[custom.Resolution], closurePath, files[profile])
			})
			return signed(t, a, a.ManifestDigest, f.pred)
		}, want: []error{ErrContent}, msg: custom.Resolution + ": sha256"},
		// Link 3: content digest -> bundle-content material.
		{name: "resolution record changed without the content digest", res: func(t *testing.T) *registry.Result {
			a := project(t, true)
			if a.Descriptor.ContentDigest() == f.d.ContentDigest() {
				t.Fatal("the changed record kept the content digest")
			}
			return signed(t, a, a.ManifestDigest, f.pred)
		}, want: []error{ErrProvenanceMaterial}, msg: "attested content digest " + f.d.ContentDigest() + " is not the payload's"},
		// Link 4: payload -> layer -> manifest digest.
		{name: "content changed after the build under the built manifest", res: func(t *testing.T) *registry.Result {
			a := relayer(t, f.a, func(files map[string][]byte) { files[profile] = append(files[profile], '\n') })
			res := signed(t, f.a, f.a.ManifestDigest, f.pred)
			res.Layer, res.LayerDigest = a.Layer, a.LayerDigest
			return res
		}, want: []error{ErrContent}, msg: "layer is not the " + f.a.LayerDigest},
		{name: "content changed after the build with the proofs of the built digest", res: func(t *testing.T) *registry.Result {
			a := project(t, true)
			res := signed(t, f.a, f.a.ManifestDigest, f.pred)
			res.Digest, res.Manifest, res.LayerDigest, res.Layer = a.ManifestDigest, a.Manifest, a.LayerDigest, a.Layer
			return res
		}, want: []error{ErrNoValidProof, ErrSubject}},
		{name: "content changed after the build, signed again with the predicate of the build", res: func(t *testing.T) *registry.Result {
			a := project(t, true)
			return signed(t, a, a.ManifestDigest, f.pred)
		}, want: []error{ErrProvenanceMaterial}, msg: "attested content digest"},
		// Link 5: manifest digest -> statement subject.
		{name: "provenance subject that does not match", res: func(t *testing.T) *registry.Result {
			return signed(t, f.a, sha([]byte("another manifest")), f.pred)
		}, want: []error{ErrNoValidProof, ErrSubject}},
		{name: "predicate of this build attested for another build", res: func(t *testing.T) *registry.Result {
			a := project(t, true)
			res := signed(t, a, a.ManifestDigest, f.pred)
			res.Proofs[1] = referrerProof(t, registry.ProofProvenance, f.a.ManifestDigest, keyBundle(t, f.priv, provenanceStatement(t, f.a.ManifestDigest, f.pred), ""))
			return res
		}, want: []error{ErrNoValidProof, ErrSubject}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newVerifier(t, f.reader, nil).Accept(ctx, f.src, tc.res(t))
			wantErr(t, err, tc.want...)
			if tc.msg != "" && !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("error %q does not say %q", err, tc.msg)
			}
		})
	}
}

// repin returns the resolution record raw with the size and the SHA-256 of
// data for the source at path, and every other byte the same in meaning.
func repin(t *testing.T, raw []byte, path string, data []byte) []byte {
	t.Helper()
	var r map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range r["sources"].([]any) {
		if m := s.(map[string]any); m["path"] == path {
			m["size"], m["sha256"] = len(data), bundletestSum(data)
			found = true
		}
	}
	if !found {
		t.Fatalf("the resolution record has no source %s", path)
	}
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

// relayer returns a with a new layer whose files edit changed and whose
// descriptor (bundle.json, with its inventory) is unchanged, and a manifest
// that names the new layer: content that changed after the build.
func relayer(t *testing.T, a *bundle.Archive, edit func(files map[string][]byte)) *bundle.Archive {
	t.Helper()
	_, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for p, f := range payload {
		files[p] = bytes.Clone(f.Data)
	}
	edit(files)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, p := range slices.Sorted(maps.Keys(files)) {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: p, Size: int64(len(files[p])), Mode: 0o644, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(files[p]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(a.Manifest, &m); err != nil {
		t.Fatal(err)
	}
	out := &bundle.Archive{Descriptor: a.Descriptor, Layer: buf.Bytes()}
	out.LayerDigest = sha(out.Layer)
	m["layers"] = []any{map[string]any{"mediaType": bundle.LayerMediaType, "digest": out.LayerDigest, "size": len(out.Layer)}}
	if out.Manifest, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	out.ManifestDigest = sha(out.Manifest)
	return out
}
