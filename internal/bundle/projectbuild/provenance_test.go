package projectbuild

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest/projecttest"
	"github.com/backend-bunny/Konstapel/internal/bundle/verify"
)

// sameJSON reports whether a and b decode to the same JSON value.
func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}

// TestProvenanceOfProject: the predicate of a synthetic project build is
// the documented project form (projecttest.ProjectProvenance, written field
// by field from the contract), and the same payload gives the same bytes.
func TestProvenanceOfProject(t *testing.T) {
	for _, path := range []string{projecttest.ProjectPath, "."} {
		t.Run(path, func(t *testing.T) {
			a, err := projecttest.Project(projecttest.ProjectOptions{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			d, payload, err := bundle.Unpack(a.Layer)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Provenance(d, payload)
			if err != nil {
				t.Fatal(err)
			}
			want, err := projecttest.ProjectProvenance(a, ProvenanceBuilder)
			if err != nil {
				t.Fatal(err)
			}
			if !sameJSON(t, got, want) {
				t.Fatalf("predicate\n got %s\nwant %s", got, want)
			}
			again, err := Provenance(d, payload)
			if err != nil || !bytes.Equal(got, again) {
				t.Fatalf("a second predicate differs: %v", err)
			}
			if !bytes.HasSuffix(got, []byte("}\n")) {
				t.Errorf("predicate does not end with a newline")
			}
		})
	}
}

// TestProvenanceRefusesMismatch: the writer refuses a payload whose build
// record or fixture result does not match the built inputs, so it never
// states a source commit, a bundle.yaml digest or a test that is not the
// built one.
func TestProvenanceRefusesMismatch(t *testing.T) {
	for name, tc := range map[string]struct {
		fn   func(files map[string][]byte, rec *Record, res *buildrecord.Result)
		want string
	}{
		"record of another commit": {func(_ map[string][]byte, rec *Record, _ *buildrecord.Result) {
			rec.Source.Revision = strings.Repeat("b", 40)
		}, "the build record is for"},
		"bundle.yaml digest of the record": {func(_ map[string][]byte, rec *Record, _ *buildrecord.Result) {
			rec.Source.Definition = strings.Repeat("c", 64)
		}, "bundle.yaml has the SHA-256"},
		"test input with other bytes": {func(files map[string][]byte, _ *Record, _ *buildrecord.Result) {
			files["content/tests/"+bundletest.V2OwnerPolicy+"/pass.yaml"] = []byte("other\n")
		}, "has other bytes"},
		"test file that did not run": {func(files map[string][]byte, _ *Record, _ *buildrecord.Result) {
			files["content/tests/"+bundletest.V2OwnerPolicy+"/extra.yaml"] = []byte("extra\n")
		}, "is not an input"},
		"failed result": {func(_ map[string][]byte, _ *Record, res *buildrecord.Result) {
			res.Passed = false
			res.Policies[0].Configurations[0].Cases[1].Result = "pass"
		}, "failed fixture result"},
		"project path that needs escapes": {func(_ map[string][]byte, rec *Record, _ *buildrecord.Result) {
			rec.Source.Path = "policies/acme labels"
		}, "project path"},
		"local import that is not the recorded document": {func(files map[string][]byte, _ *Record, _ *buildrecord.Result) {
			files["content/oscal/custom/catalog.json"] = append(files["content/oscal/custom/catalog.json"], '\n')
		}, "source oscal/custom/catalog.json does not match its resolution record"},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := projecttest.Project(projecttest.ProjectOptions{Mutate: tc.fn})
			if err != nil {
				t.Fatal(err)
			}
			d, payload, err := bundle.Unpack(a.Layer)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Provenance(d, payload); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
	// The official layout has no build record.
	a, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Provenance(d, payload); err == nil || !strings.Contains(err.Error(), RecordPath) {
		t.Fatalf("official layout: %v", err)
	}
}

// TestWriteProvenance: Write puts the predicate of the verified payload
// next to the layout. It is not a blob of the layout, so the manifest
// digest and a push do not include it, and the verifier of the cluster
// accepts its claims for the built bundle under the rule of the project's
// own repository and the build command's builder ID.
func TestWriteProvenance(t *testing.T) {
	repo, project := newRepo(t)
	b := mustBuild(t, project)
	out := filepath.Join(t.TempDir(), "layout")
	v, err := Write(out, b)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, ProvenanceFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, v.Provenance) {
		t.Fatal("the written predicate is not the returned one")
	}
	want, err := projecttest.ProjectProvenance(v.Archive, ProvenanceBuilder)
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, raw, want) {
		t.Fatalf("predicate\n got %s\nwant %s", raw, want)
	}
	index, err := os.ReadFile(filepath.Join(out, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(index), ProvenanceFile) {
		t.Errorf("index.json names %s", ProvenanceFile)
	}
	again, err := Verify(out)
	if err != nil || again.ManifestDigest != b.Archive.ManifestDigest {
		t.Fatalf("verify with the predicate: %v", err)
	}
	rule := bundle.ProvenanceRule{SourceRepository: repoURL, Builder: ProvenanceBuilder}
	p, err := verify.CheckClaims(rule, v.Descriptor, v.Payload, raw)
	if err != nil {
		t.Fatal(err)
	}
	rev := gitIn(t, repo, "rev-parse", "HEAD")
	defRaw, err := os.ReadFile(filepath.Join(project, bundle.ProjectFile))
	if err != nil {
		t.Fatal(err)
	}
	if p.SourceRevision != rev || p.DefinitionPath != projName+"/"+bundle.ProjectFile || p.Definition.Digest != "sha256:"+sum(defRaw) ||
		p.BuilderRevision != builder || p.DefinitionFormat != bundle.ProjectFormatV1 {
		t.Errorf("provenance %+v", p)
	}
	// Each test material is a fixture file that the result read, or the result.
	for _, m := range p.Tests {
		if m.URI != "bundle-file:"+ResultPath && !strings.HasPrefix(m.URI, "bundle-file:content/tests/") {
			t.Errorf("test material %s", m.URI)
		}
	}
	if len(p.Tools) != 3 {
		t.Errorf("tools %+v", p.Tools)
	}
}

// TestBuildRefusesNonPortablePath: the provenance names the project path
// in a URI fragment without escapes, so a build refuses a project path
// with other characters.
func TestBuildRefusesNonPortablePath(t *testing.T) {
	requireTools(t)
	repo := filepath.Join(t.TempDir(), "repo")
	project := filepath.Join(repo, "acme labels")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-q", "--object-format=sha1")
	scaffoldProject(t, project)
	commitAll(t, repo, "acme bundle")
	if _, err := build(t, project); err == nil || !strings.Contains(err.Error(), "project path") {
		t.Fatalf("error %v", err)
	}
}

// TestLocalImportIsPartOfTheSourceCommit: the scaffold profile imports
// oscal/catalog.json by a relative path, a local import. An uncommitted
// change to it stops the build. A committed change is a new build: another
// manifest digest, a resolution record that pins the committed bytes of the
// file, and a provenance of the new commit. The provenance of the earlier
// build does not verify for the new payload.
func TestLocalImportIsPartOfTheSourceCommit(t *testing.T) {
	repo, project := newRepo(t)
	first := mustBuild(t, project)
	firstOut := filepath.Join(t.TempDir(), "first")
	firstV, err := Write(firstOut, first)
	if err != nil {
		t.Fatal(err)
	}

	local := filepath.Join(project, "oscal", "catalog.json")
	raw, err := os.ReadFile(local)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	meta := doc["catalog"].(map[string]any)["metadata"].(map[string]any)
	meta["title"] = meta["title"].(string) + ", local copy of 2026-12-24"
	changed, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	changed = append(changed, '\n')
	write(t, local, string(changed))
	if _, err := build(t, project); !errors.Is(err, ErrUncommitted) || !strings.Contains(err.Error(), "M "+projName+"/oscal/catalog.json") {
		t.Fatalf("uncommitted local import: %v", err)
	}

	rev := commitAll(t, repo, "update the local catalog")
	second := mustBuild(t, project)
	if second.Archive.ManifestDigest == first.Archive.ManifestDigest {
		t.Fatal("a changed local import gave the same manifest digest")
	}
	v, err := Write(filepath.Join(t.TempDir(), "second"), second)
	if err != nil {
		t.Fatal(err)
	}
	committed := gitIn(t, repo, "show", "HEAD:"+projName+"/oscal/catalog.json")
	if committed+"\n" != string(changed) && committed != string(changed) {
		t.Fatal("the committed catalog is not the changed file")
	}
	pinned := false
	for _, b := range v.Descriptor.Baselines {
		recRaw, err := fs.ReadFile(v.Payload, b.Resolution)
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			Sources []struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
			} `json:"sources"`
		}
		if err := json.Unmarshal(recRaw, &rec); err != nil {
			t.Fatal(err)
		}
		for _, s := range rec.Sources {
			if s.Path == "oscal/catalog.json" {
				pinned = s.SHA256 == sum(changed)
			}
		}
	}
	if !pinned {
		t.Error("no resolution record pins the committed bytes of oscal/catalog.json")
	}
	rule := bundle.ProvenanceRule{SourceRepository: repoURL, Builder: ProvenanceBuilder}
	p, err := verify.CheckClaims(rule, v.Descriptor, v.Payload, v.Provenance)
	if err != nil {
		t.Fatal(err)
	}
	if p.SourceRevision != rev {
		t.Errorf("provenance of commit %s, want %s", p.SourceRevision, rev)
	}
	if _, err := verify.CheckClaims(rule, v.Descriptor, v.Payload, firstV.Provenance); !errors.Is(err, verify.ErrProvenanceSource) && !errors.Is(err, verify.ErrProvenanceMaterial) {
		t.Errorf("the provenance of the earlier build for the new payload: %v", err)
	}
}
