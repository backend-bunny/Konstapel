package projectbuild

import (
	"bytes"
	"encoding/json"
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
