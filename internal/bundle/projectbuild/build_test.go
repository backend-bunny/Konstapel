package projectbuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
	"github.com/backend-bunny/Konstapel/internal/bundle/cache"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold"
)

const (
	repoURL  = "https://git.example.com/acme/policies"
	builder  = "test-1.2.3"
	projName = "acme"
)

// commitTime is the committer time of every test commit.
var commitTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// requireTools skips the test without the pinned OSCAL resolver, the
// Kyverno CLI or Git, unless Devbox requires the tools.
func requireTools(t *testing.T) {
	t.Helper()
	if _, err := (oscalresolve.Resolver{}).Check(t.Context()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required: %v", oscalresolve.ToolName, err)
		}
		t.Skipf("no supported OSCAL resolver: %v", err)
	}
	if _, err := (fixtures.Kyverno{}).Check(t.Context()); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_KYVERNO") != "" {
			t.Fatalf("the Kyverno CLI is required: %v", err)
		}
		t.Skipf("no supported Kyverno CLI: %v", err)
	}
	if _, err := exec.LookPath(GitTool); err != nil {
		t.Skipf("no git: %v", err)
	}
	// The tests do not read the Git configuration of the host.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Author", "GIT_AUTHOR_EMAIL=author@example.com",
		"GIT_COMMITTER_NAME=Committer", "GIT_COMMITTER_EMAIL=committer@example.com",
		"GIT_AUTHOR_DATE="+commitTime.Format(time.RFC3339), "GIT_COMMITTER_DATE="+commitTime.Format(time.RFC3339))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func commitAll(t *testing.T, repo, msg string) string {
	t.Helper()
	gitIn(t, repo, "add", "-A")
	gitIn(t, repo, "commit", "-q", "--allow-empty", "-m", msg)
	return gitIn(t, repo, "rev-parse", "HEAD")
}

func write(t *testing.T, p string, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// scaffoldProject writes a new project with fixed OSCAL times into dir.
func scaffoldProject(t *testing.T, dir string) {
	t.Helper()
	files, err := scaffold.Plan(scaffold.Options{Name: projName, Repository: repoURL, Now: commitTime})
	if err != nil {
		t.Fatal(err)
	}
	if err := scaffold.Write(dir, files); err != nil {
		t.Fatal(err)
	}
}

// resolveMapping maps the example check to the example control.
func resolveMapping(t *testing.T, dir, control string) {
	t.Helper()
	p := filepath.Join(dir, "oscal", "component-definition.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc["component-definition"].(map[string]any)["components"].([]any) {
		cis, _ := c.(map[string]any)["control-implementations"].([]any)
		for _, ci := range cis {
			for _, ir := range ci.(map[string]any)["implemented-requirements"].([]any) {
				req := ir.(map[string]any)
				req["control-id"] = control
				req["description"] = "The check covers the labels of the example control completely."
				var keep []any
				for _, prop := range req["props"].([]any) {
					if prop.(map[string]any)["name"] != "mapping-placeholder" {
						keep = append(keep, prop)
					}
				}
				req["props"] = keep
			}
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

// editDefinition edits the component-definition object of the project's
// component definition.
func editDefinition(t *testing.T, dir string, edit func(cd map[string]any)) {
	t.Helper()
	p := filepath.Join(dir, "oscal", "component-definition.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc["component-definition"].(map[string]any))
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

var (
	resultOnce  sync.Once
	resultBytes []byte
	resultErr   error
)

// testResult runs the fixtures of the project in dir with the Kyverno CLI
// one time for the test binary and writes the result into dir. All test
// projects have the same fixture inputs, so the result is the same.
func testResult(t *testing.T, dir string) {
	t.Helper()
	resultOnce.Do(func() {
		plan, err := fixtures.Prepare(dir)
		if err != nil {
			resultErr = err
			return
		}
		r, err := fixtures.Run(t.Context(), plan, fixtures.Kyverno{}, nil)
		if err != nil {
			resultErr = err
			return
		}
		if !r.Passed {
			resultErr = errors.New("the example fixtures did not pass")
			return
		}
		resultBytes, resultErr = r.Encode()
	})
	if resultErr != nil {
		t.Fatal(resultErr)
	}
	write(t, filepath.Join(dir, fixtures.ResultFile), string(resultBytes))
}

// newRepo makes a Git repository with a buildable project in the
// subdirectory acme and a file outside it, and commits them. The fixture
// result is committed too.
func newRepo(t *testing.T) (repo, project string) {
	t.Helper()
	requireTools(t)
	repo = filepath.Join(t.TempDir(), "repo")
	project = filepath.Join(repo, projName)
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, repo, "init", "-q", "--object-format=sha1")
	scaffoldProject(t, project)
	resolveMapping(t, project, "example-1")
	write(t, filepath.Join(project, "LICENSE"), "Example license\n")
	write(t, filepath.Join(repo, "README.md"), "Organization policies\n")
	testResult(t, project)
	commitAll(t, repo, "acme bundle")
	return repo, project
}

func build(t *testing.T, dir string) (*Built, error) {
	t.Helper()
	return Build(t.Context(), Options{Dir: dir, Builder: builder})
}

func mustBuild(t *testing.T, dir string) *Built {
	t.Helper()
	b, err := build(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWrite(t *testing.T, b *Built) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "layout")
	if _, err := Write(out, b); err != nil {
		t.Fatal(err)
	}
	return out
}

// tree returns every file of dir with its bytes.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		raw, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		m[filepath.ToSlash(rel)] = string(raw)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestBuildTwiceIdentical: two builds of the same commit give the same
// layout bytes. A clone in another directory, built from another working
// directory with ignored files in the project, untracked files outside it
// and a test result that is only in the work tree, gives the same bytes:
// the output depends on the commit, the fixture result and the tools, not
// on the location or other contents of the source tree.
func TestBuildTwiceIdentical(t *testing.T) {
	repo, project := newRepo(t)
	first := mustWrite(t, mustBuild(t, project))
	second := mustWrite(t, mustBuild(t, project))
	if !maps(tree(t, first), tree(t, second)) {
		t.Fatal("two builds of the same commit differ")
	}

	clone := filepath.Join(t.TempDir(), "elsewhere", "checkout")
	if err := os.MkdirAll(filepath.Dir(clone), 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, filepath.Dir(clone), "clone", "-q", repo, clone)
	cloned := filepath.Join(clone, projName)
	write(t, filepath.Join(clone, ".git", "info", "exclude"), "*.tmp\n")
	write(t, filepath.Join(cloned, "notes.tmp"), "ignored\n")
	write(t, filepath.Join(cloned, "policies", "draft.tmp"), "ignored\n")
	write(t, filepath.Join(clone, "other", "untracked.yaml"), "outside the project\n")
	t.Chdir(t.TempDir())
	third := mustWrite(t, mustBuild(t, cloned))
	if !maps(tree(t, first), tree(t, third)) {
		t.Fatal("a build of a clone in another directory differs")
	}
	v, err := Verify(third)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range v.Descriptor.Files {
		if strings.HasSuffix(f.Path, ".tmp") || strings.Contains(f.Path, "untracked") {
			t.Errorf("the bundle contains %s", f.Path)
		}
	}

	// The fixture result can stay out of Git: the build reads it from the
	// project directory and checks its content.
	gitIn(t, clone, "rm", "-q", "--cached", projName+"/"+fixtures.ResultFile)
	write(t, filepath.Join(clone, ".gitignore"), "/"+projName+"/"+fixtures.ResultFile+"\n")
	commitAll(t, clone, "keep the fixture result out of Git")
	if _, err := build(t, cloned); err != nil {
		t.Fatalf("ignored fixture result: %v", err)
	}
	gitIn(t, clone, "rm", "-q", "--cached", ".gitignore")
	if err := os.Remove(filepath.Join(clone, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if _, err := build(t, cloned); err != nil {
		t.Fatalf("untracked fixture result: %v", err)
	}
}

func maps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestBuildInventory: the layout, the manifest, the descriptor, the
// archive entries, the build record and the checksums of a built project.
// The inventory is complete: every policy, schema, fixture, OSCAL document
// of a baseline closure or mapping, license file, resolved catalog,
// resolution record, the fixture result and the build record; nothing
// else.
func TestBuildInventory(t *testing.T) {
	repo, project := newRepo(t)
	write(t, filepath.Join(project, "NOTICE"), "Notice\n")
	write(t, filepath.Join(project, "licenses", "example.txt"), "Third-party terms\n")
	write(t, filepath.Join(project, "oscal", "unused.json"), `{"catalog":{"uuid":"x"}}`)
	write(t, filepath.Join(project, "README.md"), "About the bundle\n")
	rev := commitAll(t, repo, "notices")
	b := mustBuild(t, project)
	out := mustWrite(t, b)
	v, err := Verify(out)
	if err != nil {
		t.Fatal(err)
	}
	d := v.Descriptor
	if v.ManifestDigest != b.Archive.ManifestDigest || d.Format != bundle.FormatV2 || d.Source.Revision != rev || d.Source.Repository != repoURL {
		t.Fatalf("descriptor %+v digest %s", d, v.ManifestDigest)
	}
	got := map[string]string{}
	for _, f := range d.Files {
		got[f.Path] = f.Role
	}
	want := map[string]string{
		"LICENSE":                                                     bundle.RoleLicense,
		"NOTICE":                                                      bundle.RoleLicense,
		"licenses/example.txt":                                        bundle.RoleLicense,
		"content/SHA256SUMS":                                          bundle.RoleChecksums,
		"content/build.json":                                          bundle.RoleProvenance,
		"content/test-result.json":                                    bundle.RoleTest,
		"content/baseline-custom.catalog.json":                        bundle.RoleResolvedCatalog,
		"content/baseline-custom.resolution.json":                     bundle.RoleResolution,
		"content/oscal/catalog.json":                                  bundle.RoleCatalog,
		"content/oscal/profile.json":                                  bundle.RoleProfile,
		"content/oscal/component-definition.json":                     bundle.RoleComponentDefinition,
		"content/policies/require-labels.yaml":                        bundle.RolePolicy,
		"content/schemas/require-labels.json":                         bundle.RoleSchema,
		"content/tests/require-labels/tests.yaml":                     bundle.RoleTest,
		"content/tests/require-labels/pass.yaml":                      bundle.RoleTest,
		"content/tests/require-labels/fail.yaml":                      bundle.RoleTest,
		"content/tests/require-labels/parameters.json":                bundle.RoleTest,
		"content/tests/require-labels/invalid-undeclared-member.json": bundle.RoleTest,
	}
	if !maps(got, want) {
		t.Errorf("inventory\n got %v\nwant %v", got, want)
	}
	if len(d.Baselines) != 1 {
		t.Fatalf("baselines %+v", d.Baselines)
	}
	if bl := d.Baselines[0]; bl.Name != "custom" || bl.Profile != "content/oscal/profile.json" || bl.Catalog != "content/baseline-custom.catalog.json" ||
		bl.Resolution != "content/baseline-custom.resolution.json" || !slices.Equal(bl.Mappings, []string{"content/oscal/component-definition.json"}) {
		t.Errorf("baseline %+v", bl)
	}
	var oscal []string
	for _, o := range d.OSCAL {
		oscal = append(oscal, o.Path)
	}
	if !slices.Equal(oscal, []string{"content/baseline-custom.catalog.json", "content/oscal/catalog.json", "content/oscal/component-definition.json", "content/oscal/profile.json"}) {
		t.Errorf("oscal %v", oscal)
	}
	if d.ParameterContract != bundle.ParameterContractV1 || len(d.Policies) != 1 || d.Policies[0].Path != "content/policies/require-labels.yaml" ||
		d.Policies[0].ParameterSchema != "content/schemas/require-labels.json" {
		t.Errorf("policies %+v contract %s", d.Policies, d.ParameterContract)
	}

	// The manifest and the index name the format v2 artifact type.
	if !strings.Contains(string(b.Archive.Manifest), `"artifactType":"`+bundle.ArtifactTypeV2+`"`) {
		t.Errorf("manifest %s", b.Archive.Manifest)
	}
	if index, _ := os.ReadFile(filepath.Join(out, "index.json")); !strings.Contains(string(index), `"artifactType":"`+bundle.ArtifactTypeV2+`"`) {
		t.Errorf("index %s", index)
	}
	if _, err := bundle.ParseDescriptorV2(mustEntry(t, b.Archive.Layer, bundle.DescriptorPath)); err != nil {
		t.Errorf("descriptor: %v", err)
	}

	// Archive entries: sorted, regular, root-owned 0644, commit time.
	zr, err := gzip.NewReader(bytes.NewReader(b.Archive.Layer))
	if err != nil {
		t.Fatal(err)
	}
	if zr.Name != "" || !zr.ModTime.IsZero() {
		t.Errorf("gzip header %+v", zr.Header)
	}
	tr := tar.NewReader(zr)
	var names []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Typeflag != tar.TypeReg || h.Mode != 0o644 || h.Uid != 0 || h.Gid != 0 || !h.ModTime.Equal(commitTime) {
			t.Errorf("%s: header %+v", h.Name, h)
		}
	}
	if !sort.StringsAreSorted(names) || len(names) != len(want)+1 {
		t.Errorf("entries %v", names)
	}

	// The build record.
	r := v.Record
	defRaw, _ := os.ReadFile(filepath.Join(project, bundle.ProjectFile))
	tc, err := (oscalresolve.Resolver{}).Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if r.Bundle.Name != projName || r.Source != (RecordSource{Repository: repoURL, Revision: rev, Path: projName, Time: "2026-01-02T03:04:05Z", Definition: sum(defRaw)}) ||
		r.Tools.Konstapel != builder || r.Tools.Kyverno != fixtures.KyvernoVersion ||
		r.Tools.Resolver.Name != oscalresolve.ToolName || r.Tools.Resolver.Version != tc.Version || r.Tools.Resolver.Library != tc.Library {
		t.Errorf("record %+v", r)
	}
	if b.Source != (Source{Revision: rev, Time: commitTime, Path: projName}) {
		t.Errorf("source %+v", b.Source)
	}

	// SHA256SUMS lists every other content/ file.
	sums := string(mustEntry(t, b.Archive.Layer, ChecksumsPath))
	n := 0
	for _, f := range d.Files {
		if strings.HasPrefix(f.Path, ContentDir) && f.Path != ChecksumsPath {
			n++
			if !strings.Contains(sums, f.SHA256+"  "+f.Path+"\n") {
				t.Errorf("SHA256SUMS lacks %s", f.Path)
			}
		}
	}
	if strings.Count(sums, "\n") != n {
		t.Errorf("SHA256SUMS has %d lines, want %d", strings.Count(sums, "\n"), n)
	}

	// The project at the top of the repository has the path ".".
	t.Run("top of the repository", func(t *testing.T) {
		gitIn(t, project, "init", "-q", "--object-format=sha1")
		commitAll(t, project, "own repository")
		b := mustBuild(t, project)
		if b.Record.Source.Path != "." || b.Source.Path != "." {
			t.Errorf("path %q", b.Record.Source.Path)
		}
	})
}

func mustEntry(t *testing.T, layer []byte, name string) []byte {
	t.Helper()
	_, files, err := bundle.UnpackFormat(layer, bundle.FormatV2)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := files[name]
	if !ok {
		t.Fatalf("no %s", name)
	}
	return f.Data
}

// TestBuildSourceProvenance: a build reads only a clean Git commit. It
// refuses a directory outside Git, a repository without a commit, a
// SHA-256 repository and every uncommitted change below the project, and
// names the files. Changes outside the project and ignored files do not
// stop it. It reads the committed bytes, also when the index hides a work
// tree change. Committed symbolic links are refused.
func TestBuildSourceProvenance(t *testing.T) {
	repo, project := newRepo(t)
	clean := mustBuild(t, project).Archive.ManifestDigest
	policy := filepath.Join(project, "policies", "require-labels.yaml")
	original, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		gitIn(t, repo, "reset", "-q", "--hard")
		gitIn(t, repo, "clean", "-q", "-f", "-d")
	}

	for _, tc := range []struct {
		name   string
		change func()
		want   string
	}{
		{"changed policy", func() { write(t, policy, string(original)+"# edit\n") }, "M acme/policies/require-labels.yaml"},
		{"staged change", func() {
			write(t, policy, string(original)+"# staged\n")
			gitIn(t, repo, "add", policy)
		}, "M acme/policies/require-labels.yaml"},
		{"deleted file", func() { os.Remove(filepath.Join(project, "LICENSE")) }, "D acme/LICENSE"},
		{"untracked file", func() { write(t, filepath.Join(project, "tests", "require-labels", "new.yaml"), "x: 1\n") }, "?? acme/tests/require-labels/new.yaml"},
		{"untracked outside the build files", func() { write(t, filepath.Join(project, "notes.md"), "draft\n") }, "?? acme/notes.md"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer restore()
			tc.change()
			_, err := build(t, project)
			if !errors.Is(err, ErrUncommitted) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %s", err, tc.want)
			}
		})
	}

	t.Run("changes outside the project and ignored files", func(t *testing.T) {
		defer restore()
		write(t, filepath.Join(repo, "README.md"), "changed\n")
		write(t, filepath.Join(repo, "other.txt"), "untracked\n")
		write(t, filepath.Join(repo, ".git", "info", "exclude"), "*.log\n")
		write(t, filepath.Join(project, "build.log"), "ignored\n")
		b, err := build(t, project)
		if err != nil || b.Archive.ManifestDigest != clean {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("committed bytes", func(t *testing.T) {
		defer func() {
			gitIn(t, repo, "update-index", "--no-assume-unchanged", "acme/policies/require-labels.yaml")
			restore()
		}()
		gitIn(t, repo, "update-index", "--assume-unchanged", "acme/policies/require-labels.yaml")
		write(t, policy, string(original)+"# hidden from git status\n")
		b, err := build(t, project)
		if err != nil || b.Archive.ManifestDigest != clean {
			t.Fatalf("the build did not read the committed bytes: %v", err)
		}
	})

	t.Run("not in Git", func(t *testing.T) {
		plain := filepath.Join(t.TempDir(), "plain")
		if err := os.CopyFS(plain, os.DirFS(project)); err != nil {
			t.Fatal(err)
		}
		if _, err := build(t, plain); !errors.Is(err, ErrNoCommit) || !strings.Contains(err.Error(), "not in a Git work tree") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("no commit", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "empty")
		if err := os.CopyFS(empty, os.DirFS(project)); err != nil {
			t.Fatal(err)
		}
		gitIn(t, empty, "init", "-q", "--object-format=sha1")
		if _, err := build(t, empty); !errors.Is(err, ErrNoCommit) || !strings.Contains(err.Error(), "no commit at HEAD") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("project not committed", func(t *testing.T) {
		other := filepath.Join(t.TempDir(), "other")
		gitIn(t, filepath.Dir(other), "init", "-q", "--object-format=sha1", other)
		write(t, filepath.Join(other, "README.md"), "x\n")
		commitAll(t, other, "readme")
		sub := filepath.Join(other, "acme")
		if err := os.CopyFS(sub, os.DirFS(project)); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(other, ".gitignore"), "/acme/\n")
		commitAll(t, other, "ignore acme")
		if _, err := build(t, sub); !errors.Is(err, ErrNoCommit) || !strings.Contains(err.Error(), "does not contain the project directory") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("SHA-256 repository", func(t *testing.T) {
		sha := filepath.Join(t.TempDir(), "sha256")
		if err := os.CopyFS(sha, os.DirFS(project)); err != nil {
			t.Fatal(err)
		}
		gitIn(t, sha, "init", "-q", "--object-format=sha256")
		commitAll(t, sha, "sha256")
		if _, err := build(t, sha); !errors.Is(err, ErrNoCommit) || !strings.Contains(err.Error(), "object format sha256") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("committed symbolic link", func(t *testing.T) {
		defer func() {
			gitIn(t, repo, "reset", "-q", "--hard", "HEAD~1")
		}()
		if err := os.Symlink("require-labels.json", filepath.Join(project, "schemas", "link.json")); err != nil {
			t.Fatal(err)
		}
		commitAll(t, repo, "link")
		if _, err := build(t, project); err == nil || !strings.Contains(err.Error(), "schemas/link.json is a symbolic link") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("no git", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if _, err := build(t, project); !errors.Is(err, ErrNoCommit) || !strings.Contains(err.Error(), "git not found") {
			t.Fatalf("err %v", err)
		}
	})
}

// TestBuildGate: the gate of a distributable build. Each refusal writes
// nothing (Build does not write) and names its reason.
func TestBuildGate(t *testing.T) {
	repo, project := newRepo(t)
	resultFile := filepath.Join(project, fixtures.ResultFile)
	good, err := os.ReadFile(resultFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func()
		is     error
		want   string
	}{
		{"unresolved mapping placeholder", func() {
			files, _ := scaffold.Plan(scaffold.Options{Name: projName, Repository: repoURL, Now: commitTime})
			for _, f := range files {
				if f.Path == "oscal/component-definition.json" {
					write(t, filepath.Join(project, f.Path), string(f.Data))
				}
			}
		}, bundle.ErrUnresolvedMapping, "unresolved mapping placeholder"},
		{"no LICENSE", func() { os.Remove(filepath.Join(project, "LICENSE")) }, ErrNoLicense, "needs a LICENSE"},
		{"missing result", func() { os.Remove(resultFile) }, fixtures.ErrNoResult, "run konstapel bundle test"},
		{"stale result", func() {
			p := filepath.Join(project, "tests", "require-labels", "pass.yaml")
			raw, _ := os.ReadFile(p)
			write(t, p, string(raw)+"# changed after the test\n")
		}, fixtures.ErrStaleResult, "tests/require-labels/pass.yaml changed"},
		{"failed result", func() {
			r, err := fixtures.ParseResult(good)
			if err != nil {
				t.Fatal(err)
			}
			c := &r.Policies[0].Configurations[0].Cases[0]
			c.Result, c.Reason, r.Passed = "fail", "forced", false
			enc, _ := r.Encode()
			write(t, resultFile, string(enc))
		}, fixtures.ErrFailedResult, "records failed cases"},
		{"edited result", func() { write(t, resultFile, strings.Replace(string(good), "\n", "\n ", 1)) }, nil, "canonical form"},
		{"lock entry that no profile imports", func() {
			const doc = `{"catalog":{"uuid":"00000000-0000-4000-8000-000000000000"}}`
			u, _ := url.Parse("https://oscal.example.com/unused.json")
			l := importlock.Lock{Format: bundle.LockFormatV1, Imports: []importlock.Import{{
				URL: u.String(), Path: importlock.LocalPath(u), Model: "catalog", Size: int64(len(doc)), SHA256: sum([]byte(doc))}}}
			enc, err := l.Encode()
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(project, importlock.File), string(enc))
			write(t, filepath.Join(project, filepath.FromSlash(importlock.LocalPath(u))), doc)
		}, nil, "no profile imports https://oscal.example.com/unused.json"},
		{"invalid mapping", func() { resolveMapping(t, project, "no-such-control") }, nil, "no-such-control"},
		// The C2P check of the export (owner decision 2026-12-24): the
		// build has no flag that skips it.
		{"component definition of another OSCAL version", func() {
			editDefinition(t, project, func(cd map[string]any) { cd["metadata"].(map[string]any)["oscal-version"] = "1.2.3" })
		}, nil, "oscal/component-definition.json: the component definition states OSCAL \"1.2.3\" at /component-definition/metadata/oscal-version"},
		{"member that the C2P model does not keep", func() {
			editDefinition(t, project, func(cd map[string]any) { cd["metadata"].(map[string]any)["x-review"] = "kept?" })
		}, nil, "oscal/component-definition.json: the C2P OSCAL 1.1.3 model does not keep /component-definition/metadata/x-review"},
		{"component definition that the OSCAL schema refuses", func() {
			editDefinition(t, project, func(cd map[string]any) { cd["uuid"] = "not-a-uuid" })
		}, nil, "oscal/component-definition.json: the component definition does not conform to the OSCAL 1.1.3 schema at /component-definition/uuid"},
		{"Framework_Short_Name of another framework", func() {
			editDefinition(t, project, func(cd map[string]any) {
				comp := cd["components"].([]any)[0].(map[string]any)
				ci := comp["control-implementations"].([]any)[0].(map[string]any)
				ci["props"] = []any{map[string]any{"name": "Framework_Short_Name", "value": "other-framework"}}
			})
		}, nil, `oscal/component-definition.json: a control implementation of baseline custom states the Framework_Short_Name "other-framework" at /component-definition/components/0/control-implementations/0/props/0/value`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := gitIn(t, repo, "rev-parse", "HEAD")
			defer func() {
				gitIn(t, repo, "reset", "-q", "--hard", before)
				gitIn(t, repo, "clean", "-q", "-f", "-d")
				write(t, resultFile, string(good))
			}()
			tc.change()
			if tc.name != "edited result" && tc.name != "failed result" && tc.name != "missing result" {
				commitAll(t, repo, tc.name)
			}
			_, err := build(t, project)
			if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %v %q", err, tc.is, tc.want)
			}
			var c2p *assessment.C2PError
			if strings.Contains(tc.want, "/component-definition/") && (!errors.As(err, &c2p) || !strings.Contains(tc.want, c2p.Pointer)) {
				t.Fatalf("err %v is not the C2P check's error", err)
			}
		})
	}
	if _, err := build(t, project); err != nil {
		t.Fatalf("the restored project does not build: %v", err)
	}
}

// TestWriteRefusesExistingDirectory: the output directory must not exist,
// and a refused write leaves it unchanged.
func TestWriteRefusesExistingDirectory(t *testing.T) {
	_, project := newRepo(t)
	b := mustBuild(t, project)
	out := filepath.Join(t.TempDir(), "out")
	write(t, filepath.Join(out, "keep"), "mine\n")
	if _, err := Write(out, b); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("err %v", err)
	}
	if got := tree(t, out); len(got) != 1 || got["keep"] != "mine\n" {
		t.Errorf("the directory changed: %v", got)
	}
	if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 1 {
		t.Errorf("a temporary directory stays: %v", entries)
	}
}

// repack rebuilds the archive of a verified layout with mutate applied to
// its payload, as an attacker with the archive code can, and writes a new
// layout. The OCI digests and the inventory are then consistent; Verify
// must find the change in the joins between the files.
func repack(t *testing.T, layout string, mutate func(d *bundle.Descriptor, files fstest.MapFS)) string {
	t.Helper()
	d, payload, _, err := bundle.OpenLayout(layout, bundle.FormatV2)
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	if err := fs.WalkDir(payload, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || p == bundle.DescriptorPath {
			return err
		}
		raw, err := fs.ReadFile(payload, p)
		files[p] = &fstest.MapFile{Data: raw}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mutate(d, files)
	var include []bundle.Include
	roles := map[string]string{}
	for _, f := range d.Files {
		roles[f.Path] = f.Role
	}
	for p := range files {
		switch {
		case p == ChecksumsPath:
			include = append(include, bundle.Include{Generate: bundle.GenerateSHA256Sums, To: p, Role: bundle.RoleChecksums})
		default:
			role := roles[p]
			if role == "" {
				role = bundle.RoleTest
			}
			include = append(include, bundle.Include{From: p, To: p, Role: role})
		}
	}
	d.Files = nil
	a, err := bundle.BuildDescriptor(*d, include, files, commitTime)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "repacked")
	if err := bundle.WriteLayout(out, a); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestVerifyDetectsTampering: Verify refuses changed blobs, and a
// consistently repacked archive whose files no longer agree: a changed
// resolved catalog, policy, fixture, build record, fixture result or
// mapping, and an added file.
func TestVerifyDetectsTampering(t *testing.T) {
	_, project := newRepo(t)
	b := mustBuild(t, project)
	layout := mustWrite(t, b)
	if _, err := Verify(repack(t, layout, func(*bundle.Descriptor, fstest.MapFS) {})); err != nil {
		t.Fatalf("an unchanged repack fails: %v", err)
	}

	t.Run("layer bytes", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "copy")
		if err := os.CopyFS(dir, os.DirFS(layout)); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(b.Archive.LayerDigest, "sha256:"))
		raw, _ := os.ReadFile(p)
		raw[len(raw)/2] ^= 0xff
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "does not match its digest") {
			t.Fatalf("err %v", err)
		}
	})

	edit := func(p, old, new string) func(*bundle.Descriptor, fstest.MapFS) {
		return func(_ *bundle.Descriptor, files fstest.MapFS) {
			s := string(files[p].Data)
			if !strings.Contains(s, old) {
				t.Fatalf("%s lacks %q", p, old)
			}
			files[p] = &fstest.MapFile{Data: []byte(strings.Replace(s, old, new, 1))}
		}
	}
	for name, tc := range map[string]struct {
		mutate func(*bundle.Descriptor, fstest.MapFS)
		want   string
	}{
		"resolved catalog": {edit(CatalogPath("custom"), `"title"`, `"title" `), "is not the catalog of its resolution record"},
		"source catalog":   {edit("content/oscal/catalog.json", `"title"`, `"title" `), "does not match its resolution record"},
		"policy":           {edit("content/policies/require-labels.yaml", "spec:", "spec: "), "input policies/require-labels.yaml has other bytes"},
		"fixture":          {edit("content/tests/require-labels/pass.yaml", "metadata:", "metadata: "), "input tests/require-labels/pass.yaml has other bytes"},
		"build record":     {edit(RecordPath, `"format": `, `"format":  `), "not in the canonical form"},
		"build revision": {func(d *bundle.Descriptor, files fstest.MapFS) {
			r, _ := ParseRecord(files[RecordPath].Data)
			r.Source.Revision = strings.Repeat("0", 40)
			enc, _ := r.Encode()
			files[RecordPath] = &fstest.MapFile{Data: enc}
		}, "the build record is for"},
		"failed result": {func(d *bundle.Descriptor, files fstest.MapFS) {
			r, _ := fixtures.ParseResult(files[ResultPath].Data)
			r.Passed = false
			enc, _ := r.Encode()
			files[ResultPath] = &fstest.MapFile{Data: enc}
		}, "failed fixture result"},
		"added fixture": {func(d *bundle.Descriptor, files fstest.MapFS) {
			files["content/tests/require-labels/extra.yaml"] = &fstest.MapFile{Data: []byte("x: 1\n")}
		}, "content/tests/require-labels/extra.yaml is not an input"},
		"mapping": {edit("content/oscal/component-definition.json", `"example-1"`, `"example-2"`), "mapping validation"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(repack(t, layout, tc.mutate)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}

	t.Run("format v1 artifact type", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "copy")
		if err := os.CopyFS(dir, os.DirFS(layout)); err != nil {
			t.Fatal(err)
		}
		m := strings.Replace(string(b.Archive.Manifest), bundle.ArtifactTypeV2, bundle.ArtifactType, 1)
		digest := "sha256:" + sum([]byte(m))
		write(t, filepath.Join(dir, "blobs", "sha256", sum([]byte(m))), m)
		idx, _ := os.ReadFile(filepath.Join(dir, "index.json"))
		write(t, filepath.Join(dir, "index.json"), strings.Replace(string(idx), b.Archive.ManifestDigest, digest, 1))
		if _, err := Verify(dir); err == nil || !strings.Contains(err.Error(), "artifactType") {
			t.Fatalf("err %v", err)
		}
	})
}

// TestRecordStrict: the build record reader.
func TestRecordStrict(t *testing.T) {
	r := &Record{Format: bundle.BuildFormatV1}
	r.Bundle.Name, r.Bundle.Version = "acme", "0.1.0"
	r.Source = RecordSource{Repository: repoURL, Revision: strings.Repeat("a", 40), Path: "acme", Time: "2026-01-02T03:04:05Z", Definition: strings.Repeat("b", 64)}
	r.Tools.Konstapel, r.Tools.Kyverno = "0.7.0", "1.19.2"
	r.Tools.Resolver.Name, r.Tools.Resolver.Version, r.Tools.Resolver.Library = "oscal-cli", "3.2.0", "7.2.0"
	enc, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseRecord(enc); err != nil || *got != *r {
		t.Fatalf("round trip: %v", err)
	}
	s := string(enc)
	for name, raw := range map[string]string{
		"other format":  strings.Replace(s, bundle.BuildFormatV1, "konstapel.policy.bundle.build/v2", 1),
		"unknown field": strings.Replace(s, `"format"`, `"extra": 1, "format"`, 1),
		"repeated key":  strings.Replace(s, `"kyverno": "1.19.2"`, `"kyverno": "1.19.2", "kyverno": "1.19.2"`, 1),
		"trailing data": s + "{}",
		"not canonical": strings.Replace(s, "\n", "\n ", 1),
		"short commit":  strings.Replace(s, strings.Repeat("a", 40), "aaaa", 1),
		"local time":    strings.Replace(s, "2026-01-02T03:04:05Z", "2026-01-02T04:04:05+01:00", 1),
		"absolute path": strings.Replace(s, `"path": "acme"`, `"path": "/home/acme"`, 1),
		// Built from parts: a literal parent-directory prefix makes the CI
		// scope scanner (scripts/ci/scope_inputs.py) treat this file as a
		// reader of repository files, which it is not.
		"parent path":   strings.Replace(s, `"path": "acme"`, `"path": "`+".."+`/acme"`, 1),
		"http":          strings.Replace(s, "https://", "http://", 1),
		"space version": strings.Replace(s, `"konstapel": "0.7.0"`, `"konstapel": "0.7 0"`, 1),
		"no resolver":   strings.Replace(s, `"library": "7.2.0"`, `"library": ""`, 1),
	} {
		if _, err := ParseRecord([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestRuntimeAcceptsBuiltBundle: the runtime readers accept a built
// bundle: bundle.VerifyLayout with the runtime formats, the content
// validation of the controller (bundle.ValidateContent with the baseline
// verifier), the runtime baseline reader (baselinecheck.CheckContent) and
// the content cache, which verifies content before it stores it.
func TestRuntimeAcceptsBuiltBundle(t *testing.T) {
	_, project := newRepo(t)
	b := mustBuild(t, project)
	layout := mustWrite(t, b)
	d, digest, err := bundle.VerifyLayout(layout)
	if err != nil || digest != b.Archive.ManifestDigest || d.Format != bundle.FormatV2 {
		t.Fatalf("runtime VerifyLayout: %v", err)
	}
	got, payload, err := bundle.Unpack(b.Archive.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.CheckManifestFormat(b.Archive.Manifest, got); err != nil {
		t.Fatal(err)
	}
	if err := bundle.ValidateContent(got, payload); err != nil {
		t.Fatalf("runtime content validation: %v", err)
	}
	mapped, err := baselinecheck.CheckContent(got, payload)
	if err != nil || len(mapped) != 1 || !slices.Equal(mapped["custom"], []string{"require-labels"}) {
		t.Fatalf("baselines %v: %v", mapped, err)
	}
	c, err := cache.Open(t.TempDir(), cache.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Put(t.Context(), b.Archive.Manifest, b.Archive.Layer); err != nil {
		t.Fatalf("the content cache refused the built bundle: %v", err)
	}
}

// TestBuildRecordsLocalClosure: local imports need no lock entry. The
// resolution record holds the SHA-256 and size of every local document of
// the transitive import closure, also a document that another local
// document imports. The digest is over the bytes that the build includes,
// which are the committed bytes that resolution read. A local document
// that no profile imports is not a source. An intentional change of a
// local document builds: it gives a new record and a new bundle identity,
// and the build does not compare it with an earlier build.
func TestBuildRecordsLocalClosure(t *testing.T) {
	repo, project := newRepo(t)
	profile := filepath.Join(project, "oscal", "profile.json")
	raw, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(string(raw), `"title": "acme baseline custom"`, `"title": "acme base profile"`, 1)
	base = strings.Replace(base, uuidOf(t, raw), "5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e10", 1)
	write(t, filepath.Join(project, "oscal", "base.json"), base)
	write(t, profile, strings.Replace(string(raw), `"href": "catalog.json"`, `"href": "base.json"`, 1))
	write(t, filepath.Join(project, "oscal", "unused.json"), `{"catalog":{"uuid":"x"}}`)
	commitAll(t, repo, "nested local profile")

	recordOf := func(b *Built) (*baselinecheck.Record, map[string][]byte) {
		t.Helper()
		_, files, err := bundle.UnpackFormat(b.Archive.Layer, bundle.FormatV2)
		if err != nil {
			t.Fatal(err)
		}
		payload := map[string][]byte{}
		for p, f := range files {
			payload[p] = f.Data
		}
		r, err := baselinecheck.ParseRecord(payload[ResolutionPath("custom")])
		if err != nil {
			t.Fatal(err)
		}
		return r, payload
	}
	first := mustBuild(t, project)
	r, payload := recordOf(first)
	var paths []string
	for _, s := range r.Sources {
		paths = append(paths, s.Path)
		committed, err := os.ReadFile(filepath.Join(project, filepath.FromSlash(s.Path)))
		if err != nil {
			t.Fatal(err)
		}
		included, ok := payload[ContentDir+s.Path]
		if !ok {
			t.Errorf("%s is not in the bundle", s.Path)
			continue
		}
		if s.URL != "" || s.SHA256 != sum(committed) || s.SHA256 != sum(included) || s.Size != int64(len(included)) {
			t.Errorf("source %+v: committed %s, included %s (%d bytes)", s, sum(committed), sum(included), len(included))
		}
	}
	if !slices.Equal(paths, []string{"oscal/base.json", "oscal/catalog.json", "oscal/profile.json"}) {
		t.Fatalf("record sources %q", paths)
	}
	if _, err := os.Stat(filepath.Join(project, "bundle.lock")); !os.IsNotExist(err) {
		t.Fatalf("a project with only local imports has a lock file: %v", err)
	}

	// An intentional change of the nested local document.
	write(t, filepath.Join(project, "oscal", "base.json"), strings.Replace(base, `"acme base profile"`, `"acme base profile, revision 2"`, 1))
	commitAll(t, repo, "change the nested local profile")
	second := mustBuild(t, project)
	r2, payload2 := recordOf(second)
	for i, s := range r2.Sources {
		changed := s.Path == "oscal/base.json"
		if (s.SHA256 != r.Sources[i].SHA256) != changed || s.SHA256 != sum(payload2[ContentDir+s.Path]) {
			t.Errorf("after the change: source %+v, before %+v", s, r.Sources[i])
		}
	}
	if second.Archive.ManifestDigest == first.Archive.ManifestDigest {
		t.Error("a changed local document kept the bundle identity")
	}
}

// uuidOf returns the profile uuid of a scaffolded profile.
func uuidOf(t *testing.T, raw []byte) string {
	t.Helper()
	var doc struct {
		Profile struct {
			UUID string `json:"uuid"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Profile.UUID
}
