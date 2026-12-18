package usercmd

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// install copies the repository content to PREFIX/share/konstapel/content and
// creates PREFIX/bin/exe, returning both paths.
func install(t *testing.T, prefix string) (exe, content string) {
	t.Helper()
	content = filepath.Join(prefix, "share", "konstapel", "content")
	if err := os.CopyFS(content, os.DirFS("../../content")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe = filepath.Join(prefix, "bin", "konstapel")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe, content
}

func at(path string) func() (string, error) { return func() (string, error) { return path, nil } }

func resolve(t *testing.T, flag string, explicit bool, exe func() (string, error)) string {
	t.Helper()
	got, err := resolveContentRoot(flag, explicit, exe)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestContentPackagedPrefix(t *testing.T) {
	exe, content := install(t, t.TempDir())
	if got := resolve(t, defaultContentRoot, false, at(exe)); got != content {
		t.Fatalf("got %q, want %q", got, content)
	}
	// A relocated prefix resolves to its own content, not to the old one.
	exe2, content2 := install(t, t.TempDir())
	if got := resolve(t, defaultContentRoot, false, at(exe2)); got != content2 || got == content {
		t.Fatalf("relocated prefix gave %q", got)
	}
}

func TestContentSymlinkedExecutable(t *testing.T) {
	exe, content := install(t, t.TempDir())
	onPath := t.TempDir()
	link := filepath.Join(onPath, "kubectl-konstapel")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	// A chain of links also resolves.
	link2 := filepath.Join(t.TempDir(), "kk")
	if err := os.Symlink(link, link2); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{link, link2} {
		if got := resolve(t, defaultContentRoot, false, at(l)); got != content {
			t.Fatalf("%s: got %q, want %q", l, got, content)
		}
	}
	// A symlinked prefix directory resolves to the real one.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Dir(filepath.Dir(exe)), alias); err != nil {
		t.Fatal(err)
	}
	got := resolve(t, defaultContentRoot, false, at(filepath.Join(alias, "bin", "konstapel")))
	want, _ := filepath.EvalSymlinks(content)
	gotReal, _ := filepath.EvalSymlinks(got)
	if gotReal != want {
		t.Fatalf("got %q, want %q", gotReal, want)
	}
}

func TestContentExplicitWins(t *testing.T) {
	exe, _ := install(t, t.TempDir())
	for _, v := range []string{"content", "/does/not/exist", defaultContentRoot, filepath.Join(t.TempDir(), "empty")} {
		if got := resolve(t, v, true, at(exe)); got != v {
			t.Fatalf("explicit %q gave %q", v, got)
		}
	}
	// An explicit value is not checked or replaced here, and the executable
	// is not even asked.
	boom := func() (string, error) { return "", errors.New("must not be called") }
	if got := resolve(t, "x", true, boom); got != "x" {
		t.Fatal(got)
	}
}

func TestContentFallbackWhenPackagedAbsent(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "bin", "konstapel")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	other, _ := install(t, t.TempDir())
	// A content directory in the working directory is never used.
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "content"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, defaultContentRoot, false, at(exe)); got != defaultContentRoot {
		t.Fatalf("got %q", got)
	}
	// Disabled discovery and an executable outside a bin directory use the image location.
	if got := resolve(t, defaultContentRoot, false, nil); got != defaultContentRoot {
		t.Fatalf("got %q", got)
	}
	moved := filepath.Join(t.TempDir(), "konstapel")
	if err := os.Rename(other, moved); err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, defaultContentRoot, false, at(moved)); got != defaultContentRoot {
		t.Fatalf("got %q", got)
	}
}

func TestContentNoFallbackAfterPackagedChosen(t *testing.T) {
	exe, content := install(t, t.TempDir())
	// Empty, file and dangling-link packaged locations are chosen and fail later.
	for name, setup := range map[string]func(){
		"empty":    func() { _ = os.RemoveAll(content); _ = os.MkdirAll(content, 0o755) },
		"file":     func() { _ = os.RemoveAll(content); _ = os.WriteFile(content, nil, 0o644) },
		"dangling": func() { _ = os.RemoveAll(content); _ = os.Symlink("/nonexistent/content", content) },
	} {
		setup()
		if got := resolve(t, defaultContentRoot, false, at(exe)); got != content {
			t.Fatalf("%s: got %q, want %q", name, got, content)
		}
	}
}

func TestContentExecutableErrors(t *testing.T) {
	for name, exe := range map[string]func() (string, error){
		"none":    func() (string, error) { return "", errors.New("no exe") },
		"missing": at(filepath.Join(t.TempDir(), "gone", "konstapel")),
	} {
		_, err := resolveContentRoot(defaultContentRoot, false, exe)
		if err == nil || !strings.Contains(err.Error(), "--content-root") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func vendoredRoot(t *testing.T, args []string, exe func() (string, error)) string {
	t.Helper()
	inv, _, err := parsePreview(append([]string{"-f", "x.yaml"}, args...), "0.0.0", exe)
	if err != nil {
		t.Fatal(err)
	}
	return inv.opts.Content.Vendored.Root
}

func TestPreviewContentRootSelection(t *testing.T) {
	exe, content := install(t, t.TempDir())
	if got := vendoredRoot(t, nil, at(exe)); got != content {
		t.Fatalf("packaged: %q", got)
	}
	if got := vendoredRoot(t, []string{"--content-root", "elsewhere"}, at(exe)); got != "elsewhere" {
		t.Fatalf("explicit: %q", got)
	}
	if got := vendoredRoot(t, []string{"--content-root", defaultContentRoot}, at(exe)); got != defaultContentRoot {
		t.Fatalf("explicit default: %q", got)
	}
	if got := vendoredRoot(t, nil, nil); got != defaultContentRoot {
		t.Fatalf("default: %q", got)
	}
	_, _, err := parsePreview([]string{"-f", "x.yaml", "--content-root", ""}, "0.0.0", at(exe))
	if err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("empty override: %v", err)
	}
	_, _, err = parsePreview([]string{"-f", "x.yaml"}, "0.0.0", at(filepath.Join(t.TempDir(), "no", "konstapel")))
	if err == nil {
		t.Fatal("unresolvable executable must fail")
	}
}

// serve asks the resolved vendored content for its bundle.
func serve(t *testing.T, root string) error {
	t.Helper()
	sums, err := os.ReadFile(filepath.Join("../../content", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	ref := v1alpha1.BundleReference{Name: VendoredBundle, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(sums))}
	lc := targeting.LocalContent{Root: root, Name: VendoredBundle, Policies: nil}
	_, err = lc.Content(context.Background(), ref)
	return err
}

func TestPackagedContentVerification(t *testing.T) {
	prefix := t.TempDir()
	exe, content := install(t, prefix)
	root := vendoredRoot(t, nil, at(exe))
	if err := serve(t, root); err != nil {
		t.Fatalf("relocated content must verify: %v", err)
	}

	// Corrupt content fails, and the root stays the packaged one.
	sums, _ := os.ReadFile(filepath.Join(content, "SHA256SUMS"))
	_, path, _ := strings.Cut(strings.SplitN(string(sums), "\n", 2)[0], "  ")
	if err := os.WriteFile(filepath.Join(prefix, "share", "konstapel", path), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := vendoredRoot(t, nil, at(exe)); got != content {
		t.Fatalf("corrupt content must not change the root: %q", got)
	}
	if err := serve(t, content); !errors.Is(err, targeting.ErrContentUnavailable) || !strings.Contains(err.Error(), "does not match SHA256SUMS") {
		t.Fatalf("corrupt: %v", err)
	}

	// Missing SHA256SUMS fails and names the file.
	if err := os.Remove(filepath.Join(content, "SHA256SUMS")); err != nil {
		t.Fatal(err)
	}
	if err := serve(t, content); !errors.Is(err, targeting.ErrContentUnavailable) || !strings.Contains(err.Error(), "SHA256SUMS") {
		t.Fatalf("missing: %v", err)
	}
}
