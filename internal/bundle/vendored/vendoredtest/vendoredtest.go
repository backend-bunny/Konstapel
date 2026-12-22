// Package vendoredtest builds historical vendored content trees for tests.
//
// Saved captures and packages (for example
// testdata/assessments/kyverno-1.19.2-background/capture.json) were
// recorded against the vendored tree with digest HistoricalDigest, before
// the vendored content declared a named baseline
// (enable-independent-bundle-authoring 6.1). That tree is the repository's
// content/ directory with a SHA256SUMS that omits the lines of the named
// baseline's files: HistoricalRoot reconstructs it byte for byte, so tests
// keep exporting and verifying historical evidence exactly as before.
package vendoredtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
)

// HistoricalDigest is the digest of the vendored tree before it declared
// a named baseline, the digest that saved fixtures pin.
const HistoricalDigest = "sha256:39dcd9f643a36ab2302f1959c8fa5089e91c11977f427359aa315606354bba71"

// NamedFiles are the files whose SHA256SUMS lines the named baseline
// added: its resolved catalog, resolution record and mapping documents.
func NamedFiles() []string {
	return append([]string{vendored.CatalogPath, vendored.ResolutionPath}, vendored.MappingPaths...)
}

// HistoricalSums is the repository's content/SHA256SUMS without the lines
// of NamedFiles. It fails unless the result hashes to HistoricalDigest.
func HistoricalSums(repoRoot string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(vendored.SumsPath)))
	if err != nil {
		return nil, err
	}
	named := NamedFiles()
	var out bytes.Buffer
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		if line == "" {
			continue
		}
		_, p, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		if slices.Contains(named, p) {
			continue
		}
		out.WriteString(line)
	}
	h := sha256.Sum256(out.Bytes())
	if got := "sha256:" + hex.EncodeToString(h[:]); got != HistoricalDigest {
		return nil, fmt.Errorf("the historical vendored SHA256SUMS hashes to %s, not %s", got, HistoricalDigest)
	}
	return out.Bytes(), nil
}

// HistoricalRoot copies the repository's content/ directory to a temporary
// root with HistoricalSums as its SHA256SUMS and returns the root (the
// parent of content/).
func HistoricalRoot(t testing.TB, repoRoot string) string {
	t.Helper()
	sums, err := HistoricalSums(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.CopyFS(filepath.Join(root, "content"), os.DirFS(filepath.Join(repoRoot, "content"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(vendored.SumsPath)), sums, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}
