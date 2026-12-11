package installed_test

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/reporttest"
)

// Readers before writers (add-trivy-vulnerability-assessment design
// Decision 5, task 3.6): this release reads provider record version 3,
// the in-tree reporting-only provider's record, and writes none. The
// production registry installs no in-tree reporting-only provider and no
// in-tree reporting implementation, so production has nothing to write a
// version 3 record for and validates none (it refuses the test-only
// provider's packages, internal/s3store). No production code constructs a
// version 3 record: the shared in-tree run (task 3.9) adds the writer,
// gated on an installed in-tree reporting-only provider.
func TestProductionWritesNoInTreeRecord(t *testing.T) {
	r := installed.Registry()
	for _, c := range r.Contracts() {
		if only, err := r.ReportingOnly(c); err != nil || only {
			t.Errorf("%s is an installed reporting-only provider (%v)", c, err)
		}
		if impl, err := r.Reporting(c); impl != nil || !errors.Is(err, provider.ErrNoReporting) {
			t.Errorf("%s has an in-tree reporting implementation (%v)", c, err)
		}
	}
	if impl, err := r.Reporting(reporttest.Contract); impl != nil || err == nil {
		t.Errorf("the test-only provider's implementation is installed (%v)", err)
	}

	// Outside the reader files, no non-test code names the version 3
	// record type or version, so nothing builds or writes one. The readers
	// are the record and storage validation (3.6, 3.7) and offline replay's
	// dispatch (3.8), which the plugin's conversion shares.
	readers := []string{
		filepath.Join("internal", "provider", "external", "intree.go"),
		filepath.Join("internal", "provider", "external", "record.go"),
		filepath.Join("internal", "s3store", "publisher.go"),
		filepath.Join("internal", "provider", "c2p", "replay.go"),
	}
	testOnly := []string{filepath.Join("internal", "provider", "reporttest"), filepath.Join("internal", "provider", "conformance")}
	root := repoRoot(t)
	named := map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			if d.IsDir() && (slices.Contains(testOnly, rel) || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				var name string
				switch x := n.(type) {
				case *ast.SelectorExpr:
					name = x.Sel.Name
				case *ast.Ident:
					name = x.Name
				}
				if name == "InTreeRecord" || name == "RecordVersionInTree" {
					named[rel] = true
					if !slices.Contains(readers, rel) {
						t.Errorf("%s names %s outside the version 3 readers: a production writer needs an installed in-tree reporting-only provider first (task 3.9)", rel, name)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The scan is real: it finds the readers.
	for _, want := range readers {
		if !named[want] {
			t.Errorf("%s does not name the version 3 record; the scan is not working", want)
		}
	}
}
