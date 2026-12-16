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
// Decision 5, tasks 3.6 and 3.9): this release reads provider record
// version 3, the in-tree reporting-only provider's record, and production
// writes none. The production registry registers no in-tree
// reporting-only provider and installs no in-tree reporting
// implementation, so production has nothing to write a version 3 record
// for. It validates only the version 3 packages of the Trivy package
// reader (task 3.14) and refuses the test-only provider's
// (internal/s3store). The only code
// that constructs a version 3 record outside its readers is the shared
// in-tree run (task 3.9, internal/controller assessment_intree.go), which
// runs only for a contract with an installed in-tree reporting
// implementation: production installs none, so it never runs there
// (internal/controller TestProductionRunsWriteNoInTreeRecord).
func TestProductionWritesNoInTreeRecord(t *testing.T) {
	r := installed.Registry()
	if got := r.ReportingContracts(); len(got) != 0 {
		t.Errorf("the production registry installs in-tree reporting implementations of %v", got)
	}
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

	// Outside the reader files and the gated writer, no non-test code
	// names the version 3 record type or version, so nothing else builds
	// or writes one. The readers are the record and storage validation
	// (3.6, 3.7) and offline replay's dispatch (3.8), which the plugin's
	// conversion shares. The writer is the shared in-tree run (3.9).
	readers := []string{
		filepath.Join("internal", "provider", "external", "intree.go"),
		filepath.Join("internal", "provider", "external", "record.go"),
		filepath.Join("internal", "s3store", "publisher.go"),
		filepath.Join("internal", "provider", "c2p", "replay.go"),
		filepath.Join("internal", "controller", "assessment_intree.go"),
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
						t.Errorf("%s names %s outside the version 3 readers and the gated in-tree run: a production writer needs an installed in-tree reporting-only provider first", rel, name)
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
	// The scan is real: it finds the readers and the writer.
	for _, want := range readers {
		if !named[want] {
			t.Errorf("%s does not name the version 3 record; the scan is not working", want)
		}
	}
}
