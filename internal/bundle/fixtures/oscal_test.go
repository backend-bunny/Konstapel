package fixtures

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
)

// remoteCatalog is the remote import that lockRemoteCatalog locks.
const remoteCatalog = "https://oscal.example.com/catalogs/remote.json"

// lockRemoteCatalog adds a locked remote import to the profile of the
// scaffold project: the profile imports remoteCatalog, bundle.lock pins
// it, and oscal/imports/ has its copy. It returns the path of the copy.
func lockRemoteCatalog(t *testing.T, dir string) string {
	t.Helper()
	u, err := importlock.CheckURL(remoteCatalog)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := importlock.LocalPath(u)
	doc := `{"catalog": {"uuid": "6b0c1f3e-1d2a-4f6b-9c3d-2e4f5a6b7c8d", "metadata": {"title": "Remote controls", "last-modified": "2026-12-21T00:00:00Z", "version": "1.0.0", "oscal-version": "1.1.3"}, "controls": [{"id": "remote-1", "title": "Remote control"}]}}` + "\n"
	write(t, dir, copyPath, doc)
	l := importlock.Lock{Format: bundle.LockFormatV1, Imports: []importlock.Import{{
		URL: remoteCatalog, Path: copyPath, Model: "catalog", Size: int64(len(doc)), SHA256: hexSum([]byte(doc))}}}
	enc, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, importlock.File, string(enc))
	edit(t, dir, "oscal/profile.json", `"href": "catalog.json"`, `"href": "`+remoteCatalog+`",
        "include-all": {}
      },
      {
        "href": "catalog.json"`)
	return copyPath
}

// TestResultIndependentOfOSCAL: no OSCAL document is an input of a
// fixture result, and no OSCAL document affects one (owner decision
// 2026-12-25). An edit of each document of the import closure (the local
// catalog, the profile and a locked copy), of bundle.lock and of the
// mapping component definition leaves the plan unchanged: the inputs, the
// policies, the selected cases with their expected results, the effective
// parameters, the rendered policies and the invalid-parameter refusals. A
// recorded result stays current. With the Kyverno CLI, a new run gives the
// same result bytes, so the outcomes do not depend on the documents either.
// Validation and the build examine the documents (the tests of package
// projectbuild); a passed fixture result does not test them.
func TestResultIndependentOfOSCAL(t *testing.T) {
	ctx := context.Background()
	dir := newProject(t)
	copyPath := lockRemoteCatalog(t, dir)
	before, err := Prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := newResult(before, KyvernoVersion, nil).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteResult(dir, passedResult(t, before)); err != nil {
		t.Fatal(err)
	}
	for _, in := range before.Inputs {
		if strings.HasPrefix(in.Path, "oscal/") || in.Path == importlock.File {
			t.Errorf("%s is an input of the fixture result", in.Path)
		}
	}
	// The outcomes need the pinned Kyverno CLI. Without it, the test
	// checks the binding and the plan only.
	var ran []byte
	if _, err := (Kyverno{}).Check(ctx); err == nil {
		r, err := Run(ctx, before, Kyverno{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Passed {
			t.Fatal("the scaffold fixtures did not pass")
		}
		if ran, err = r.Encode(); err != nil {
			t.Fatal(err)
		}
	} else if os.Getenv("KONSTAPEL_REQUIRE_KYVERNO") != "" {
		t.Fatalf("the Kyverno CLI is required (KONSTAPEL_REQUIRE_KYVERNO is set): %v", err)
	} else {
		t.Logf("no supported Kyverno CLI, the outcomes are not compared: %v", err)
	}

	// The edits accumulate: after the last one, every document differs.
	for _, e := range []struct{ name, path, old, new string }{
		{"local catalog", "oscal/catalog.json", `"id": "example-1"`, `"id": "example-2"`},
		{"profile", "oscal/profile.json", `"title": "acme baseline custom"`, `"title": "acme baseline custom, revision 2"`},
		// A refreshed or edited locked copy, with and without the lock
		// entry that pins its new bytes.
		{"locked copy", copyPath, `"remote-1"`, `"remote-2"`},
		{"import lock", importlock.File, `"model": "catalog"`, `"model": "profile"`},
		{"mapping control", "oscal/component-definition.json", `"control-id": "replace-with-a-control-id"`, `"control-id": "example-2"`},
		{"mapping rule", "oscal/component-definition.json", `"value": "require-labels"`, `"value": "another-check"`},
	} {
		t.Run(e.name, func(t *testing.T) {
			edit(t, dir, e.path, e.old, e.new)
			after, err := Prepare(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(after.Inputs, before.Inputs) || !reflect.DeepEqual(after.Policies, before.Policies) {
				t.Fatalf("the edit of %s changed the fixture plan", e.path)
			}
			got, err := newResult(after, KyvernoVersion, nil).Encode()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(binding) {
				t.Fatalf("the edit of %s changed the result binding", e.path)
			}
			if _, err := CheckResult(ctx, dir); err != nil {
				t.Fatalf("the edit of %s made the result stale: %v", e.path, err)
			}
			if ran == nil {
				return
			}
			r, err := Run(ctx, after, Kyverno{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			enc, err := r.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if string(enc) != string(ran) {
				t.Fatalf("the edit of %s changed the outcomes:\n%s\nbefore:\n%s", e.path, enc, ran)
			}
		})
	}

	// bundle test loads the project first (bundle.LoadProject). A profile
	// or a mapping that does not load stops it before a fixture runs, but
	// only the load uses the document: its content does not reach the plan.
	t.Run("profile that does not load", func(t *testing.T) {
		write(t, dir, "oscal/profile.json", `{"catalog": {}}`)
		if _, err := Prepare(dir); err == nil || !strings.Contains(err.Error(), "profile") {
			t.Fatalf("Prepare: %v", err)
		}
	})
}
