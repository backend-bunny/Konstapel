package buildrecord_test

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/buildrecord"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest/projecttest"
)

func TestPaths(t *testing.T) {
	for p, want := range map[string][2]bool{
		// path: ValidPath, PortablePath
		"policies/acme-labels":        {true, true},
		"a_b/c.d-e/F9":                {true, true},
		"bundle.yaml":                 {true, true},
		"":                            {false, false},
		".":                           {false, false},
		"..":                          {false, false},
		"../x":                        {false, false},
		"a/../b":                      {false, false},
		"a/./b":                       {false, false},
		"/a":                          {false, false},
		"a/":                          {false, false},
		"a//b":                        {false, false},
		"a b":                         {true, false},
		`a\b`:                         {true, false},
		"a#b":                         {true, false},
		"a%2fb":                       {true, false},
		"\u00e4":                      {true, false},
		"policies/acme labels/x.yaml": {true, false},
	} {
		if got := [2]bool{buildrecord.ValidPath(p), buildrecord.PortablePath(p)}; got != want {
			t.Errorf("%q: ValidPath, PortablePath = %v, want %v", p, got, want)
		}
	}
}

func TestDefinitionPathAndTools(t *testing.T) {
	r := &buildrecord.Record{}
	r.Source.Path = "."
	if got := r.DefinitionPath(); got != "bundle.yaml" {
		t.Errorf("top: %s", got)
	}
	r.Source.Path = "policies/acme"
	if got := r.DefinitionPath(); got != "policies/acme/bundle.yaml" {
		t.Errorf("subdirectory: %s", got)
	}
	r.Tools.Konstapel, r.Tools.Kyverno = "0.7.0", "1.19.2"
	r.Tools.Resolver.Name, r.Tools.Resolver.Version, r.Tools.Resolver.Library = "oscal-cli", "3.2.0", "7.2.0"
	want := []string{"pkg:generic/konstapel@0.7.0", "pkg:github/kyverno/kyverno@1.19.2", "pkg:generic/oscal-cli@3.2.0?library=7.2.0"}
	if got := r.ToolURIs(); !slices.Equal(got, want) {
		t.Errorf("tools %v", got)
	}
}

func project(t *testing.T, o projecttest.ProjectOptions) (*bundle.Descriptor, fs.FS) {
	t.Helper()
	a, err := projecttest.Project(o)
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	return d, payload
}

func TestCheckProjectBuild(t *testing.T) {
	d, payload := project(t, projecttest.ProjectOptions{})
	if !buildrecord.IsProjectBuild(d) {
		t.Fatal("a project build is not recognized")
	}
	rec, res, err := buildrecord.Check(d, payload)
	if err != nil {
		t.Fatal(err)
	}
	if rec.DefinitionPath() != projecttest.ProjectPath+"/bundle.yaml" {
		t.Errorf("definition path %s", rec.DefinitionPath())
	}
	var want []string
	for _, p := range []string{bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy} {
		for _, f := range []string{"fail.yaml", "pass.yaml", "tests.yaml"} {
			want = append(want, "content/tests/"+p+"/"+f)
		}
	}
	want = append([]string{buildrecord.ResultPath}, want...)
	if got := res.TestFiles(); !slices.Equal(got, want) {
		t.Errorf("test files\n got %v\nwant %v", got, want)
	}

	// The official layout has no build record.
	a, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	if buildrecord.IsProjectBuild(a.Descriptor) {
		t.Error("the official layout is a project build")
	}
	// The build record with another role does not select the project rules.
	a, err = projecttest.Project(projecttest.ProjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other := *a.Descriptor
	other.Files = slices.Clone(other.Files)
	for i := range other.Files {
		if other.Files[i].Path == buildrecord.RecordPath {
			other.Files[i].Role = bundle.RoleLicense
		}
	}
	if buildrecord.IsProjectBuild(&other) {
		t.Error("a build record with another role selects the project rules")
	}
}

// Check refuses records that do not match the payload: a source commit, a
// bundle.yaml digest or a test input that is not the built one, a failed
// result and a result that does not name bundle.yaml.
func TestCheckRefusesMismatch(t *testing.T) {
	type mutate = func(files map[string][]byte, rec *buildrecord.Record, res *buildrecord.Result)
	for name, tc := range map[string]struct {
		fn   mutate
		want string
	}{
		"record of another commit": {func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Source.Revision = strings.Repeat("b", 40)
		}, "the build record is for"},
		"record of another repository": {func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Source.Repository = "https://git.example.com/acme/fork"
		}, "the build record is for"},
		"bundle.yaml digest": {func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Source.Definition = strings.Repeat("c", 64)
		}, "bundle.yaml has the SHA-256"},
		"no bundle.yaml input": {func(_ map[string][]byte, _ *buildrecord.Record, res *buildrecord.Result) {
			res.Inputs = slices.DeleteFunc(res.Inputs, func(in buildrecord.Input) bool { return in.Path == bundle.ProjectFile })
		}, "does not name bundle.yaml"},
		"test input with other bytes": {func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files["content/tests/"+bundletest.V2TeamPolicy+"/fail.yaml"] = []byte("other\n")
		}, "has other bytes"},
		"test file that did not run": {func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files["content/tests/"+bundletest.V2TeamPolicy+"/extra.yaml"] = []byte("extra\n")
		}, "is not an input"},
		"input path escape": {func(_ map[string][]byte, _ *buildrecord.Record, res *buildrecord.Result) {
			res.Inputs = append(res.Inputs, buildrecord.Input{Path: "tests/../policies/x.yaml", SHA256: strings.Repeat("d", 64)})
		}, "not a clean relative path"},
		"failed result": {func(_ map[string][]byte, _ *buildrecord.Record, res *buildrecord.Result) {
			res.Passed = false
			res.Policies[0].Configurations[0].Cases[1].Result = "pass"
		}, "failed fixture result"},
		"another Kyverno CLI": {func(_ map[string][]byte, rec *buildrecord.Record, _ *buildrecord.Result) {
			rec.Tools.Kyverno = "1.19.1"
		}, "Kyverno CLI"},
		// The profiles import catalog.json by a relative path: a local
		// import in the profile closure. The payload is consistent with its
		// inventory, but not with the resolution record that the build
		// wrote when it read the commit.
		"local import with other bytes": {func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files["content/oscal/custom/catalog.json"] = append(files["content/oscal/custom/catalog.json"], '\n')
		}, "source oscal/custom/catalog.json does not match its resolution record"},
		"profile with other bytes": {func(files map[string][]byte, _ *buildrecord.Record, _ *buildrecord.Result) {
			files["content/oscal/ccm/profile.json"] = append(files["content/oscal/ccm/profile.json"], '\n')
		}, "source oscal/ccm/profile.json does not match its resolution record"},
	} {
		t.Run(name, func(t *testing.T) {
			d, payload := project(t, projecttest.ProjectOptions{Mutate: tc.fn})
			_, _, err := buildrecord.Check(d, payload)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}
