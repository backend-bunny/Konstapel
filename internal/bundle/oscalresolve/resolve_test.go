package oscalresolve

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the expected resolved catalogs")

const (
	referenceDir = "testdata/reference"
	expectedDir  = "testdata/expected"
	nistRoot     = "../../../content/upstream/nist"
	nistModerate = "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
)

// requireResolver returns a Resolver for the installed oscal-cli. The pinned
// Devbox environment provides it and sets KONSTAPEL_REQUIRE_OSCAL_RESOLVER,
// so a missing tool fails there. Without that variable the test stops
// without a result.
func requireResolver(t *testing.T) Resolver {
	t.Helper()
	if _, err := exec.LookPath(ToolName); err != nil {
		if os.Getenv("KONSTAPEL_REQUIRE_OSCAL_RESOLVER") != "" {
			t.Fatalf("%s is required (KONSTAPEL_REQUIRE_OSCAL_RESOLVER is set): %v", ToolName, err)
		}
		t.Skipf("%s is not installed; run the tests in the Devbox environment", ToolName)
	}
	return Resolver{}
}

// fakeTool writes an executable script and returns a Resolver for it.
func fakeTool(t *testing.T, body string) Resolver {
	t.Helper()
	path := filepath.Join(t.TempDir(), "oscal-cli")
	if err := os.WriteFile(path, []byte("#!/usr/bin/env bash\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return Resolver{Path: path}
}

const goodVersion = `printf '\033[1moscal-cli\033[22m \033[1m3.2.0\033[22m built at 2026-05-14 23:19 from branch f0fb6d8\n'
printf 'liboscal-java 7.2.0 built at 2026-05-14 17:38 from branch cbef7e7\n'
printf 'oscal  built at 2026-05-14 17:38 from branch 26df050\n'
`

func TestParseVersion(t *testing.T) {
	cases := []struct {
		name, out, want string
	}{
		{"supported", "oscal-cli 3.2.0 built at x\nliboscal-java 7.2.0 built at y\n", ""},
		{"colored", "\x1b[1moscal-cli\x1b[22m \x1b[1m3.2.0\x1b[22m built at x\x1b[0m\n\x1b[1mliboscal-java\x1b[22m \x1b[1m7.2.0\x1b[22m built at y\n", ""},
		{"older tool", "oscal-cli 3.1.0 built at x\nliboscal-java 7.1.0 built at y\n", "oscal-cli 3.1.0 is not supported: Konstapel requires exactly oscal-cli 3.2.0"},
		{"NIST 1.0.3", "oscal-cli 1.0.3 built at x\nliboscal-java v3.0.2 built at y\n", "oscal-cli 1.0.3 is not supported"},
		{"other library", "oscal-cli 3.2.0 built at x\nliboscal-java 7.2.1 built at y\n", "liboscal-java 7.2.1 is not supported"},
		{"no library", "oscal-cli 3.2.0 built at x\n", "does not name a liboscal-java version"},
		{"no version", "usage: oscal-cli <command>\n", "does not name an oscal-cli version"},
		{"twice", "oscal-cli 3.2.0 built at x\noscal-cli 3.2.0 built at x\n", "names oscal-cli twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseVersion([]byte(tc.out))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got != (Toolchain{Name: "oscal-cli", Version: "3.2.0", Library: "7.2.0"}) {
					t.Fatalf("toolchain %+v", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCheckRefusesMissingOrWrongTool(t *testing.T) {
	ctx := context.Background()
	t.Run("not in PATH", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, err := Resolver{}.Check(ctx)
		assertToolchainError(t, err, "oscal-cli not found", "install exactly oscal-cli 3.2.0",
			"dev.metaschema.oscal:oscal-cli-enhanced:3.2.0", "does not download")
	})
	t.Run("missing path", func(t *testing.T) {
		_, err := Resolver{Path: filepath.Join(t.TempDir(), "oscal-cli")}.Check(ctx)
		assertToolchainError(t, err, "not found", DocsReference)
	})
	t.Run("wrong version", func(t *testing.T) {
		r := fakeTool(t, "echo 'oscal-cli 3.1.0 built at x'; echo 'liboscal-java 7.1.0 built at y'\n")
		_, err := r.Check(ctx)
		assertToolchainError(t, err, "oscal-cli 3.1.0 is not supported", "exactly oscal-cli 3.2.0", "does not download")
	})
	t.Run("no Java runtime", func(t *testing.T) {
		r := fakeTool(t, "echo 'Error: JAVA_HOME is not defined correctly.' >&2; exit 1\n")
		_, err := r.Check(ctx)
		assertToolchainError(t, err, "--version failed", "JAVA_HOME is not defined correctly", "Java runtime")
	})
	t.Run("supported", func(t *testing.T) {
		r := fakeTool(t, goodVersion)
		tc, err := r.Check(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if tc.Version != SupportedVersion || tc.Library != SupportedLibraryVersion || tc.Path != r.Path {
			t.Fatalf("toolchain %+v", tc)
		}
	})
}

func assertToolchainError(t *testing.T, err error, want ...string) {
	t.Helper()
	if !errors.Is(err, ErrToolchain) {
		t.Fatalf("error %v is not ErrToolchain", err)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("error %q does not contain %q", err, w)
		}
	}
}

// writeClosure writes the named documents below a new directory.
func writeClosure(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func profileJSON(imports, extra string) string {
	return `{"profile":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e99","metadata":{"title":"t","last-modified":"2026-01-01T00:00:00Z","version":"1","oscal-version":"1.1.3"},"imports":` +
		imports + extra + `}}`
}

const tinyCatalog = `{"catalog":{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e98","metadata":{"title":"c","last-modified":"2026-01-01T00:00:00Z","version":"1","oscal-version":"1.1.3"},"controls":[{"id":"c-1","title":"C 1"}]}}`

// TestClosureRefusalsDoNotRunTheResolver checks the references and constructs
// that the adapter refuses before the resolver starts.
func TestClosureRefusalsDoNotRunTheResolver(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	t.Setenv("FAKE_RESOLVER_MARKER", marker)
	r := fakeTool(t, `if [ "$1" = --version ]; then
`+goodVersion+`exit 0; fi
echo ran > "$FAKE_RESOLVER_MARKER"; exit 3
`)
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(tinyCatalog), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		files   map[string]string
		profile string
		links   map[string]string
		symlink string
		want    string
	}{
		{name: "remote import", want: "Konstapel does not download imports",
			files: map[string]string{"p.json": profileJSON(`[{"href":"https://example.invalid/c.json","include-all":{}}]`, "")}},
		{name: "remote rlink", want: "no rlink has a local copy",
			files: map[string]string{"p.json": profileJSON(`[{"href":"#5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97","include-all":{}}]`,
				`,"back-matter":{"resources":[{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97","rlinks":[{"href":"https://example.invalid/c.json"},{"href":"c.xml"}]}]}`)}},
		{name: "embedded resource", want: "embedded content is not supported",
			files: map[string]string{"p.json": profileJSON(`[{"href":"#5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97","include-all":{}}]`,
				`,"back-matter":{"resources":[{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97","base64":{"value":"e30="}}]}`)}},
		{name: "unknown back-matter", want: "no back-matter resource has this uuid",
			files: map[string]string{"p.json": profileJSON(`[{"href":"#5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e96","include-all":{}}]`, "")}},
		{name: "path escape", want: "outside the closure root",
			files: map[string]string{"p.json": profileJSON(`[{"href":"../c.json","include-all":{}}]`, "")}},
		{name: "symlink escape", want: "is not in the closure", symlink: "c.json",
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.json","include-all":{}}]`, "")}},
		{name: "missing document", want: "is not in the closure",
			files: map[string]string{"p.json": profileJSON(`[{"href":"missing.json","include-all":{}}]`, "")}},
		{name: "not JSON", want: "only OSCAL JSON is supported",
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.xml","include-all":{}}]`, ""), "c.xml": "<catalog/>"}},
		{name: "cycle", want: "import cycle: p.json -> sub/q.json -> p.json",
			files: map[string]string{
				"p.json":     profileJSON(`[{"href":"sub/q.json","include-all":{}}]`, ""),
				"sub/q.json": profileJSON(`[{"href":"../p.json","include-all":{}}]`, ""),
			}},
		{name: "merge custom", want: "merge custom is not supported",
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.json","include-all":{}}]`, `,"merge":{"custom":{}}`), "c.json": tinyCatalog}},
		{name: "merge combine", want: "merge combine is not supported",
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.json","include-all":{}}]`, `,"merge":{"combine":{"method":"use-first"},"as-is":true}`), "c.json": tinyCatalog}},
		{name: "duplicate key", want: `duplicate JSON key "href"`,
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.json","href":"d.json","include-all":{}}]`, ""), "c.json": tinyCatalog}},
		{name: "entry is a catalog", profile: "c.json", want: "is a catalog, not a profile",
			files: map[string]string{"c.json": tinyCatalog}},
		{name: "no imports", want: "at least one import",
			files: map[string]string{"p.json": profileJSON(`[]`, "")}},
		{name: "import of another model", want: `unexpected top-level member "component-definition"`,
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.json","include-all":{}}]`, ""), "c.json": `{"component-definition":{}}`}},
		{name: "escaping link", want: "outside the closure root",
			links: map[string]string{"https://example.invalid/c.json": "../c.json"},
			files: map[string]string{"p.json": profileJSON(`[{"href":"https://example.invalid/c.json","include-all":{}}]`, "")}},
		{name: "relative link key", want: "is not an absolute reference",
			links: map[string]string{"c.json": "c.json"},
			files: map[string]string{"p.json": profileJSON(`[{"href":"c.json","include-all":{}}]`, ""), "c.json": tinyCatalog}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeClosure(t, tc.files)
			if tc.symlink != "" {
				if err := os.Symlink(outside, filepath.Join(root, tc.symlink)); err != nil {
					t.Fatal(err)
				}
			}
			profile := tc.profile
			if profile == "" {
				profile = "p.json"
			}
			_, err := r.Resolve(context.Background(), Request{Root: root, Profile: profile, Links: tc.links})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the resolver ran for a refused closure")
			}
		})
	}
}

// TestSentinelDetectsAConnection uses a fake resolver that connects to its
// configured HTTP proxy and then writes a valid catalog.
func TestSentinelDetectsAConnection(t *testing.T) {
	r := fakeTool(t, `if [ "$1" = --version ]; then
`+goodVersion+`exit 0; fi
port=$(printf '%s\n' $JAVA_OPTS | sed -n 's/^-Dhttps.proxyPort=//p')
exec 3<>"/dev/tcp/127.0.0.1/$port" || exit 9
exec 3>&-
out=${@: -1}
echo '{"catalog":{"metadata":{"last-modified":"x"}}}' > "$out"
`)
	root := writeClosure(t, map[string]string{
		"p.json": profileJSON(`[{"href":"c.json","include-all":{}}]`, ""),
		"c.json": tinyCatalog,
	})
	_, err := r.Resolve(context.Background(), Request{Root: root, Profile: "p.json"})
	if !errors.Is(err, ErrNetwork) || !strings.Contains(err.Error(), "1 connection attempts") {
		t.Fatalf("error %v, want ErrNetwork with one connection", err)
	}
}

// TestRealResolverUsesOnlyTheSentinel runs the installed Java resolver on a
// staged profile with a remote import, without the closure check, and
// requires that the connection reaches the sentinel and fails resolution.
func TestRealResolverUsesOnlyTheSentinel(t *testing.T) {
	r := requireResolver(t)
	tc, err := r.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, href := range []string{"http://oscal.example.invalid/c.json", "https://oscal.example.invalid/c.json"} {
		t.Run(href, func(t *testing.T) {
			src := writeClosure(t, map[string]string{"p.json": profileJSON(`[{"href":"`+href+`","include-all":{}}]`, "")})
			s, err := startSentinel()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			_, err = r.run(context.Background(), tc.Path, src, "p.json", filepath.Join(t.TempDir(), "out.json"), s)
			if !errors.Is(err, ErrNetwork) {
				t.Fatalf("error %v, want ErrNetwork", err)
			}
		})
	}
}

type catalogView struct {
	Catalog struct {
		UUID     string `json:"uuid"`
		Metadata struct {
			LastModified string `json:"last-modified"`
			Links        []struct {
				Href string `json:"href"`
				Rel  string `json:"rel"`
			} `json:"links"`
		} `json:"metadata"`
		Groups   []groupView   `json:"groups"`
		Controls []controlView `json:"controls"`
	} `json:"catalog"`
}

type groupView struct {
	ID       string        `json:"id"`
	Controls []controlView `json:"controls"`
}

type controlView struct {
	ID     string `json:"id"`
	Params []struct {
		ID     string   `json:"id"`
		Values []string `json:"values"`
	} `json:"params"`
	Props []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"props"`
	Parts    []partView    `json:"parts"`
	Controls []controlView `json:"controls"`
}

type partView struct {
	ID    string     `json:"id"`
	Parts []partView `json:"parts"`
}

func (v catalogView) controlIDs() []string {
	var ids []string
	var walk func([]controlView)
	walk = func(cs []controlView) {
		for _, c := range cs {
			ids = append(ids, c.ID)
			walk(c.Controls)
		}
	}
	for _, g := range v.Catalog.Groups {
		walk(g.Controls)
	}
	walk(v.Catalog.Controls)
	return ids
}

func (v catalogView) control(id string) controlView {
	var found controlView
	var walk func([]controlView)
	walk = func(cs []controlView) {
		for _, c := range cs {
			if c.ID == id {
				found = c
			}
			walk(c.Controls)
		}
	}
	for _, g := range v.Catalog.Groups {
		walk(g.Controls)
	}
	walk(v.Catalog.Controls)
	return found
}

func partIDs(parts []partView) []string {
	var ids []string
	for _, p := range parts {
		ids = append(ids, p.ID)
		ids = append(ids, partIDs(p.Parts)...)
	}
	return ids
}

func parseCatalog(t *testing.T, data []byte) catalogView {
	t.Helper()
	var v catalogView
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func compareExpected(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join(expectedDir, name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if string(got) != string(want) {
		t.Fatalf("resolved catalog differs from %s (run with -update after a reviewed change)", path)
	}
}

// TestResolveReferenceFixtures resolves the committed reference profiles and
// compares each catalog with its reviewed expected output.
func TestResolveReferenceFixtures(t *testing.T) {
	r := requireResolver(t)
	ctx := context.Background()

	t.Run("organization baseline", func(t *testing.T) {
		res, err := r.Resolve(ctx, Request{Root: referenceDir, Profile: "profile-org.json"})
		if err != nil {
			t.Fatal(err)
		}
		compareExpected(t, "profile-org.json", res.Catalog)
		v := parseCatalog(t, res.Catalog)
		// Imports: a profile through back-matter, and two catalogs.
		// Selection: with-ids, include-all, matching and exclusions.
		if got, want := v.controlIDs(), []string{"org-1", "org-1.1", "org-2", "iam-01"}; !slices.Equal(got, want) {
			t.Fatalf("controls %v, want %v", got, want)
		}
		// Merge as-is keeps the source groups.
		if len(v.Catalog.Groups) != 2 || v.Catalog.Groups[0].ID != "org" || v.Catalog.Groups[1].ID != "iam" {
			t.Fatalf("groups %+v", v.Catalog.Groups)
		}
		// Tailoring: set-parameters and alters (removes and adds).
		org1 := v.control("org-1")
		if len(org1.Params) != 1 || !slices.Equal(org1.Params[0].Values, []string{"app.kubernetes.io/name", "owner"}) {
			t.Fatalf("org-1 params %+v", org1.Params)
		}
		if got := partIDs(org1.Parts); !slices.Equal(got, []string{"org-1_smt", "org-1_smt.a", "org-1_smt.b", "org-1_smt.c"}) {
			t.Fatalf("org-1 parts %v", got)
		}
		if org2 := v.control("org-2"); len(org2.Params) != 1 || !slices.Equal(org2.Params[0].Values, []string{"quarterly"}) {
			t.Fatalf("org-2 params %+v", org2.Params)
		}
		if iam := v.control("iam-01"); len(iam.Props) != 1 || iam.Props[0].Name != "label" || iam.Props[0].Value != "IAM-01" {
			t.Fatalf("iam-01 props %+v", iam.Props)
		}
		// Deterministic metadata.
		if v.Catalog.Metadata.LastModified != "2026-03-01T00:00:00Z" {
			t.Fatalf("last-modified %q", v.Catalog.Metadata.LastModified)
		}
		if len(v.Catalog.Metadata.Links) != 1 || v.Catalog.Metadata.Links[0].Href != "profile-org.json" {
			t.Fatalf("links %+v", v.Catalog.Metadata.Links)
		}
		var paths []string
		for _, d := range res.Documents {
			paths = append(paths, d.Path+":"+d.Model)
			raw, err := os.ReadFile(filepath.Join(referenceDir, d.Path))
			if err != nil {
				t.Fatal(err)
			}
			if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != d.SHA256 {
				t.Fatalf("%s digest %s is not the source digest", d.Path, d.SHA256)
			}
		}
		want := []string{"catalog-a.json:catalog", "catalog-b.json:catalog", "profile-base.json:profile", "profile-org.json:profile"}
		if !slices.Equal(paths, want) {
			t.Fatalf("documents %v, want %v", paths, want)
		}
		if res.Toolchain.Version != SupportedVersion || res.Toolchain.Library != SupportedLibraryVersion {
			t.Fatalf("toolchain %+v", res.Toolchain)
		}
	})

	t.Run("flat merge", func(t *testing.T) {
		res, err := r.Resolve(ctx, Request{Root: referenceDir, Profile: "profile-flat.json"})
		if err != nil {
			t.Fatal(err)
		}
		compareExpected(t, "profile-flat.json", res.Catalog)
		v := parseCatalog(t, res.Catalog)
		if len(v.Catalog.Groups) != 0 {
			t.Fatalf("flat merge kept groups %+v", v.Catalog.Groups)
		}
		if got, want := v.controlIDs(), []string{"org-1", "org-1.1", "org-3"}; !slices.Equal(got, want) {
			t.Fatalf("controls %v, want %v", got, want)
		}
		if p := v.control("org-1").Params; len(p) != 1 || !slices.Equal(p[0].Values, []string{"team"}) {
			t.Fatalf("org-1 params %+v", p)
		}
	})

	t.Run("locked remote import", func(t *testing.T) {
		res, err := r.Resolve(ctx, Request{
			Root:    referenceDir,
			Profile: "profile-remote.json",
			Links:   map[string]string{"https://oscal.example.invalid/catalogs/catalog-b.json": "catalog-b.json"},
		})
		if err != nil {
			t.Fatal(err)
		}
		compareExpected(t, "profile-remote.json", res.Catalog)
		if got := parseCatalog(t, res.Catalog).controlIDs(); !slices.Equal(got, []string{"ivs-01"}) {
			t.Fatalf("controls %v", got)
		}
	})
}

// copyDir copies the regular files of src into a new directory below a
// different temporary path.
func copyDir(t *testing.T, src, below string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), below)
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func TestResolveIsDeterministicAndPathIndependent(t *testing.T) {
	r := requireResolver(t)
	ctx := context.Background()
	first, err := r.Resolve(ctx, Request{Root: copyDir(t, referenceDir, "a"), Profile: "profile-org.json"})
	if err != nil {
		t.Fatal(err)
	}
	other := copyDir(t, referenceDir, "deeper/b c")
	for i := 0; i < 2; i++ {
		again, err := r.Resolve(ctx, Request{Root: other, Profile: "profile-org.json"})
		if err != nil {
			t.Fatal(err)
		}
		if string(again.Catalog) != string(first.Catalog) {
			t.Fatalf("run %d in another directory gave different bytes", i+1)
		}
	}
}

// TestResolveRefusesResultsOutsideTheContract checks results that the
// resolver accepts but that are not a valid baseline.
func TestResolveRefusesResultsOutsideTheContract(t *testing.T) {
	r := requireResolver(t)
	catalogA, err := os.ReadFile(filepath.Join(referenceDir, "catalog-a.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{name: "unknown selected control", want: `selects control "org-99", which its source does not provide`,
			files: map[string]string{"p.json": profileJSON(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-1","org-99"]}]}]`, "")}},
		{name: "unknown control in an imported profile", want: `q.json: import 1 "catalog-a.json" selects control "org-98"`,
			files: map[string]string{
				"p.json": profileJSON(`[{"href":"q.json","include-all":{}}]`, ""),
				"q.json": profileJSON(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-98"]}]}]`, ""),
			}},
		// The resolver fails on this input itself; the adapter check covers
		// outputs that it writes (TestCheckOutput).
		{name: "conflicting control identifiers", want: "Duplicate control found with identifier org-1",
			files: map[string]string{
				"p.json":         profileJSON(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-1"]}]},{"href":"catalog-c.json","include-controls":[{"with-ids":["org-1"]}]}]`, ""),
				"catalog-c.json": strings.Replace(strings.Replace(string(catalogA), "4e01", "4e03", 1), "Workload Labels", "Other Labels", 1),
			}},
		{name: "missing parameter", want: "The parameter 'nope_prm' does not exist",
			files: map[string]string{"p.json": profileJSON(`[{"href":"catalog-a.json","include-all":{}}]`, `,"modify":{"set-parameters":[{"param-id":"nope_prm","values":["x"]}]}`)}},
		{name: "alter of an unselected control", want: "Unable to apply the alter targeting control 'org-3'",
			files: map[string]string{"p.json": profileJSON(`[{"href":"catalog-a.json","include-controls":[{"with-ids":["org-1"]}]}]`, `,"modify":{"alters":[{"control-id":"org-3","adds":[{"props":[{"name":"label","value":"x"}]}]}]}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.files["catalog-a.json"] = string(catalogA)
			root := writeClosure(t, tc.files)
			_, err := r.Resolve(context.Background(), Request{Root: root, Profile: "p.json"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

// TestCheckOutput checks the output rules without the resolver: duplicate
// identifiers, unknown selected controls, exclusions and local paths.
func TestCheckOutput(t *testing.T) {
	profile := &document{path: "p.json", imports: []selection{{
		href: "c.json", include: []string{"c-1", "c-2", "c-3"}, exclude: []string{"c-2"}, match: []string{"c-3*"},
	}}}
	ok := `{"catalog":{"metadata":{},"groups":[{"id":"g","controls":[{"id":"c-1","parts":[{"id":"c-1_smt"}]}]}]}}`
	if _, err := checkOutput([]byte(ok), profile, "/work/dir"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct{ out, want string }{
		"duplicate control": {`{"catalog":{"groups":[{"id":"a","controls":[{"id":"c-1"}]},{"id":"b","controls":[{"id":"c-1"}]}]}}`,
			`identifier "c-1" appears more than once (control and control)`},
		"control and part": {`{"catalog":{"controls":[{"id":"c-1","parts":[{"id":"c-1"}]}]}}`,
			`identifier "c-1" appears more than once (control and part)`},
		"unknown selection":     {`{"catalog":{"controls":[{"id":"c-9"}]}}`, `selects control "c-1"`},
		"part is not a control": {`{"catalog":{"controls":[{"id":"c-0","parts":[{"id":"c-1"}]}]}}`, `selects control "c-1"`},
		"local path":            {`{"catalog":{"controls":[{"id":"c-1","links":[{"href":"file:/work/dir/src/c.json#c-2"}]}]}}`, "local working path"},
		"not a catalog":         {`{"profile":{}}`, "not a catalog"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := checkOutput([]byte(tc.out), profile, "/work/dir")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestNormalizeIsContentAddressed(t *testing.T) {
	profile := &document{path: "p.json", body: map[string]any{"metadata": map[string]any{"last-modified": "2026-01-01T00:00:00Z"}}}
	resolved := func(uuid, modified, title string) map[string]any {
		return map[string]any{"uuid": uuid, "metadata": map[string]any{"last-modified": modified, "title": title,
			"links": []any{map[string]any{"rel": "source-profile", "href": "p.json"}}}}
	}
	a, err := normalize(resolved("11111111-1111-4111-8111-111111111111", "2026-12-21T00:00:01Z", "t"), profile)
	if err != nil {
		t.Fatal(err)
	}
	b, err := normalize(resolved("22222222-2222-4222-8222-222222222222", "2027-01-01T00:00:00Z", "t"), profile)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("normalized catalogs differ:\n%s\n%s", a, b)
	}
	if !strings.Contains(string(a), `"last-modified": "2026-01-01T00:00:00Z"`) {
		t.Fatalf("last-modified is not the profile value: %s", a)
	}
	c, err := normalize(resolved("11111111-1111-4111-8111-111111111111", "2026-12-21T00:00:01Z", "other"), profile)
	if err != nil {
		t.Fatal(err)
	}
	if parseCatalog(t, c).Catalog.UUID == parseCatalog(t, a).Catalog.UUID {
		t.Fatal("different content has the same uuid")
	}
	if _, err := normalize(map[string]any{"metadata": map[string]any{"links": []any{map[string]any{"rel": "source-profile", "href": "/tmp/p.json"}}}}, profile); err == nil {
		t.Fatal("a source-profile link outside the closure was accepted")
	}
}

// TestResolveNISTModerate resolves the pinned NIST SP 800-53 Rev. 5 Moderate
// profile. Its first rlink names an XML catalog that is not vendored, so the
// adapter selects the local JSON rlink.
func TestResolveNISTModerate(t *testing.T) {
	r := requireResolver(t)
	ctx := context.Background()
	res, err := r.Resolve(ctx, Request{Root: nistRoot, Profile: nistModerate})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(nistRoot, nistModerate))
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		Profile struct {
			Imports []struct {
				Include []struct {
					WithIDs []string `json:"with-ids"`
				} `json:"include-controls"`
			} `json:"imports"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(profile.Profile.Imports[0].Include[0].WithIDs)
	got := parseCatalog(t, res.Catalog).controlIDs()
	slices.Sort(want)
	slices.Sort(got)
	if len(want) != 287 || !slices.Equal(got, want) {
		t.Fatalf("resolved %d controls, the profile selects %d", len(got), len(want))
	}
	sum := sha256.Sum256(res.Catalog)
	compareExpected(t, "nist-moderate.sha256", []byte(hex.EncodeToString(sum[:])+"\n"))

	again, err := r.Resolve(ctx, Request{Root: nistRoot, Profile: nistModerate})
	if err != nil {
		t.Fatal(err)
	}
	if string(again.Catalog) != string(res.Catalog) {
		t.Fatal("a second resolution gave different bytes")
	}
}

// TestDevboxPinsTheSupportedVersion keeps the repository flake that Devbox
// installs equal to the version that the adapter accepts.
func TestDevboxPinsTheSupportedVersion(t *testing.T) {
	flake, err := os.ReadFile("../../../nix/oscal-cli/flake.nix")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(flake), "version = \""+SupportedVersion+"\";") {
		t.Fatalf("nix/oscal-cli/flake.nix does not pin oscal-cli %s", SupportedVersion)
	}
	devbox, err := os.ReadFile("../../../devbox.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Packages []string          `json:"packages"`
		Env      map[string]string `json:"env"`
	}
	if err := json.Unmarshal(devbox, &cfg); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cfg.Packages, "path:./nix/oscal-cli#oscal-cli") || cfg.Env["KONSTAPEL_REQUIRE_OSCAL_RESOLVER"] == "" {
		t.Fatal("devbox.json must install nix/oscal-cli and require it in tests")
	}
}

// TestSmokeAndDocsPinTheSupportedArchive: the native smoke check installs
// the supported OSCAL CLI archive, and its SHA-256 is the one of
// docs/policy-bundles.md and of the hash in nix/oscal-cli/flake.nix
// (task 5.4).
func TestSmokeAndDocsPinTheSupportedArchive(t *testing.T) {
	read := func(p string) string {
		raw, err := os.ReadFile("../../../" + p)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	script, docs, flake := read("scripts/native-smoke.sh"), read("docs/policy-bundles.md"), read("nix/oscal-cli/flake.nix")
	if !strings.Contains(script, "\noscal_cli_version="+SupportedVersion+"\n") {
		t.Errorf("scripts/native-smoke.sh does not install oscal-cli %s", SupportedVersion)
	}
	_, rest, ok := strings.Cut(script, "\noscal_cli_sha256=")
	sum, _, _ := strings.Cut(rest, "\n")
	if !ok || len(sum) != 64 {
		t.Fatalf("scripts/native-smoke.sh has no oscal_cli_sha256: %q", sum)
	}
	if !strings.Contains(docs, "| Archive SHA-256 | `"+sum+"` |") || !strings.Contains(docs, "echo '"+sum+"  oscal-cli-enhanced-"+SupportedVersion+"-oscal-cli.zip'") {
		t.Errorf("docs/policy-bundles.md does not give the archive SHA-256 %s", sum)
	}
	_, rest, ok = strings.Cut(flake, `hash = "sha256-`)
	sri, _, _ := strings.Cut(rest, `"`)
	raw, err := base64.StdEncoding.DecodeString(sri)
	if !ok || err != nil || hex.EncodeToString(raw) != sum {
		t.Errorf("nix/oscal-cli/flake.nix hash sha256-%s is not %s", sri, sum)
	}
}

// TestLoadClosureLockSeams checks the seams of the import lock (package
// importlock): references in a locked copy are relative to its source URL,
// pinned digests are checked, a local copy belongs to one link, and a Fetch
// failure stops a back-matter import.
func TestLoadClosureLockSeams(t *testing.T) {
	const base = "https://oscal.example/content/main/json/"
	root := writeClosure(t, map[string]string{
		"p.json": profileJSON(`[{"href":"`+base+`profile.json","include-all":{}}]`, ""),
		// The locked profile names its catalog relative to its own URL.
		"imports/profile.json": profileJSON(`[{"href":"../json/catalog.json","include-all":{}}]`, ""),
		"imports/catalog.json": tinyCatalog,
		"json/catalog.json":    `{"catalog":{}}`, // a local file with the relative name is not used
	})
	links := map[string]string{base + "profile.json": "imports/profile.json", base + "catalog.json": "imports/catalog.json"}
	cl, err := LoadClosure(Request{Root: root, Profile: "p.json", Links: links})
	if err != nil {
		t.Fatal(err)
	}
	if len(cl.Documents) != 3 || cl.Documents[0].Path != "imports/catalog.json" || len(cl.Links) != 2 {
		t.Fatalf("closure %+v", cl)
	}
	sum := cl.Documents[0].SHA256
	if cl.Documents[0].Size != int64(len(tinyCatalog)) {
		t.Fatalf("size %d", cl.Documents[0].Size)
	}

	_, err = LoadClosure(Request{Root: root, Profile: "p.json", Links: links, Digests: map[string]string{"imports/catalog.json": strings.Repeat("0", 64)}})
	if err == nil || !strings.Contains(err.Error(), "the import lock pins") {
		t.Fatalf("digest mismatch: %v", err)
	}
	if _, err := LoadClosure(Request{Root: root, Profile: "p.json", Links: links, Digests: map[string]string{"imports/catalog.json": sum}}); err != nil {
		t.Fatal(err)
	}
	shared := map[string]string{base + "profile.json": "imports/profile.json", base + "catalog.json": "imports/profile.json"}
	if _, err := LoadClosure(Request{Root: root, Profile: "p.json", Links: shared}); err == nil || !strings.Contains(err.Error(), "have the same local copy") {
		t.Fatalf("shared copy: %v", err)
	}

	// CollectClosure offers only JSON rlinks and stops at a Fetch error.
	bm := writeClosure(t, map[string]string{"p.json": profileJSON(`[{"href":"#5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97","include-all":{}}]`,
		`,"back-matter":{"resources":[{"uuid":"5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97","rlinks":[`+
			`{"href":"https://oscal.example/c.xml","media-type":"application/oscal.catalog+xml"},`+
			`{"href":"https://oscal.example/c.yaml"},`+
			`{"href":"https://oscal.example/c.json","media-type":"application/oscal.catalog+json"},`+
			`{"href":"https://oscal.example/d.json"}]}]}`)})
	var asked []string
	cl, err = CollectClosure(Request{Root: bm, Profile: "p.json"}, func(ref string) (string, []byte, error) {
		asked = append(asked, ref)
		return "imports/c.json", []byte(tinyCatalog), nil
	})
	if err != nil || !slices.Equal(asked, []string{"https://oscal.example/c.json"}) || cl.Links["https://oscal.example/c.json"] != "imports/c.json" {
		t.Fatalf("asked %v, closure %+v, %v", asked, cl, err)
	}
	asked = nil
	_, err = CollectClosure(Request{Root: bm, Profile: "p.json"}, func(ref string) (string, []byte, error) {
		asked = append(asked, ref)
		return "", nil, errors.New("HTTP 500")
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || len(asked) != 1 {
		t.Fatalf("asked %v, %v", asked, err)
	}
}
