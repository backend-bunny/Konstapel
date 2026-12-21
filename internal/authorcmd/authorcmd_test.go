package authorcmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const repo = "https://git.example.com/acme/policies"

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Bundle(context.Background(), usercmd.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Version: "9.9.9"}, args)
	return code, out.String(), errOut.String()
}

func TestBundleUsage(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		code     int
		out, err string
	}{
		{nil, 1, "", "Usage: konstapel bundle <command>"},
		{[]string{"-h"}, 0, "init      create a bundle project", ""},
		{[]string{"help"}, 0, "Usage: konstapel bundle <command>", ""},
		{[]string{"profile"}, 1, "", `konstapel bundle: unknown command "profile"`},
		{[]string{"init", "-h"}, 0, "-repository", ""},
		{[]string{"init", "--bogus"}, 1, "", "flag provided but not defined: -bogus"},
		{[]string{"init", "--repository", repo}, 1, "", "name exactly one project directory"},
		{[]string{"init", "--repository", repo, "a", "b"}, 1, "", "name exactly one project directory"},
		{[]string{"init", "proj"}, 1, "", "--repository is required"},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.err) || (tc.out == "" && out != "") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.args, code, out, errOut)
		}
	}
}

// TestInit: init creates a project in a relative directory of the working
// directory, names it after the directory, lists the files and the
// unresolved mapping, and refuses to run again over the same files.
func TestInit(t *testing.T) {
	t.Chdir(t.TempDir())
	code, out, errOut := run("init", "--repository", repo, "acme-labels")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	for _, want := range []string{
		"Created bundle project acme-labels 0.1.0 in acme-labels:",
		"  bundle.yaml\n",
		"  oscal/component-definition.json\n",
		"To do before a distributable build: unresolved mapping placeholder: 1",
		"oscal/component-definition.json#/component-definition/components/0/control-implementations/0/implemented-requirements/0 (baseline custom)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	raw, err := os.ReadFile(filepath.Join("acme-labels", "bundle.yaml"))
	if err != nil || !strings.Contains(string(raw), "name: acme-labels\n") {
		t.Fatalf("bundle.yaml: %v %s", err, raw)
	}
	code, out, errOut = run("init", "--repository", repo, "acme-labels")
	if code != 1 || out != "" || !strings.Contains(errOut, "init does not replace a file, and it wrote nothing") {
		t.Errorf("second init: exit %d stdout %q stderr %q", code, out, errOut)
	}
	if after, _ := os.ReadFile(filepath.Join("acme-labels", "bundle.yaml")); !bytes.Equal(after, raw) {
		t.Error("bundle.yaml changed")
	}
}

// TestInitWithExistingDocuments: supplied documents are copied, and a
// supplied document of the wrong kind fails before a file is written.
func TestInitWithExistingDocuments(t *testing.T) {
	ref, err := filepath.Abs("../bundle/oscalresolve/testdata/reference")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	code, out, errOut := run("init", "--repository", repo, "--name", "org", "--baseline", "org",
		"--profile", filepath.Join(ref, "profile-base.json"), "--catalog", filepath.Join(ref, "catalog-a.json"), "proj")
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	for _, want := range []string{"  oscal/catalog-a.json (copy of a supplied document)\n", "  oscal/profile-base.json (copy of a supplied document)\n", "Created bundle project org 0.1.0 in proj:"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	src, _ := os.ReadFile(filepath.Join(ref, "profile-base.json"))
	if got, _ := os.ReadFile("proj/oscal/profile-base.json"); !bytes.Equal(got, src) {
		t.Error("the supplied profile changed")
	}

	code, _, errOut = run("init", "--repository", repo, "--profile", filepath.Join(ref, "catalog-a.json"), "other")
	if code != 1 || !strings.Contains(errOut, "is not an OSCAL profile document") {
		t.Errorf("wrong model: exit %d stderr %q", code, errOut)
	}
	code, _, errOut = run("init", "--repository", repo, "--catalog", "absent.json", "other")
	if code != 1 || !strings.Contains(errOut, "--catalog: open absent.json") {
		t.Errorf("missing file: exit %d stderr %q", code, errOut)
	}
	if _, err := os.Stat("other"); !os.IsNotExist(err) {
		t.Errorf("a failed init created the directory: %v", err)
	}
	code, _, errOut = run("init", "--repository", repo, "Not A Label")
	if code != 1 || !strings.Contains(errOut, `name "Not A Label" must be a DNS label`) {
		t.Errorf("directory name: exit %d stderr %q", code, errOut)
	}
}
