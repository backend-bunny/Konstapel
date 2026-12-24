package authorcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const buildUsage = `Usage: konstapel bundle build --out DIR [PROJECT]

Build the distributable bundle of the bundle project in PROJECT (default:
the current directory) as an OCI image layout in the new directory DIR.
The command uses no cluster and no network. It does not push or sign the
bundle.

The project must be in a Git work tree. The command reads the project
files from the commit at HEAD, not from the work tree, and records the
commit and its committer time as the source of the bundle. It refuses a
project with a file that differs from the commit: a changed, staged,
deleted or untracked file below PROJECT. Only test-result.json is not
examined in Git: the command reads it from PROJECT and checks its content.

The command also refuses the build when:
  - a mapping placeholder is not resolved, or the project has no LICENSE
  - test-result.json is missing, failed, or not for the committed inputs
    (run "konstapel bundle test" again)
  - bundle.lock does not agree with the local copies of the imports
  - the installed OSCAL resolver (oscal-cli ` + oscalresolve.SupportedVersion + `) cannot resolve
    the profile of a baseline offline, or a mapping is not valid

The command also writes provenance.json into DIR, next to the layout
files: the unsigned SLSA provenance predicate of the build. It names the
source repository and commit, the path and digest of bundle.yaml, the
content, the fixture files that the tests read and the tools of the
build. A push does not send it. After the push, attest it for the pushed
digest with "cosign attest --type slsaprovenance1".

The same commit, test result and tools give the same bytes, the same
manifest digest and the same provenance.json.

Exit status:
  0  the bundle was built and verified
  1  invalid flags, or no bundle was built

Flags:
`

func buildCmd(ctx context.Context, env usercmd.Env, args []string) int {
	fs := flag.NewFlagSet("konstapel bundle build", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("out", "", "new directory for the OCI image layout (required; must not exist)")
	usage := func(w io.Writer) {
		fmt.Fprint(w, buildUsage)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(env.Stdout)
			return 0
		}
		fmt.Fprintf(env.Stderr, "konstapel bundle build: %v\n\n", err)
		usage(env.Stderr)
		return 1
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(env.Stderr, "konstapel bundle build: name at most one project directory\n\n")
		usage(env.Stderr)
		return 1
	}
	if *out == "" {
		fmt.Fprintf(env.Stderr, "konstapel bundle build: --out is required: a new directory for the OCI image layout\n\n")
		usage(env.Stderr)
		return 1
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "konstapel bundle build: %s\nNo bundle was built.\n", strings.ReplaceAll(err.Error(), "\n", "\n  "))
		return 1
	}
	built, err := projectbuild.Build(ctx, projectbuild.Options{Dir: dir, Builder: env.Version})
	if err != nil {
		return fail(err)
	}
	v, err := projectbuild.Write(*out, built)
	if err != nil {
		return fail(err)
	}
	d, src := v.Descriptor, built.Source
	fmt.Fprintf(env.Stdout, "Built bundle %s %s from %s at commit %s (project path %s, commit time %s).\n",
		d.Name, d.Version, d.Source.Repository, src.Revision, src.Path, v.Record.Source.Time)
	for _, b := range d.Baselines {
		fmt.Fprintf(env.Stdout, "  baseline %s: %s\n", b.Name, b.Catalog)
	}
	fmt.Fprintf(env.Stdout, "  %d files, %d policies\n", len(d.Files), len(d.Policies))
	fmt.Fprintf(env.Stdout, "OCI image layout: %s\n", *out)
	fmt.Fprintf(env.Stdout, "Manifest digest: %s\n", v.ManifestDigest)
	fmt.Fprintf(env.Stdout, "Provenance predicate: %s\n", filepath.Join(*out, projectbuild.ProvenanceFile))
	fmt.Fprint(env.Stdout, "The bundle is not pushed and not signed. The provenance is not attested.\n")
	return 0
}
