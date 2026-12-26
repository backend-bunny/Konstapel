// Package authorcmd holds the bundle authoring commands of the standalone
// native CLI: "konstapel bundle ..." (enable-independent-bundle-authoring).
//
// Only cmd/konstapel links this package. The kubectl plugin
// (cmd/kubectl-konstapel) and the runtime image (cmd/konstapel-service) do
// not expose or contain the authoring commands; tests of both entry points
// check their dependency closures and their command trees.
//
// The commands work in an independent project directory. They read no
// Konstapel source file, start no service and use no cluster.
package authorcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
	"github.com/backend-bunny/Konstapel/internal/bundle/scaffold"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// Command is the name of the authoring command of the root tree.
const Command = "bundle"

// Short is its one-line description in the root help.
const Short = "create and maintain a policy bundle project (standalone only)"

const bundleUsage = `Usage: konstapel bundle <command> [flags]

Create and maintain a policy bundle project in a directory of your own
repository. These commands are only in the standalone konstapel program.

Commands:
  init      create a bundle project with example content
  lock      download the remote OSCAL imports and write bundle.lock
  validate  validate the project and its fixtures (no Kyverno run)
  test      render the checks and test them with the Kyverno CLI
  build     build the bundle from the clean Git commit as an OCI layout
  push      push a built bundle to a registry (no signature)
  profile   generate a ComplianceProfile proposal for a built bundle

Run "konstapel bundle <command> -h" for the flags of a command.
`

const initUsage = `Usage: konstapel bundle init --repository URL [flags] DIR

Create a bundle project in DIR. DIR can exist. Init does not replace a file:
when one of its files exists, it writes nothing and names the file.

The project holds bundle.yaml, an example single-validation policy and its
parameter schema, example test inputs and OSCAL documents. Supply your own
OSCAL documents with --catalog, --profile and --component-definition. Init
copies them unchanged into oscal/ and generates only the missing documents.

A generated component definition maps the example check to no control. Its
mapping is an unresolved placeholder. Supply the control, the statements and
the rationale, then remove the placeholder. A distributable build refuses a
project with an unresolved placeholder.

Exit status:
  0  the project was created
  1  invalid flags, or the project was not created

Flags:
`

const lockUsage = `Usage: konstapel bundle lock [--refresh] [DIR]

Lock the remote OSCAL imports of the bundle project in DIR (default: the
current directory). The command reads the profile of each baseline and the
documents that it imports. It downloads each https import that bundle.lock
does not contain, writes an unchanged copy in oscal/imports/ and records
the URL and the SHA-256 in bundle.lock. Validation, tests and builds then
use only the local copies.

Without --refresh, a locked import keeps its pin: the command downloads it
only to restore a missing copy, and the bytes must have the locked SHA-256.
With --refresh, the command downloads every remote import again and locks
the new bytes. The report shows the old and the new SHA-256 of each change.
Examine the changes, then commit bundle.lock and oscal/imports/ together.

The command sends no credentials to a source. It supports only public https
sources. A source that needs authorization fails, and the command refuses a
URL with user information or a query. It does not remove a query. To use a
document from an authenticated source or from a URL with a query, download
it with your own tools, put it in oscal/ and import it with a relative path.

The command uses the proxy of HTTPS_PROXY or https_proxy, except for the
hosts in NO_PROXY or no_proxy. A user and password in the proxy URL go only
to the proxy. The proxy does not change the rules for import URLs. If the
proxy value is not a valid proxy URL, the command stops before it connects.
It does not connect without the proxy in that case.

On an error before the writes, the command writes nothing.

Exit status:
  0  the lock is up to date, or the project needs no lock
  1  invalid flags, or the lock was not updated

Flags:
`

// localImportAdvice is the route for a document from an authenticated
// source or from a URL with a query: the author downloads it and imports
// the local file.
const localImportAdvice = `To use a document from an authenticated source or from a URL with a query:
  1. Download the document with your own tools.
  2. Put the file in the oscal/ directory of the project, not in oscal/imports/.
  3. Import the file with a relative path, for example "href": "catalog.json".
Its relative imports must also be local files or public https URLs.
The build records the SHA-256 of the local file, as of each imported document.
`

// existingLockAdvice follows a refused URL in an existing bundle.lock, for
// example from an earlier build.
const existingLockAdvice = `bundle.lock contains a refused URL. Change the import in the profile. Then remove
the entry from bundle.lock and its copy from oscal/imports/, and run the command again.
If the URL contained a credential, revoke or rotate the credential. Removal from the
current files is not sufficient: the history of the repository keeps the credential.
`

// printURLAdvice prints the local-import route after an error that names
// a refused import URL or a refused download. The advice never repeats the
// URL.
func printURLAdvice(env usercmd.Env, err error) {
	switch {
	case errors.Is(err, importlock.ErrURLCredential):
		fmt.Fprint(env.Stderr, "An import URL contains user information. The command refuses credentials in URLs.\n"+localImportAdvice)
	case errors.Is(err, importlock.ErrURLQuery):
		fmt.Fprint(env.Stderr, "An import URL contains a query. The command refuses queries in import URLs and does not remove them, because a query can contain a credential and can change the document that the server returns.\n"+localImportAdvice)
	case errors.Is(err, importlock.ErrAccessDenied):
		fmt.Fprint(env.Stderr, "The source refused the download. The command sends no credentials to a source and does not support authenticated sources.\n"+localImportAdvice)
	case errors.Is(err, importlock.ErrProxyConfig):
		fmt.Fprint(env.Stderr, "The proxy variable that applies to the download is not a valid proxy URL. The command does not connect without the proxy. Correct the variable, or remove it to connect without a proxy.\n")
	}
}

// lockTransport carries the downloads of "bundle lock". Nil is the
// default of importlock.Fetcher: the system TLS roots and the proxy
// environment. Tests set it to trust their in-process servers.
var lockTransport http.RoundTripper

// Bundle runs "konstapel bundle" with args, the arguments after "bundle",
// and returns the exit status.
func Bundle(ctx context.Context, env usercmd.Env, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, bundleUsage)
		return 1
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(env.Stdout, bundleUsage)
		return 0
	case "init":
		return initCmd(env, args[1:])
	case "lock":
		return lockCmd(ctx, env, args[1:])
	case "validate":
		return validateCmd(ctx, env, args[1:])
	case "test":
		return testCmd(ctx, env, args[1:])
	case "build":
		return buildCmd(ctx, env, args[1:])
	case "push":
		return pushCmd(ctx, env, args[1:])
	case "profile":
		return profileCmd(env, args[1:])
	}
	fmt.Fprintf(env.Stderr, "konstapel bundle: unknown command %q\n\n%s", args[0], bundleUsage)
	return 1
}

// files is a repeatable flag.
type files []string

func (f *files) String() string     { return strings.Join(*f, ",") }
func (f *files) Set(v string) error { *f = append(*f, v); return nil }

func initCmd(env usercmd.Env, args []string) int {
	fs := flag.NewFlagSet("konstapel bundle init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "bundle name, a DNS label (default: the base name of DIR)")
	repo := fs.String("repository", "", "https URL of the source repository of the project (required)")
	version := fs.String("version", scaffold.DefaultVersion, "SemVer of the first bundle version")
	baseline := fs.String("baseline", scaffold.DefaultBaseline, "name of the baseline, a DNS label")
	var catalogs, components files
	fs.Var(&catalogs, "catalog", "existing OSCAL catalog JSON file to copy into oscal/ (repeatable)")
	profile := fs.String("profile", "", "existing OSCAL profile JSON file to copy into oscal/; it becomes the baseline profile")
	fs.Var(&components, "component-definition", "existing OSCAL component definition JSON file with your mappings to copy into oscal/ (repeatable)")
	usage := func(w io.Writer) {
		fmt.Fprint(w, initUsage)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(env.Stdout)
			return 0
		}
		fmt.Fprintf(env.Stderr, "konstapel bundle init: %v\n\n", err)
		usage(env.Stderr)
		return 1
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "konstapel bundle init: "+format+"\n", a...)
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(env.Stderr, "konstapel bundle init: name exactly one project directory\n\n")
		usage(env.Stderr)
		return 1
	}
	dir := fs.Arg(0)
	if *repo == "" {
		return fail("--repository is required: the https URL of the repository of the project")
	}
	if *name == "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return fail("%v", err)
		}
		*name = filepath.Base(abs)
	}
	o := scaffold.Options{Name: *name, Repository: *repo, Version: *version, Baseline: *baseline}
	for _, c := range catalogs {
		d, err := scaffold.LocalDocument(c)
		if err != nil {
			return fail("--catalog: %v", err)
		}
		o.Catalogs = append(o.Catalogs, d)
	}
	if *profile != "" {
		d, err := scaffold.LocalDocument(*profile)
		if err != nil {
			return fail("--profile: %v", err)
		}
		o.Profile = &d
	}
	for _, c := range components {
		d, err := scaffold.LocalDocument(c)
		if err != nil {
			return fail("--component-definition: %v", err)
		}
		o.ComponentDefinitions = append(o.ComponentDefinitions, d)
	}
	plan, err := scaffold.Plan(o)
	if err != nil {
		return fail("%v", err)
	}
	if err := scaffold.Write(dir, plan); err != nil {
		return fail("%v", err)
	}
	p, err := bundle.LoadProject(dir)
	if err != nil {
		return fail("the created project does not load: %v", err)
	}
	fmt.Fprintf(env.Stdout, "Created bundle project %s %s in %s:\n", o.Name, p.Definition.Version, dir)
	for _, f := range plan {
		note := ""
		if f.Supplied {
			note = " (copy of a supplied document)"
		}
		fmt.Fprintf(env.Stdout, "  %s%s\n", f.Path, note)
	}
	if err := p.CheckDistributable(); err != nil {
		fmt.Fprintf(env.Stdout, "\nTo do before a distributable build: %v\n", err)
	}
	return 0
}

func lockCmd(ctx context.Context, env usercmd.Env, args []string) int {
	fs := flag.NewFlagSet("konstapel bundle lock", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	refresh := fs.Bool("refresh", false, "download every remote import again and lock the new bytes")
	usage := func(w io.Writer) {
		fmt.Fprint(w, lockUsage)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(env.Stdout)
			return 0
		}
		fmt.Fprintf(env.Stderr, "konstapel bundle lock: %v\n\n", err)
		usage(env.Stderr)
		return 1
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(env.Stderr, "konstapel bundle lock: name at most one project directory\n\n")
		usage(env.Stderr)
		return 1
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	p, err := bundle.LoadProject(dir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle lock: %v\nThe lock was not updated.\n", err)
		return 1
	}
	var profiles []string
	for _, b := range p.Definition.Baselines {
		profiles = append(profiles, b.Profile)
	}
	_, locked, err := importlock.Read(dir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle lock: %v\n", err)
		printURLAdvice(env, err)
		if errors.Is(err, importlock.ErrURLQuery) || errors.Is(err, importlock.ErrURLCredential) {
			fmt.Fprint(env.Stderr, existingLockAdvice)
		}
		fmt.Fprint(env.Stderr, "The lock was not updated.\n")
		return 1
	}
	// No source credentials (owner decision 2026-12-24 for 0.7.0): the
	// command sets no Fetcher.Credentials and reads no source credential
	// from the environment, a netrc file, a Docker configuration,
	// BUNDLE_REGISTRY_* or a helper. The default transport keeps the
	// standard proxy environment (the variables of
	// http.ProxyFromEnvironment), including proxy user information, which
	// net/http sends only to the proxy (owner decision 2026-12-24);
	// importlock redacts it from errors. A proxy value that is not valid
	// stops the download instead of a direct connection (owner decision
	// 2026-12-26).
	// An authenticated source uses the local-import route
	// (localImportAdvice).
	rep, err := importlock.Update(ctx, dir, profiles, importlock.Options{
		Refresh: *refresh,
		Fetcher: &importlock.Fetcher{Transport: lockTransport},
	})
	if err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle lock: %v\n", err)
		printURLAdvice(env, err)
		if rep.Written {
			fmt.Fprint(env.Stderr, "bundle.lock was written, but an unused copy was not removed. Run the command again.\n")
		} else {
			fmt.Fprint(env.Stderr, "bundle.lock was not changed.\n")
		}
		return 1
	}
	if len(rep.Changes) == 0 && !locked {
		fmt.Fprintf(env.Stdout, "The baseline profiles of %s import no remote document. The project needs no bundle.lock.\n", dir)
		return 0
	}
	fmt.Fprintf(env.Stdout, "Imports of bundle project %s %s in %s:\n", p.Definition.Name, p.Definition.Version, dir)
	for _, c := range rep.Changes {
		switch c.Action {
		case importlock.Updated:
			fmt.Fprintf(env.Stdout, "  %-9s %s\n            %s\n            SHA-256 %s -> %s\n", c.Action, c.URL, c.Path, c.Old, c.New)
		case importlock.Removed:
			fmt.Fprintf(env.Stdout, "  %-9s %s\n            %s\n            SHA-256 %s\n", c.Action, c.URL, c.Path, c.Old)
		default:
			fmt.Fprintf(env.Stdout, "  %-9s %s\n            %s\n            SHA-256 %s\n", c.Action, c.URL, c.Path, c.New)
		}
	}
	if rep.Written {
		fmt.Fprint(env.Stdout, "Wrote bundle.lock. Examine the changes, then commit bundle.lock and oscal/imports/ together.\n")
	} else {
		fmt.Fprint(env.Stdout, "bundle.lock is up to date.\n")
	}
	return 0
}
