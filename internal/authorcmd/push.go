package authorcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle/projectbuild"
	"github.com/backend-bunny/Konstapel/internal/bundle/publish"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const pushUsage = `Usage: konstapel bundle push --repository HOST/PATH LAYOUT

Push the bundle in the OCI image layout LAYOUT to the registry repository
HOST/PATH. LAYOUT is the output directory of "konstapel bundle build". The
tag is the version of the bundle. The command sends the bytes of the layout
without a change. It does not build, sign or attest the bundle. It uses no
cluster and it does not configure trust.

Before the push, the command verifies the layout as the build does. The
command pushes the config and layer blobs and the manifest by digest, and
then the version tag. Then it reads the bundle back by digest and compares
the bytes. It shows the manifest digest. Sign this digest, not the tag, and
attest the provenance.json of the build for it.

A version is pushed once:
  - When the tag names the same manifest, the command pushes only the
    missing parts. A new run after a failure is therefore safe.
  - When the tag names a different manifest, the command refuses and
    changes nothing. Build the change as a new version.

The registry credential comes only from the environment variables
BUNDLE_REGISTRY_USERNAME and BUNDLE_REGISTRY_PASSWORD. Both must be set.
The command sends the credential only to HOST and never shows it. It
removes the variables from its environment after it reads them.

The command uses TLS with the system trust store. To trust a private CA
for one run, set SSL_CERT_DIR to a directory with the CA certificate.
Plain HTTP and skipped TLS verification are not possible.

The command tries a temporary registry failure at most 3 times.

Exit status:
  0  the tag names the bundle and the bundle reads back with the same bytes
  1  invalid flags, or the push failed or was refused

Flags:
`

// pushTransport carries the requests of "bundle push". Nil is the default
// of registry.NewClient: the system TLS roots (with SSL_CERT_DIR) and the
// proxy environment. Tests set it to trust their in-process registry.
var pushTransport http.RoundTripper

// pushDelay is the wait before the second attempt; tests shorten it.
var pushDelay = 2 * time.Second

func pushCmd(ctx context.Context, env usercmd.Env, args []string) int {
	fs := flag.NewFlagSet("konstapel bundle push", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repository := fs.String("repository", "", "registry repository HOST/PATH (required); the tag is the bundle version")
	usage := func(w io.Writer) {
		fmt.Fprint(w, pushUsage)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(env.Stdout)
			return 0
		}
		fmt.Fprintf(env.Stderr, "konstapel bundle push: %v\n\n", err)
		usage(env.Stderr)
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(env.Stderr, "konstapel bundle push: name exactly one OCI image layout directory\n\n")
		usage(env.Stderr)
		return 1
	}
	if *repository == "" {
		fmt.Fprintf(env.Stderr, "konstapel bundle push: --repository is required: the registry repository HOST/PATH\n\n")
		usage(env.Stderr)
		return 1
	}
	refused := func(err error, tail string) int {
		fmt.Fprintf(env.Stderr, "konstapel bundle push: %s\n%s\n", strings.ReplaceAll(err.Error(), "\n", "\n  "), tail)
		return 1
	}
	v, err := projectbuild.Verify(fs.Arg(0))
	if err != nil {
		return refused(fmt.Errorf("the layout %s does not verify: %w", fs.Arg(0), err), "Nothing was pushed.")
	}
	cred, err := publish.EnvCredential()
	if err != nil {
		return refused(err, "Nothing was pushed.")
	}
	client, err := registry.NewClient(registry.Options{
		Transport:   pushTransport,
		Credentials: publish.HostCredential(publish.RepositoryHost(*repository), cred),
	})
	if err != nil {
		return refused(err, "Nothing was pushed.")
	}
	res, err := publish.Push(ctx, v.Archive, publish.PushTarget{Repository: *repository, Client: client, Delay: pushDelay})
	if err != nil {
		switch {
		case res == nil:
			return refused(err, "Nothing was pushed.")
		case errors.Is(err, publish.ErrConflict):
			return refused(err, "The existing version was not changed. Build the change as a new version.")
		default:
			return refused(err, fmt.Sprintf("The push is not complete after %d attempt(s). Run the command again with the same layout.", res.Attempts))
		}
	}
	d := v.Descriptor
	ref := res.Repository + "@" + res.Digest
	switch res.Outcome {
	case publish.Created:
		fmt.Fprintf(env.Stdout, "Pushed bundle %s %s to %s:%s.\n", d.Name, d.Version, res.Repository, res.Tag)
	case publish.Completed:
		fmt.Fprintf(env.Stdout, "Bundle %s %s: the tag %s:%s already named it. The missing parts were pushed.\n", d.Name, d.Version, res.Repository, res.Tag)
	default:
		fmt.Fprintf(env.Stdout, "Bundle %s %s was already pushed to %s:%s. Nothing was written.\n", d.Name, d.Version, res.Repository, res.Tag)
	}
	fmt.Fprintf(env.Stdout, "Manifest digest: %s\n", res.Digest)
	fmt.Fprintf(env.Stdout, "Reference: %s\n", ref)
	fmt.Fprint(env.Stdout, "Read back: the registry returned the same manifest and layer.\n")
	fmt.Fprint(env.Stdout, "The bundle is not signed. Sign the reference above (the digest, not the tag) and attest the provenance.json of the build for it.\n")
	return 0
}
