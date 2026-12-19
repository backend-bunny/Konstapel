// Package servicecmd holds the service and prototype commands of Konstapel
// and the Cobra-free command dispatch of the runtime image.
//
// The runtime image ships cmd/konstapel-service as /usr/bin/konstapel. That
// entry point calls Dispatch, which runs version, the user commands of
// internal/usercmd (preview, evidence, replay and status, retained in the
// image for compatibility) and Run. Run starts the deployed services
// (controller and download-server) and the prototype commands (generate,
// deliver, convert, acceptance and validate).
//
// The controller and the download server run from the same image, which
// excludes interactive CLI functionality (add-kubectl-plugin design decision
// 7 and the owner decision of 2026-12-19). This package must not import a
// command tree, shell completion code or Cobra. The interactive command tree
// and completion of the native CLI belong in internal/cli, which only
// cmd/konstapel and cmd/kubectl-konstapel import. Cobra enters the service
// build only through the reviewed Kubernetes library path of
// controller-runtime's metrics filter, recorded in
// cmd/konstapel-service/testdata/cobra-paths.txt. The tests of
// cmd/konstapel-service check the dependency closure and the executable
// metadata of the service build, and scripts/image/test.sh checks the image.
package servicecmd

import (
	"context"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
	"github.com/oscal-compass/compliance-to-policy-go/v2/framework/actions"
	"github.com/oscal-compass/compliance-to-policy-go/v2/plugin"
	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"
)

// Dispatch selects the command and returns the exit status. env carries
// the IO, the build version and the preview clock of the entry point.
// The user commands (preview, evidence, replay and status) run first
// through internal/usercmd, with their own exit statuses (preview and
// replay: 0, 1 and 2) and none of the startup of Run; every other command
// keeps its behavior: an error is printed to env.Stderr and exits 1.
func Dispatch(ctx context.Context, env usercmd.Env, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version":
			fmt.Fprint(env.Stdout, usercmd.VersionText(usercmd.Env{Version: env.Version}))
			return 0
		}
		if cmd, ok := usercmd.Lookup(args[0]); ok {
			return cmd(ctx, env, args[1:])
		}
	}
	if err := Run(args, env.Version); err != nil {
		fmt.Fprintln(env.Stderr, err)
		return 1
	}
	return 0
}

// Command is a service or prototype command that Run accepts.
type Command struct {
	// Name is the first argument of Run.
	Name string
	// Short is the one-line description in the root help of the native
	// CLI.
	Short string
}

// Commands are the service and prototype commands of Run, in the order of
// the native CLI's root help. The native CLI (cmd/konstapel) adds exactly
// these to its command tree; every other name is an unknown command there.
var Commands = []Command{
	{"controller", "run the controller manager"},
	{"download-server", "run the evidence download service"},
	{"generate", "prototype: render the policy with the C2P provider"},
	{"deliver", "prototype: render and deliver the policy to a cluster"},
	{"acceptance", "prototype: run the acceptance assessment on a cluster"},
	{"convert", "prototype: export a version 1 capture as a package"},
	{"validate", "prototype: validate an assessment package"},
}

// Startup hooks of the service and prototype commands, replaced in tests to
// show that a user command never reaches them.
var (
	StartController = runController
	StartProvider   = assessment.StartProvider
)

// Run runs a service or prototype command: controller, download-server,
// generate, deliver, convert, acceptance or validate. version is the
// release of the entry point (the controller's bundle compatibility
// version); a development build passes "dev".
func Run(args []string, version string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: konstapel controller|download-server|evidence|preview|replay|status|version|generate|deliver|convert|acceptance|validate [flags]")
	}
	command := args[0]
	if command == "controller" {
		return StartController(args[1:], version)
	}
	if command == "download-server" {
		return runDownload(args[1:])
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	root := fs.String("root", ".", "repository root")
	out := fs.String("output", "artifacts/run", "output package directory")
	manifest := fs.String("provider", "bin/c2p-konstapel-kyverno-manifest.json", "provider manifest")
	action := fs.String("action", "Deny", "Deny or Audit")
	ns := fs.String("namespace", "konstapel-acceptance", "test namespace")
	owner := fs.String("owner", "konstapel-assessment", "owned test run identity")
	capture := fs.String("capture", "", "saved capture path")
	kube := fs.String("kubeconfig", "", "explicit kubeconfig path")
	target := fs.String("context", "", "explicit Kubernetes context")
	timeout := fs.Duration("timeout", 180*time.Second, "bounded wait per phase")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var err error
	*root, err = filepath.Abs(*root)
	if err != nil {
		return err
	}
	*out, err = filepath.Abs(*out)
	if err != nil {
		return err
	}
	if command == "validate" {
		return assessment.ValidatePackage(*root, *out)
	}
	input, plan, err := assessment.Input(*root)
	if err != nil {
		return err
	}
	cfg := map[string]string{"root": *root, "output": *out, "action": *action, "namespace": *ns, "owner": *owner, "capture": *capture}
	p, err := StartProvider(*manifest, cfg)
	if err != nil {
		return err
	}
	defer plugin.Cleanup()
	providers := map[plugin.ID]policy.Provider{plugin.ID(assessment.ProviderID): p}
	ctx := context.Background()
	switch command {
	case "generate":
		return actions.GeneratePolicy(ctx, input, providers)
	case "deliver", "acceptance":
		client, err := assessment.NewTarget(*kube, *target, *timeout)
		if err != nil {
			return err
		}
		if err = actions.GeneratePolicy(ctx, input, providers); err != nil {
			return err
		}
		if command == "deliver" {
			var rendered assessment.Object
			if err = assessment.Read(filepath.Join(*out, "generated/policy.json"), &rendered); err != nil {
				return err
			}
			_, err = client.Deliver(ctx, rendered, *owner)
			return err
		}
		return assessment.Acceptance(ctx, client, *root, *out, *ns, *owner, *timeout, input, plan, p, providers)
	case "convert":
		var c assessment.Capture
		if err = assessment.Read(*capture, &c); err != nil {
			return err
		}
		// The prototype package is derived from a prototype capture only;
		// a continuous package's capture is never re-exported as one.
		if c.Version != 1 {
			return fmt.Errorf("convert re-exports prototype (version 1) captures only; a version %d capture is converted from its package", c.Version)
		}
		results, err := actions.AggregateResults(ctx, input, providers)
		if err != nil {
			return err
		}
		if err = assessment.Export(ctx, *root, *out, input, plan, results, c); err != nil {
			return err
		}
		ev, _, err := assessment.Reconcile(c)
		if err != nil {
			return err
		}
		if !ev.Complete {
			return fmt.Errorf("incomplete evidence; diagnostic package retained in %s", *out)
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}
