// Package usercmd holds the user commands that a Konstapel entry point
// exposes to operators and automation: preview, evidence, replay and status.
//
// An entry point (cmd/konstapel, cmd/konstapel-service and
// cmd/kubectl-konstapel) parses nothing of these commands
// itself. It selects a command with Lookup, prepares the process with
// ProcessSignals and passes the arguments after the command name together
// with an explicit Env. The package never reads os.Args, os.Stdin, os.Stdout
// or os.Stderr, never sets the version and never calls os.Exit, so that each
// entry point gets the same flags, output and exit statuses.
//
// Preview, evidence and status use only the caller's kubeconfig (and, for
// evidence transfers, the download service's own bearer token); replay reads
// local package files only. Status sends only get and list requests. The commands never start the
// controller manager, the download server, the C2P provider subprocess,
// delivery or a metrics server; those service and prototype commands are in
// internal/servicecmd.
//
// The runtime image (cmd/konstapel-service) runs these commands too, so this
// package must stay free of a command framework such as Cobra and of shell
// completion code (add-kubectl-plugin design decision 7). A command tree or
// completion for the native CLI goes in internal/cli.
package usercmd

import (
	"context"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Env is what an entry point supplies to one command invocation.
type Env struct {
	// Stdin is read only by preview's "-f -".
	Stdin io.Reader
	// Stdout carries only the command's result (a report, a record or a
	// document summary); diagnostics go to Stderr.
	Stdout, Stderr io.Writer
	// Version is the entry point's build release. It is preview's
	// --controller-version default.
	Version string
	// Name is the invocation name that help and error text show before a
	// command, for example "konstapel" or "kubectl konstapel". Empty selects
	// "konstapel".
	Name string
	// Now is the observation clock of preview and the read time of status;
	// nil selects the system clock. Tests fix it for golden reports. No
	// other command reads it.
	Now func() time.Time
	// Executable returns the path of the running executable, as os.Executable
	// does. Preview uses it to find the packaged content in the installation
	// prefix when --content-root is not set. Nil disables that discovery and
	// selects the image location.
	Executable func() (string, error)
}

// invocation returns the invocation name for help and error text.
func (e Env) invocation() string {
	if e.Name == "" {
		return "konstapel"
	}
	return e.Name
}

// named rewrites the invocation name of "konstapel <command>" in text.
func named(text, name, command string) string {
	if name == "konstapel" {
		return text
	}
	return strings.ReplaceAll(text, "konstapel "+command, name+" "+command)
}

// VersionText is the version line of every entry point. The standalone
// binary and the kubectl plugin print the same text for the same build.
func VersionText(env Env) string {
	return "konstapel version " + env.Version + "\n"
}

// PluginHelp is the root help of the kubectl plugin: the user commands
// only. Service and prototype commands are not part of the plugin.
func PluginHelp(name string) string {
	return named(`Usage: konstapel <command> [flags]

Commands:
  preview   preview a change of a compliance configuration against a cluster
  evidence  register, upload, download and show supporting evidence
  replay    re-evaluate a retained package offline
  status    show recorded binding and run status (read-only)
  version   print the version

Run "konstapel <command> -h" for the flags of a command.
`, name, "<command>")
}

// Command runs one user command with the arguments after its name and
// returns the process exit status.
type Command func(ctx context.Context, env Env, args []string) int

// commands is the user-command surface: every name here behaves the same
// under each entry point.
var commands = map[string]Command{
	"evidence": Evidence,
	"preview":  Preview,
	"replay":   Replay,
	"status":   Status,
}

// Lookup returns the user command called name, or false when name is not a
// user command (for example a service or prototype command).
func Lookup(name string) (Command, bool) {
	c, ok := commands[name]
	return c, ok
}

// ProcessSignals prepares the process for the named command and returns its
// context. An entry point calls it once, before Lookup's command runs, and
// calls the returned stop function when the command returns.
//
// For preview, a closed standard output must be a write error (exit 1) and
// not a SIGPIPE death, and an interrupt or SIGTERM ends the preview with an
// incomplete report: SIGPIPE is ignored and ctx is canceled on SIGINT or
// SIGTERM. Every other command keeps the default signal dispositions and
// gets parent unchanged.
func ProcessSignals(parent context.Context, command string) (context.Context, context.CancelFunc) {
	if command != "preview" {
		return parent, func() {}
	}
	signal.Ignore(syscall.SIGPIPE)
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// VendoredBundle is the bundle name LocalContent serves the image's
// vendored content under. Profiles pin it with the sha256 of
// content/SHA256SUMS. The controller serves its vendored content under the
// same name.
const VendoredBundle = "konstapel-vendored"

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }
