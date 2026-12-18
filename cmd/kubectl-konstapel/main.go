// Command kubectl-konstapel is the kubectl plugin entry point. kubectl runs
// it for "kubectl konstapel ..." when it is on PATH. It dispatches only the
// user commands (preview, evidence, replay and status) of internal/usercmd and
// imports no controller, provider or prototype code, so no command of it
// starts a service or reads a cluster before a user command runs.
package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// version is the release, set at build time by scripts/build.sh
// (-ldflags "-X main.version=<VERSION>"). A development build keeps "dev".
var version = "dev"

// pluginName is the invocation name in help and errors.
const pluginName = "kubectl konstapel"

func main() {
	ctx := context.Background()
	if len(os.Args) > 1 {
		var stop context.CancelFunc
		ctx, stop = usercmd.ProcessSignals(ctx, os.Args[1])
		defer stop()
	}
	if code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

// run selects the command and returns the exit status. Root help and
// version print to stdout and exit 0. A missing or unknown command prints
// to stderr and exits 1.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := usercmd.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version, Name: pluginName, Executable: os.Executable}
	if len(args) == 0 {
		fmt.Fprint(stderr, usercmd.PluginHelp(pluginName))
		return 1
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usercmd.PluginHelp(pluginName))
		return 0
	case "version", "--version":
		fmt.Fprint(stdout, usercmd.VersionText(env))
		return 0
	}
	if cmd, ok := usercmd.Lookup(args[0]); ok {
		return cmd(ctx, env, args[1:])
	}
	fmt.Fprintf(stderr, "%s: unknown command %q\n\n%s", pluginName, args[0], usercmd.PluginHelp(pluginName))
	return 1
}
