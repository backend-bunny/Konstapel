// Command kubectl-konstapel is the kubectl plugin entry point. kubectl runs
// it for "kubectl konstapel ..." when it is on PATH. It runs the command
// tree of internal/cli with only the user commands (preview, evidence,
// replay and status) of internal/usercmd, help and version, and imports no
// controller, provider or prototype code, so no command of it starts a
// service or reads a cluster before a user command runs.
package main

import (
	"context"
	"io"
	"os"

	"github.com/backend-bunny/Konstapel/internal/cli"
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
// to stderr and exits 1. See cli.Execute.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := usercmd.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version, Name: pluginName, Executable: os.Executable}
	return cli.Execute(ctx, env, args, cli.Options{})
}
