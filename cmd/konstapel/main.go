package main

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/backend-bunny/Konstapel/internal/servicecmd"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// version is the release, set at build time by scripts/build.sh
// (-ldflags "-X main.version=<VERSION>"). A development build keeps "dev",
// which is not SemVer: with bundle sources enabled every OCI bundle of the
// controller is then unavailable as a configuration error, and startup
// still succeeds.
var version = "dev"

func main() {
	ctx := context.Background()
	if len(os.Args) > 1 {
		// preview: a closed stdout must be a write error (exit 1), not a
		// SIGPIPE death; an interrupt ends the preview with an incomplete
		// report. Other commands keep the default signal handling.
		var stop context.CancelFunc
		ctx, stop = usercmd.ProcessSignals(ctx, os.Args[1])
		defer stop()
	}
	code := dispatch(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

// previewNow is the preview observation clock; tests fix it for golden
// reports, and nil is the system clock.
var previewNow func() time.Time

// dispatch selects the command. This native CLI is the program of the
// native archives and the Nix package. It runs the same Cobra-free
// dispatch as the runtime image (cmd/konstapel-service): the user commands
// through internal/usercmd and the service and prototype commands through
// internal/servicecmd. Unlike the image, it may adopt Cobra for its user
// command tree and completion (add-kubectl-plugin design decision 7).
func dispatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := usercmd.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version, Now: previewNow, Executable: os.Executable}
	return servicecmd.Dispatch(ctx, env, args)
}
