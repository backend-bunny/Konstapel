// Command konstapel-service is the entry point of the runtime image. The
// image build (scripts/build.sh image) installs it as
// /usr/share/konstapel/bin/konstapel, the target of /usr/bin/konstapel and
// the image entrypoint, so the Helm chart still starts
// `konstapel controller` and `konstapel download-server` with the same
// arguments.
//
// It is a separate build from the native CLI (cmd/konstapel) so that the
// image has its own dependency closure: it runs the Cobra-free dispatch of
// internal/servicecmd, which keeps the user commands (preview, evidence,
// replay and status) through the flag adapters of internal/usercmd. It must
// not link a Konstapel command tree, shell completion code or adapter, and
// it links Cobra only through the reviewed Kubernetes library path in
// testdata/cobra-paths.txt (add-kubectl-plugin design decision 7).
// boundary_test.go checks the dependency closure and the executable
// metadata of this build.
package main

import (
	"context"
	"io"
	"os"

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
	if code := dispatch(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

// dispatch runs one command with the real clock and executable path.
func dispatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := usercmd.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version, Executable: os.Executable}
	return servicecmd.Dispatch(ctx, env, args)
}
