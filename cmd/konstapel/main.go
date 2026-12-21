package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/backend-bunny/Konstapel/internal/authorcmd"
	"github.com/backend-bunny/Konstapel/internal/cli"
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
// native archives and the Nix package. It runs the command tree of
// internal/cli (Cobra, add-kubectl-plugin design decision 7) with the user
// commands of internal/usercmd and, standalone only, the service and
// prototype commands of internal/servicecmd and the bundle authoring
// commands of internal/authorcmd. The kubectl plugin has neither. The
// runtime image (cmd/konstapel-service) does not use this tree: it runs
// the Cobra-free servicecmd.Dispatch.
func dispatch(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	env := usercmd.Env{Stdin: stdin, Stdout: stdout, Stderr: stderr, Version: version, Now: previewNow, Executable: os.Executable}
	return cli.Execute(ctx, env, args, cli.Options{Service: service(), Authoring: authoring()})
}

// authoring is the standalone bundle authoring part of the tree.
func authoring() *cli.Authoring {
	return &cli.Authoring{
		Commands: []cli.Command{{Name: authorcmd.Command, Short: authorcmd.Short}},
		Run: func(ctx context.Context, env usercmd.Env, args []string) int {
			return authorcmd.Bundle(ctx, env, args[1:])
		},
	}
}

// service is the standalone part of the tree: the service and prototype
// commands of internal/servicecmd. No arguments keep servicecmd.Run's
// usage error. An error is printed to standard error with exit status 1,
// as servicecmd.Dispatch does.
func service() *cli.Service {
	s := &cli.Service{Run: func(_ context.Context, env usercmd.Env, args []string) int {
		if err := servicecmd.Run(args, env.Version); err != nil {
			fmt.Fprintln(env.Stderr, err)
			return 1
		}
		return 0
	}}
	for _, c := range servicecmd.Commands {
		s.Commands = append(s.Commands, cli.Command{Name: c.Name, Short: c.Short})
	}
	return s
}
