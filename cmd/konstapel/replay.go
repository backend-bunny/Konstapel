package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
)

// Replay exit statuses: a stored evaluation is never reported as a
// recomputed one, including in the exit status.
const (
	exitReplayRecomputed  = 0
	exitReplayFailed      = 1
	exitReplayUnavailable = 2
)

const replayUsage = `Usage: konstapel replay --package DIR

Replay a continuous assessment package from its local files only: no cluster,
registry, content cache, binding, profile, scanner or clock is read. The
report prints the evaluation stored at closure ("stored") and, separately, the
re-evaluation of the package's frozen evaluation inputs ("reevaluation"). A
package that records its inputs is re-evaluated and must reproduce its stored
evaluation exactly: a Kyverno capture payload 3, and an in-tree reporting-only
provider's package (provider record version 3) whose provider, payload version
and evaluator version this build installs. Other packages report the
re-evaluation as Unavailable with a reason and are never recomputed with other
inputs or another evaluator version.

Exit status:
  0  re-evaluated: the frozen inputs reproduce the stored evaluation
  2  re-evaluation unavailable: the package records no evaluation inputs or
     no capture, or this build does not evaluate with its recorded evaluator
     version; its stored evaluation was retrieved and validated
  1  invalid flags, or a package that cannot be read, validated or
     re-evaluated, or whose re-evaluation differs from its stored evaluation

Flags:
`

// runReplay runs `konstapel replay` with the production providers and
// returns its exit status.
func runReplay(args []string, stdout, stderr io.Writer) int {
	return replayWith(args, stdout, stderr, installed.Registry())
}

// replayWith is runReplay with the given installed providers; tests pass a
// registry that installs the test-only reporting provider.
func replayWith(args []string, stdout, stderr io.Writer, readers *provider.Registry) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, replayUsage)
		fs.PrintDefaults()
	}
	dir := fs.String("package", "", "package directory (descriptor.json, capture.json, evaluation.json, ...)")
	if err := fs.Parse(args); err != nil {
		return exitReplayFailed
	}
	if *dir == "" || fs.NArg() != 0 {
		fs.Usage()
		return exitReplayFailed
	}
	r, err := c2p.ReplayPackageWith(*dir, readers)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitReplayFailed
	}
	b, err := json.MarshalIndent(r.Report(), "", "  ")
	if err == nil {
		_, err = fmt.Fprintf(stdout, "%s\n", b)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitReplayFailed
	}
	if r.Status != c2p.Recomputed {
		return exitReplayUnavailable
	}
	return exitReplayRecomputed
}
