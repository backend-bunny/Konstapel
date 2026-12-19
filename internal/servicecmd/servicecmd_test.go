package servicecmd

import (
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// TestCommandsMatchRun: Commands, which the native CLI adds to its command
// tree, are exactly the commands of Run's usage that are not user commands
// or version.
func TestCommandsMatchRun(t *testing.T) {
	err := Run(nil, "dev")
	usage, ok := strings.CutPrefix(err.Error(), "usage: konstapel ")
	if !ok {
		t.Fatalf("usage %q", err)
	}
	usage, _, _ = strings.Cut(usage, " ")
	var want []string
	for _, name := range strings.Split(usage, "|") {
		if _, user := usercmd.Lookup(name); !user && name != "version" {
			want = append(want, name)
		}
	}
	var got []string
	for _, c := range Commands {
		got = append(got, c.Name)
		if c.Short == "" {
			t.Errorf("%s has no description", c.Name)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("Commands %q, Run usage %q", got, want)
	}
}
