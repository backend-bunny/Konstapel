package controller

// The runtime-chart upgrade command documented in docs/charts.md
// ("**Upgrade.**"). TestLiveHelmImageUpgrade runs exactly these flags
// between two chart archives with different image digests, so the
// documentation and the acceptance cannot drift apart. This cluster-free
// test keeps the command parseable and rejects --reuse-values, which keeps
// the old chart's pinned image.digest (the live test's regression case
// shows the pods staying on the old image).

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	upgradeDoc = "../../docs/charts.md"
	// The documented release, chart reference and namespace; the flags
	// after them are what the live test runs.
	upgradeRelease = "konstapel"
	upgradeChart   = "oci://ghcr.io/backend-bunny/charts/konstapel"
)

// upgradeValuesFlags are Helm's flags for the values of an upgrade.
var upgradeValuesFlags = []string{"--reuse-values", "--reset-values", "--reset-then-reuse-values"}

// documentedUpgrade returns the flags of the one helm upgrade command in the
// first sh block after "**Upgrade.**" in doc, after the release, chart
// reference and --version placeholder.
func documentedUpgrade(doc string) ([]string, error) {
	_, section, ok := strings.Cut(doc, "\n**Upgrade.**")
	if !ok {
		return nil, fmt.Errorf("no **Upgrade.** paragraph")
	}
	_, block, ok := strings.Cut(section, "```sh\n")
	if !ok {
		return nil, fmt.Errorf("no sh block after **Upgrade.**")
	}
	block, _, ok = strings.Cut(block, "```")
	if !ok {
		return nil, fmt.Errorf("unterminated sh block after **Upgrade.**")
	}
	var commands []string
	for _, line := range strings.Split(strings.ReplaceAll(block, "\\\n", " "), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			commands = append(commands, line)
		}
	}
	if len(commands) != 1 {
		return nil, fmt.Errorf("want one command in the upgrade block, got %q", commands)
	}
	// Plain words only: the test passes them to Helm without a shell.
	if strings.ContainsAny(commands[0], "'\"`$;|&()") {
		return nil, fmt.Errorf("upgrade command needs a shell: %s", commands[0])
	}
	words := strings.Fields(commands[0])
	prefix := []string{"helm", "upgrade", upgradeRelease, upgradeChart, "--version"}
	if len(words) < len(prefix)+1 || !slices.Equal(words[:len(prefix)], prefix) {
		return nil, fmt.Errorf("upgrade command does not start with %q: %s", strings.Join(prefix, " "), commands[0])
	}
	// The version is a placeholder such as "<newer version>".
	rest := words[len(prefix):]
	if strings.HasPrefix(rest[0], "<") {
		end := slices.IndexFunc(rest, func(w string) bool { return strings.HasSuffix(w, ">") })
		if end < 0 {
			return nil, fmt.Errorf("unterminated version placeholder: %s", commands[0])
		}
		rest = rest[end+1:]
	} else {
		rest = rest[1:]
	}
	values := 0
	for _, w := range rest {
		if slices.Contains(upgradeValuesFlags, w) {
			values++
		}
	}
	if values != 1 {
		return nil, fmt.Errorf("want one of %v in the upgrade command, got %d: %s", upgradeValuesFlags, values, commands[0])
	}
	return rest, nil
}

// withValuesFlag returns flags with its values flag replaced by flag.
func withValuesFlag(flags []string, flag string) []string {
	out := slices.Clone(flags)
	for i, w := range out {
		if slices.Contains(upgradeValuesFlags, w) {
			out[i] = flag
		}
	}
	return out
}

func TestDocumentedRuntimeUpgrade(t *testing.T) {
	raw, err := os.ReadFile(upgradeDoc)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := documentedUpgrade(string(raw))
	if err != nil {
		t.Fatalf("%s: %v", upgradeDoc, err)
	}
	if !slices.Contains(flags, "--reset-then-reuse-values") {
		t.Fatalf("%s upgrades with %v: only --reset-then-reuse-values takes the new chart's image.digest and keeps the installed values ("+
			"--reuse-values keeps the old digest, --reset-values drops the installed values)", upgradeDoc, flags)
	}
	if i := slices.Index(flags, "--namespace"); i < 0 || i+1 == len(flags) || flags[i+1] != "konstapel-system" {
		t.Fatalf("%s upgrades with %v, not in konstapel-system", upgradeDoc, flags)
	}
}

func TestDocumentedUpgradeParsing(t *testing.T) {
	doc := func(block string) string {
		return "intro\n\n**Upgrade.** Upgrade the CRD chart first.\n\n```sh\n" + block + "```\n\nlater\n\n```sh\nhelm upgrade other\n```\n"
	}
	for _, c := range []struct {
		name, doc string
		want      []string
		fails     bool
	}{
		{name: "documented", doc: doc("helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version <newer version> \\\n  --namespace konstapel-system --reset-then-reuse-values\n"),
			want: []string{"--namespace", "konstapel-system", "--reset-then-reuse-values"}},
		{name: "concrete version", doc: doc("helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version 0.6.0 --namespace konstapel-system --reuse-values\n"),
			want: []string{"--namespace", "konstapel-system", "--reuse-values"}},
		{name: "comments ignored", doc: doc("# Upgrade.\nhelm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version 1 --reset-values\n"),
			want: []string{"--reset-values"}},
		{name: "no paragraph", doc: "```sh\nhelm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version 1 --reset-values\n```\n", fails: true},
		{name: "two commands", doc: doc("helm upgrade konstapel-crds x\nhelm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version 1 --reset-values\n"), fails: true},
		{name: "other chart", doc: doc("helm upgrade konstapel ./konstapel --version 1 --reset-values\n"), fails: true},
		{name: "no values flag", doc: doc("helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version 1 --namespace konstapel-system\n"), fails: true},
		{name: "two values flags", doc: doc("helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version 1 --reuse-values --reset-values\n"), fails: true},
		{name: "shell", doc: doc("helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version \"$V\" --reset-values\n"), fails: true},
		{name: "open placeholder", doc: doc("helm upgrade konstapel oci://ghcr.io/backend-bunny/charts/konstapel --version <newer version --reset-values\n"), fails: true},
	} {
		got, err := documentedUpgrade(c.doc)
		if c.fails != (err != nil) || !c.fails && !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, %v", c.name, got, err)
		}
	}
	if got := withValuesFlag([]string{"--namespace", "ns", "--reset-then-reuse-values"}, "--reuse-values"); !slices.Equal(got, []string{"--namespace", "ns", "--reuse-values"}) {
		t.Errorf("withValuesFlag: %q", got)
	}
}
