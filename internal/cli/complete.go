package cli

// Shell completion of the user commands (add-kubectl-plugin task 5.4,
// design decision 7).
//
// The leaves of the tree disable Cobra's flag parsing, so Cobra gives each
// completion function the raw words after the command name. This file reads
// them with the flag definitions of the command itself (usercmd.Flags) and
// the Go flag syntax that the command parses: "-name value", "-name=value",
// "--name value" and "--name=value", boolean flags without a value, and "--"
// as the end of the flags. No parser of a command is duplicated, and the
// completion never runs a command.
//
// Commands, flags, flag values and kubeconfig contexts come from local
// information only. Only the names of "status binding NAME" and "status run
// NAME" send a request: one list request with the identity that the status
// command would use, a page limit and a short time limit. A failure gives no
// candidates and no message.

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/preview"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const (
	// nameListLimit is the page size of the one list request of a status
	// name completion. The completion does not read further pages, so it
	// offers at most this number of names.
	nameListLimit = 500
	// completionUserAgent identifies the list requests of the completion
	// in the audit log of the API server.
	completionUserAgent = "konstapel-completion"
)

// nameTimeout is the time limit of a status name completion. A shorter
// --request-timeout on the command line applies instead. Tests change it.
var nameTimeout = 5 * time.Second

// valueKind is what the value of a flag is.
type valueKind int

const (
	// freeValue is a value that the user types: no candidates and no file
	// names.
	freeValue valueKind = iota
	// fileValue is a file name: the shell completes file names.
	fileValue
	// dirValue is a directory name: the shell completes directory names.
	dirValue
	// contextValue is a context of the selected kubeconfig.
	contextValue
	// choiceValue is one of a fixed list of values.
	choiceValue
)

// valueSpec is the completion of the value of a flag.
type valueSpec struct {
	kind    valueKind
	choices []string
}

var (
	free        = valueSpec{kind: freeValue}
	file        = valueSpec{kind: fileValue}
	dir         = valueSpec{kind: dirValue}
	kubeContext = valueSpec{kind: contextValue}
	textOrJSON  = valueSpec{kind: choiceValue, choices: []string{"text", "json"}}
)

// merged returns one map with the entries of maps.
func merged(maps ...map[string]valueSpec) map[string]valueSpec {
	m := map[string]valueSpec{}
	for _, x := range maps {
		for k, v := range x {
			m[k] = v
		}
	}
	return m
}

var (
	kubeFlags     = map[string]valueSpec{"kubeconfig": file, "context": kubeContext, "request-timeout": free}
	transferFlags = map[string]valueSpec{"server": free, "ca-file": file, "token-file": file, "timeout": free}
)

// flagValues are the value completions of every flag that takes a value,
// for each user command ("evidence NAME" for an evidence command). Boolean
// flags have no entry. TestFlagValuesMatchTheCommands checks that the
// entries are the flags that usercmd.Flags defines, so a new flag needs a
// completion decision here.
var flagValues = map[string]map[string]valueSpec{
	"preview": {
		"f": file, "file": file, "before": file,
		"kubeconfig": file, "context": kubeContext,
		"controller-namespace": free, "bundle-sources-configmap": free, "controller-version": free,
		"content-root": dir, "bundle-cache-dir": dir,
		"format": textOrJSON, "output": file, "o": file, "timeout": free,
	},
	"replay":            {"package": dir},
	"status":            merged(kubeFlags, map[string]valueSpec{"format": textOrJSON, "query-timeout": free, "limit": free}),
	"evidence register": merged(kubeFlags, map[string]valueSpec{"f": file, "document": file}),
	"evidence upload":   merged(kubeFlags, transferFlags, map[string]valueSpec{"uid": free, "file": file, "output": file, "pin-wait": free}),
	"evidence download": merged(kubeFlags, transferFlags, map[string]valueSpec{"uid": free, "file": file, "output": file, "pin-wait": free}),
	"evidence status":   merged(kubeFlags, map[string]valueSpec{"uid": free, "o": textOrJSON}),
}

// statusViews are the first operands of status that take a NAME.
var statusViews = []cobra.Completion{
	cobra.CompletionWithDesc(string(usercmd.StatusBinding), "show a ComplianceBinding and the runs that its status references"),
	cobra.CompletionWithDesc(string(usercmd.StatusRun), "show an AssessmentRun"),
}

// words is the command line of a user command before the word to complete,
// read with the flags of the command.
type words struct {
	// values are the flag values by flag name; the last value wins, as in
	// the flag package.
	values map[string]string
	// operands are the words that are not flags or flag values.
	operands []string
	// pending is the flag whose value is the word to complete.
	pending *flag.Flag
	// ended is true after "--": the word to complete is an operand.
	ended bool
}

// isBool reports a flag that takes no separate value.
func isBool(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// flagName splits a word that is a flag into its name and the value after
// "=". ok is false for an operand: a word without a leading "-", "-" alone,
// or "--".
func flagName(word string) (name, value string, hasValue, ok bool) {
	if len(word) < 2 || word[0] != '-' || word == "--" {
		return "", "", false, false
	}
	name = strings.TrimPrefix(word[1:], "-")
	name, value, hasValue = strings.Cut(name, "=")
	return name, value, hasValue, true
}

// scan reads args with the flags of fs. An unknown flag is skipped: the
// command rejects it, and the completion continues with the next word.
func scan(fs *flag.FlagSet, args []string) words {
	w := words{values: map[string]string{}}
	for _, a := range args {
		if w.pending != nil {
			w.values[w.pending.Name], w.pending = a, nil
			continue
		}
		if w.ended {
			w.operands = append(w.operands, a)
			continue
		}
		if a == "--" {
			w.ended = true
			continue
		}
		name, value, hasValue, isFlag := flagName(a)
		if !isFlag {
			w.operands = append(w.operands, a)
			continue
		}
		f := fs.Lookup(name)
		switch {
		case f == nil:
		case hasValue:
			w.values[name] = value
		case isBool(f):
			w.values[name] = "true"
		default:
			w.pending = f
		}
	}
	return w
}

// completeUser returns the completion function of the user command name.
func completeUser(name string) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		return complete(cmd.Context(), name, args, toComplete)
	}
}

// complete returns the candidates for toComplete after the words args of
// the user command command.
func complete(ctx context.Context, command string, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	key, sub := command, ""
	if command == "evidence" {
		// The evidence command must be the first word.
		if len(args) == 0 {
			var c []cobra.Completion
			for _, e := range usercmd.EvidenceCommands {
				if strings.HasPrefix(e.Name, toComplete) {
					c = append(c, cobra.CompletionWithDesc(e.Name, e.Short))
				}
			}
			return c, cobra.ShellCompDirectiveNoFileComp
		}
		sub, args = args[0], args[1:]
		key += " " + sub
	}
	fs, ok := usercmd.Flags(command, sub)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	w := scan(fs, args)
	specs := flagValues[key]
	if w.pending != nil {
		return completeValue(specs[w.pending.Name], w, toComplete)
	}
	if !w.ended && strings.HasPrefix(toComplete, "-") {
		name, value, hasValue, _ := flagName(toComplete)
		if !hasValue {
			return flagNames(fs, toComplete), cobra.ShellCompDirectiveNoFileComp
		}
		// "-name=value": the shells add "-name=" again to the candidates,
		// as for the flags that Cobra parses.
		f := fs.Lookup(name)
		if f == nil || isBool(f) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completeValue(specs[name], w, value)
	}
	if command != "status" {
		// The other commands have no operand that the completion knows.
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	switch len(w.operands) {
	case 0:
		return withPrefix(statusViews, toComplete), cobra.ShellCompDirectiveNoFileComp
	case 1:
		view := usercmd.StatusView(w.operands[0])
		if view == usercmd.StatusBinding || view == usercmd.StatusRun {
			return statusNames(ctx, view, w.values, toComplete), cobra.ShellCompDirectiveNoFileComp
		}
	}
	return nil, cobra.ShellCompDirectiveNoFileComp
}

// flagNames returns the flags of fs that start with toComplete, with their
// usage as the description. A word with "--" gets "--name". A word with one
// "-" gets "-name", the other Go flag form, except "-" alone, which gets
// "-x" for a one-letter flag and "--name" for the others.
func flagNames(fs *flag.FlagSet, toComplete string) []cobra.Completion {
	var c []cobra.Completion
	fs.VisitAll(func(f *flag.Flag) {
		name := "-" + f.Name
		if strings.HasPrefix(toComplete, "--") || (toComplete == "-" && len(f.Name) > 1) {
			name = "--" + f.Name
		}
		if strings.HasPrefix(name, toComplete) {
			usage, _, _ := strings.Cut(f.Usage, "\n")
			c = append(c, cobra.CompletionWithDesc(name, usage))
		}
	})
	return c
}

// completeValue completes the value toComplete of a flag.
func completeValue(spec valueSpec, w words, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	switch spec.kind {
	case fileValue:
		return nil, cobra.ShellCompDirectiveDefault
	case dirValue:
		return nil, cobra.ShellCompDirectiveFilterDirs
	case choiceValue:
		return withPrefix(spec.choices, toComplete), cobra.ShellCompDirectiveNoFileComp
	case contextValue:
		// The contexts of the kubeconfig that the command would load. Only
		// the names: no cluster, user or credential data.
		names, err := preview.ContextNames(expandHome(w.values["kubeconfig"]))
		if err != nil {
			cobra.CompDebugln("konstapel completion: no kubeconfig contexts: the kubeconfig cannot be read", false)
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return withPrefix(names, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
	return nil, cobra.ShellCompDirectiveNoFileComp
}

// statusNames returns the names of the ComplianceBindings or AssessmentRuns
// that start with toComplete. It sends one list request with the client of
// the status command (usercmd.NewStatusReader) and the kubeconfig and
// context of the command line: no other credentials and no in-cluster
// fallback. The request reads at most nameListLimit objects within
// nameTimeout or a shorter --request-timeout. Any failure, such as an
// unknown context, a denied list or a timeout, gives no names.
func statusNames(ctx context.Context, view usercmd.StatusView, values map[string]string, toComplete string) []cobra.Completion {
	timeout := nameTimeout
	if v, ok := values["request-timeout"]; ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			// The command rejects this value and sends no request.
			return nil
		}
		timeout = min(timeout, d)
	}
	reader, err := usercmd.NewStatusReader(expandHome(values["kubeconfig"]), values["context"], timeout, completionUserAgent)
	if err != nil {
		cobra.CompDebugln("konstapel completion: no names: the kubeconfig or context cannot be used", false)
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The list runs in its own goroutine so that a credential plugin or a
	// connection that ignores the deadline cannot keep the shell waiting.
	found := make(chan []string, 1)
	go func() {
		var names []string
		var err error
		switch view {
		case usercmd.StatusBinding:
			l := &v1alpha1.ComplianceBindingList{}
			if err = reader.List(ctx, l, client.Limit(nameListLimit)); err == nil {
				for i := range l.Items {
					names = append(names, l.Items[i].Name)
				}
			}
		case usercmd.StatusRun:
			l := &v1alpha1.AssessmentRunList{}
			if err = reader.List(ctx, l, client.Limit(nameListLimit)); err == nil {
				for i := range l.Items {
					names = append(names, l.Items[i].Name)
				}
			}
		}
		if err != nil {
			names = nil
		}
		found <- names
	}()
	select {
	case names := <-found:
		if names == nil {
			cobra.CompDebugln("konstapel completion: no names: the list request failed", false)
		}
		slices.Sort(names)
		return withPrefix(slices.Compact(names), toComplete)
	case <-ctx.Done():
		cobra.CompDebugln("konstapel completion: no names: the time limit is reached", false)
		return nil
	}
}

// withPrefix returns the candidates that start with prefix. A candidate can
// have a description after a tab.
func withPrefix(candidates []string, prefix string) []cobra.Completion {
	var c []cobra.Completion
	for _, s := range candidates {
		name, _, _ := strings.Cut(s, "\t")
		if strings.HasPrefix(name, prefix) {
			c = append(c, s)
		}
	}
	return c
}

// expandHome expands a leading "~/" as a shell does for the command. The
// completion gets the words before the shell expands them.
func expandHome(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return path
}
