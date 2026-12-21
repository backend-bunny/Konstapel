// Package cli is the command tree of the native Konstapel CLI: the
// standalone konstapel program (cmd/konstapel) and the kubectl plugin
// (cmd/kubectl-konstapel) build their commands, root help and shell
// completion (complete.go) from the one Cobra tree of this package
// (add-kubectl-plugin design decision 7).
//
// The tree only selects a command. Each user command keeps its own parser,
// usage text, output and exit statuses in internal/usercmd: the leaves
// disable Cobra's flag parsing and pass the arguments after the command name
// unchanged, so the Go flag syntax (for example "-package DIR" and
// "--format=json"), the differing -o meanings of preview and evidence
// status, preview's "-h" on standard output with exit 0 and replay's "-h"
// with exit 1 are the same as before the tree. Cobra writes no error, usage
// or other text: every message comes from this package or from the command.
//
// The first argument selects the command, as before the tree. A flag before
// the command name (other than the root help and version flags) is an
// unknown command; Cobra would otherwise skip it and run the command after
// it. An unknown command never reaches a service or provider startup.
//
// The runtime image (cmd/konstapel-service) must not link this package or
// Cobra through it; cmd/konstapel-service/boundary_test.go checks this.
package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

// Command is a command of an entry point that this package does not own: a
// service or prototype command of the standalone program.
type Command struct {
	// Name is the command name, the first argument.
	Name string
	// Short is the one-line description in the root help.
	Short string
}

// Service are the standalone-only service and prototype commands.
type Service struct {
	// Commands are listed in the root help in this order.
	Commands []Command
	// Run runs one of the Commands, or no command when args is empty, and
	// returns the exit status. args[0] is the command name.
	Run func(ctx context.Context, env usercmd.Env, args []string) int
}

// Authoring are the standalone-only bundle authoring commands
// (enable-independent-bundle-authoring). The package that runs them
// (internal/authorcmd) is not imported here, so that the kubectl plugin,
// which links this package, does not contain them.
type Authoring struct {
	// Commands are listed in the root help in this order.
	Commands []Command
	// Run runs one of the Commands and returns the exit status. args[0] is
	// the command name.
	Run func(ctx context.Context, env usercmd.Env, args []string) int
}

// Options select the commands of an entry point.
type Options struct {
	// Service adds the standalone service and prototype commands; nil
	// (the kubectl plugin) leaves only the user commands.
	Service *Service
	// Authoring adds the standalone bundle authoring commands; nil (the
	// kubectl plugin) adds none.
	Authoring *Authoring
}

// userCommands are the shared user commands in root help order, with their
// one-line description.
var userCommands = []Command{
	{"preview", "preview a change of a compliance configuration against a cluster"},
	{"evidence", "register, upload, download and show supporting evidence"},
	{"replay", "re-evaluate a retained package offline"},
	{"status", "show recorded binding and run status (read-only)"},
}

// versionCommand is the version command, after the user commands.
var versionCommand = Command{"version", "print the version"}

// completionCommand prints a shell completion script. Only the standalone
// program has it: kubectl completes the plugin through the adapter
// kubectl_complete-konstapel, which calls the hidden __complete command of
// the plugin.
var completionCommand = Command{"completion", "print the Bash or Zsh completion script"}

// Execute runs the command that args (the arguments after the program
// name) select and returns the process exit status.
//
//   - No arguments: the plugin writes the root help to env.Stderr and exits
//     1; the standalone program runs Service.Run with no arguments (its
//     usage error, exit 1).
//   - "-h", "--help" or "help" (with any further arguments): the root help on
//     env.Stdout, exit 0.
//   - "version" or "--version" (with any further arguments): the version
//     text on env.Stdout, exit 0.
//   - A user command: the internal/usercmd command with the remaining
//     arguments and its own output and exit status.
//   - A service or prototype command (standalone only): Service.Run.
//   - Any other first argument: "<name>: unknown command" and the root help
//     on env.Stderr, exit 1, before any startup.
func Execute(ctx context.Context, env usercmd.Env, args []string, opts Options) int {
	r := newRoot(env, opts)
	if len(args) == 0 {
		if opts.Service != nil {
			return opts.Service.Run(ctx, env, nil)
		}
		fmt.Fprint(env.Stderr, r.help())
		return 1
	}
	switch args[0] {
	case "-h", "--help":
		fmt.Fprint(env.Stdout, r.help())
		return 0
	case "--version":
		fmt.Fprint(env.Stdout, usercmd.VersionText(env))
		return 0
	}
	if strings.HasPrefix(args[0], "-") {
		return r.unknown(args[0])
	}
	r.cmd.SetArgs(args)
	if err := r.cmd.ExecuteContext(ctx); err != nil {
		// The tree runs commands with Run, not RunE, and parses no flags,
		// so an error here is Cobra's own; report it like a usage error.
		fmt.Fprintf(env.Stderr, "%s: %v\n", r.name, err)
		return 1
	}
	return r.code
}

// root is one invocation of the tree.
type root struct {
	cmd *cobra.Command
	env usercmd.Env
	// name is the invocation name, for example "kubectl konstapel".
	name string
	// code is the exit status of the command that ran.
	code int
	// user, authoring and service are the leaves of the tree in root help
	// order: the user commands and version, then the standalone authoring
	// commands, then the standalone service and prototype commands.
	user, authoring, service []*cobra.Command
}

func newRoot(env usercmd.Env, opts Options) *root {
	r := &root{env: env, name: env.Name}
	if r.name == "" {
		r.name = "konstapel"
	}
	r.cmd = &cobra.Command{
		Use: r.name,
		// The root receives the arguments of no known command: report an
		// unknown command. Flags are not parsed (see Execute).
		Args:               cobra.ArbitraryArgs,
		DisableFlagParsing: true,
		SilenceErrors:      true,
		SilenceUsage:       true,
		CompletionOptions: cobra.CompletionOptions{
			// The standalone program has its own "completion bash|zsh"
			// command (completionUsage); the plugin has none.
			DisableDefaultCmd: true,
		},
		// No operand of the root is a command or a file.
		ValidArgsFunction: cobra.NoFileCompletions,
		Run: func(_ *cobra.Command, args []string) {
			if len(args) == 0 {
				// Unreachable: Execute handles no arguments.
				r.code = r.unknown("")
				return
			}
			r.code = r.unknown(args[0])
		},
	}
	r.cmd.SetIn(env.Stdin)
	r.cmd.SetOut(env.Stdout)
	r.cmd.SetErr(env.Stderr)
	r.cmd.SetHelpFunc(func(*cobra.Command, []string) { fmt.Fprint(env.Stdout, r.help()) })
	r.cmd.SetUsageFunc(func(*cobra.Command) error { return nil })
	r.cmd.SetHelpCommand(&cobra.Command{
		Use:                "help",
		Short:              "show this help",
		DisableFlagParsing: true,
		ValidArgsFunction:  cobra.NoFileCompletions,
		Run: func(*cobra.Command, []string) {
			fmt.Fprint(env.Stdout, r.help())
			r.code = 0
		},
	})
	for _, c := range userCommands {
		run, ok := usercmd.Lookup(c.Name)
		if !ok {
			panic("cli: " + c.Name + " is not a user command")
		}
		leaf := r.add(c, func(ctx context.Context, args []string) int { return run(ctx, env, args) })
		leaf.ValidArgsFunction = completeUser(c.Name)
		r.user = append(r.user, leaf)
	}
	version := r.add(versionCommand, func(context.Context, []string) int {
		fmt.Fprint(env.Stdout, usercmd.VersionText(env))
		return 0
	})
	version.ValidArgsFunction = cobra.NoFileCompletions
	r.user = append(r.user, version)
	if a := opts.Authoring; a != nil {
		// Authoring commands keep the shell's file name completion: their
		// operands are files and directories.
		for _, c := range a.Commands {
			r.authoring = append(r.authoring, r.add(c, func(ctx context.Context, args []string) int {
				return a.Run(ctx, env, append([]string{c.Name}, args...))
			}))
		}
	}
	if s := opts.Service; s != nil {
		completion := r.add(completionCommand, r.completion)
		completion.ValidArgsFunction = func(_ *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return withPrefix([]string{"bash", "zsh"}, toComplete), cobra.ShellCompDirectiveNoFileComp
		}
		r.user = append(r.user, completion)
		// Service and prototype commands keep the shell's file name
		// completion: the tree does not know their flags.
		for _, c := range s.Commands {
			r.service = append(r.service, r.add(c, func(ctx context.Context, args []string) int {
				return s.Run(ctx, env, append([]string{c.Name}, args...))
			}))
		}
	}
	return r
}

// add adds a leaf command that receives its arguments unparsed.
func (r *root) add(c Command, run func(ctx context.Context, args []string) int) *cobra.Command {
	leaf := &cobra.Command{
		Use:                c.Name,
		Short:              c.Short,
		DisableFlagParsing: true,
		SilenceErrors:      true,
		SilenceUsage:       true,
		Run: func(cmd *cobra.Command, args []string) {
			r.code = run(cmd.Context(), args)
		},
	}
	r.cmd.AddCommand(leaf)
	return leaf
}

// completionUsage is the help of the completion command.
const completionUsage = `Usage: %[1]s completion bash|zsh

Print the shell completion script of %[1]s on standard output.

  Bash: source <(%[1]s completion bash)
  Zsh:  source <(%[1]s completion zsh)    (after compinit)

Completion of commands, flags, flag values and kubeconfig contexts reads only
local files. Completion of the NAME of "status binding NAME" and "status run
NAME" sends one list request with the kubeconfig and context of the command
line. When the request fails or is denied, it offers no names.
`

// completion runs "completion bash|zsh": the script on standard output
// and exit status 0; "-h", "--help" or "help": the help on standard output
// and exit status 0; other arguments: the help on standard error and exit
// status 1.
func (r *root) completion(_ context.Context, args []string) int {
	var err error
	switch {
	case len(args) == 1 && args[0] == "bash":
		err = r.cmd.GenBashCompletionV2(r.env.Stdout, true)
	case len(args) == 1 && args[0] == "zsh":
		err = r.cmd.GenZshCompletion(r.env.Stdout)
	case len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help"):
		fmt.Fprintf(r.env.Stdout, completionUsage, r.name)
		return 0
	default:
		fmt.Fprintf(r.env.Stderr, "%s completion: name one shell, bash or zsh\n\n"+completionUsage, r.name)
		return 1
	}
	if err != nil {
		fmt.Fprintf(r.env.Stderr, "%s completion: writing the script: %v\n", r.name, err)
		return 1
	}
	return 0
}

// unknown reports an unknown command and returns exit status 1.
func (r *root) unknown(arg string) int {
	fmt.Fprintf(r.env.Stderr, "%s: unknown command %q\n\n%s", r.name, arg, r.help())
	return 1
}

// help is the root help. It lists the leaves of the tree.
func (r *root) help() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: %s <command> [flags]\n\nCommands:\n", r.name)
	writeCommands(&b, r.user)
	if len(r.authoring) > 0 {
		b.WriteString("\nBundle authoring commands:\n")
		writeCommands(&b, r.authoring)
	}
	if len(r.service) > 0 {
		b.WriteString("\nService and prototype commands:\n")
		writeCommands(&b, r.service)
	}
	fmt.Fprintf(&b, "\nRun \"%s <command> -h\" for the flags of a command.\n", r.name)
	return b.String()
}

// writeCommands writes one aligned line for each command.
func writeCommands(w io.Writer, cmds []*cobra.Command) {
	width := 0
	for _, c := range cmds {
		width = max(width, len(c.Name()))
	}
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-*s  %s\n", width, c.Name(), c.Short)
	}
}
