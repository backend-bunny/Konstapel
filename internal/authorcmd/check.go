package authorcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baseline"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const validateUsage = `Usage: konstapel bundle validate [DIR]

Validate the bundle project in DIR (default: the current directory) without
a cluster or the network. The command checks bundle.yaml, the policies,
the parameter schemas, the fixtures of each check, the OSCAL documents, the
import lock and the mappings:

  - Each policy is one ValidatingPolicy with exactly one validation and one
    check, and reads its parameters only from variables.params.
  - Each policy has tests/<policy>/tests.yaml with named configurations,
    at least one resource that must pass and one that must fail, and, for
    a policy with a parameter schema, parameter values that the schema
    must refuse.
  - The parameters of each configuration are valid with their defaults,
    and each configuration renders as the controller renders it.
  - No unresolved mapping placeholder is left.
  - The import lock agrees with the local copies. The installed OSCAL
    resolver (oscal-cli ` + oscalresolve.SupportedVersion + `) resolves the profile of each
    baseline offline, and the mappings name controls and statements of the
    resolved catalog.

The command also reports if test-result.json is current. It does not run
Kyverno: "konstapel bundle test" does.

Exit status:
  0  the project is valid
  1  invalid flags, or the project is not valid

Flags:
`

const testUsage = `Usage: konstapel bundle test [DIR]

Test the checks of the bundle project in DIR (default: the current
directory) with their fixtures. The command validates the policies and the
fixtures as "konstapel bundle validate" does, renders each policy with the
effective parameters of each configuration, as the controller renders it,
and evaluates the resources with the installed Kyverno CLI. It needs
exactly Kyverno CLI ` + fixtures.KyvernoVersion + ` in PATH and does not download it. It uses
no cluster and no network.

The command writes the result to test-result.json, also when a check does
not give its expected result. The result records the SHA-256 of every
input file and rendered policy and the Kyverno CLI version. A
distributable build accepts only a passed result for the current inputs.

Local results show how the pinned Kyverno CLI evaluates the rendered
policies. They do not show admission permissions, background reports or
the results of a Kyverno installation in a cluster.

Exit status:
  0  every resource has its expected result
  1  invalid flags, an invalid project, a missing or unsupported Kyverno
     CLI, or a resource without its expected result

Flags:
`

// projectDir parses the flags of a command that takes an optional project
// directory. It returns the directory, or the exit status when the
// command must stop.
func projectDir(env usercmd.Env, name, usageText string, args []string) (string, int, bool) {
	fs := flag.NewFlagSet("konstapel bundle "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	usage := func(w io.Writer) {
		fmt.Fprint(w, usageText)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(env.Stdout)
			return "", 0, false
		}
		fmt.Fprintf(env.Stderr, "konstapel bundle %s: %v\n\n", name, err)
		usage(env.Stderr)
		return "", 1, false
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(env.Stderr, "konstapel bundle %s: name at most one project directory\n\n", name)
		usage(env.Stderr)
		return "", 1, false
	}
	if fs.NArg() == 1 {
		return fs.Arg(0), 0, true
	}
	return ".", 0, true
}

func validateCmd(ctx context.Context, env usercmd.Env, args []string) int {
	dir, code, ok := projectDir(env, "validate", validateUsage, args)
	if !ok {
		return code
	}
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "konstapel bundle validate: %v\nThe project is not valid.\n", err)
		return 1
	}
	project, err := bundle.LoadProject(dir)
	if err != nil {
		return fail(err)
	}
	var problems []error
	plan, err := fixtures.Prepare(dir)
	if err != nil {
		problems = append(problems, err)
	}
	if err := project.CheckDistributable(); err != nil {
		problems = append(problems, err)
	}
	baselines, err := baseline.Build(ctx, dir, project.Definition, oscalresolve.Resolver{})
	if err != nil {
		problems = append(problems, err)
	}
	if len(problems) > 0 {
		return fail(errors.Join(problems...))
	}
	def := plan.Definition
	fmt.Fprintf(env.Stdout, "Bundle project %s %s in %s:\n", def.Name, def.Version, dir)
	for _, pp := range plan.Policies {
		resources := 0
		for _, cp := range pp.Configurations {
			resources += len(cp.Cases)
		}
		fmt.Fprintf(env.Stdout, "  policy %s: check %s, %d configurations, %d resources, %d invalid-parameter fixtures\n",
			pp.Name, pp.RuleID, len(pp.Configurations), resources, len(pp.Invalid))
	}
	for _, b := range baselines {
		fmt.Fprintf(env.Stdout, "  baseline %s: profile %s resolved, %d mappings in %s\n", b.Name, b.Profile, len(b.Mappings), strings.Join(b.MappingPaths, ", "))
	}
	fmt.Fprintf(env.Stdout, "Fixture result: %s\n", resultStatus(dir, plan))
	fmt.Fprint(env.Stdout, "The project is valid.\n")
	return 0
}

// resultStatus describes the fixture result of the project for the plan.
func resultStatus(dir string, plan *fixtures.Plan) string {
	r, err := fixtures.ReadResult(dir)
	if err == nil {
		err = fixtures.Compare(plan, r)
	}
	switch {
	case err == nil:
		return fixtures.ResultFile + " is current and passed."
	case errors.Is(err, fixtures.ErrNoResult):
		return fixtures.ResultFile + " does not exist. Run konstapel bundle test."
	default:
		return strings.ReplaceAll(err.Error(), "\n", "\n  ")
	}
}

func testCmd(ctx context.Context, env usercmd.Env, args []string) int {
	dir, code, ok := projectDir(env, "test", testUsage, args)
	if !ok {
		return code
	}
	plan, err := fixtures.Prepare(dir)
	if err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle test: %v\nNo test ran. %s was not changed.\n", err, fixtures.ResultFile)
		return 1
	}
	kyverno := fixtures.Kyverno{}
	if _, err := kyverno.Check(ctx); err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle test: %v\nNo test ran. %s was not changed.\n", err, fixtures.ResultFile)
		return 1
	}
	def := plan.Definition
	fmt.Fprintf(env.Stdout, "Testing bundle project %s %s in %s with Kyverno CLI %s:\n", def.Name, def.Version, dir, fixtures.KyvernoVersion)
	progress := func(pp fixtures.PolicyPlan, cp fixtures.ConfigurationPlan, outcomes []fixtures.Outcome) {
		fmt.Fprintf(env.Stdout, "  policy %s, configuration %s:\n", pp.Name, cp.Name)
		for i, c := range cp.Cases {
			o := outcomes[i]
			mark := "ok  "
			detail := ""
			if o.Result != c.Expected {
				mark = "FAIL"
				detail = fmt.Sprintf(": expected %s, got %s (%s)", c.Expected, o.Result, o.Reason)
			}
			fmt.Fprintf(env.Stdout, "    %s %-4s %s (%s#%d)%s\n", mark, c.Expected, c.Resource(), c.File, c.Document, detail)
		}
	}
	result, err := fixtures.Run(ctx, plan, kyverno, progress)
	if err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle test: %v\n%s was not changed.\n", err, fixtures.ResultFile)
		return 1
	}
	for _, pp := range plan.Policies {
		for _, v := range pp.Invalid {
			fmt.Fprintf(env.Stdout, "  policy %s, invalid parameters %s: refused\n", pp.Name, v.Name)
		}
	}
	if err := fixtures.WriteResult(dir, result); err != nil {
		fmt.Fprintf(env.Stderr, "konstapel bundle test: write %s: %v\n", fixtures.ResultFile, err)
		return 1
	}
	if !result.Passed {
		fmt.Fprintf(env.Stdout, "Wrote %s: failed. A resource does not have its expected result.\n", fixtures.ResultFile)
		return 1
	}
	fmt.Fprintf(env.Stdout, "Wrote %s: passed.\n", fixtures.ResultFile)
	return 0
}
