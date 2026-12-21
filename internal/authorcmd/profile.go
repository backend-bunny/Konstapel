package authorcmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle/profilegen"
	"github.com/backend-bunny/Konstapel/internal/usercmd"
)

const profileUsage = `Usage: konstapel bundle profile --digest DIGEST --baseline NAME [flags] LAYOUT

Generate a ComplianceProfile proposal for the built bundle in the OCI image
layout LAYOUT (the output of "konstapel bundle build"). The command uses no
cluster and no network. It does not apply the profile and it does not
create a ComplianceBinding.

--digest must be the manifest digest of LAYOUT: the profile pins it in
spec.bundle.digest. --baseline names one named baseline of the bundle: the
profile records it in spec.baseline. Konstapel does not select a baseline.

Without --policy, the proposal selects each check that the baseline maps
now, and lists each one by name. A later bundle version does not add a
check to the profile. With --policy, the proposal selects only the named
checks. Each one must have a mapping in the baseline.

--values names a YAML or JSON file with the parameter values of the
selected checks, for example:

  require-team-label:
    team: payments

The proposal contains the effective values of each check with a parameter
schema: the supplied values and the defaults of the schema. A required
value without a default stops the generation. The message gives the check
and the path of the value. The command does not write a value for you.

Exception eligibility is Forbidden for each check. The mode (Audit or
Deny) and the namespaces are settings of a ComplianceBinding. Write the
binding separately.

The proposal goes to standard output, or to the new file of --out. The
summary goes to standard error, or to standard output with --out.

Exit status:
  0  the proposal was generated
  1  invalid flags, or no proposal was generated

Flags:
`

func profileCmd(env usercmd.Env, args []string) int {
	fs := flag.NewFlagSet("konstapel bundle profile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	digest := fs.String("digest", "", "manifest digest of the layout, sha256:<64 hex> (required)")
	baseline := fs.String("baseline", "", "named baseline of the bundle (required)")
	var policies files
	fs.Var(&policies, "policy", "select only this check (repeatable; default: each check that the baseline maps)")
	values := fs.String("values", "", "YAML or JSON file with the parameter values of each selected check")
	name := fs.String("name", "", "metadata.name of the profile (default: <bundle>-<baseline>)")
	out := fs.String("out", "", "write the proposal to this new file (default: standard output)")
	usage := func(w io.Writer) {
		fmt.Fprint(w, profileUsage)
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(env.Stdout)
			return 0
		}
		fmt.Fprintf(env.Stderr, "konstapel bundle profile: %v\n\n", err)
		usage(env.Stderr)
		return 1
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(env.Stderr, "konstapel bundle profile: name exactly one OCI image layout\n\n")
		usage(env.Stderr)
		return 1
	}
	for _, f := range [][2]string{{"--digest", *digest}, {"--baseline", *baseline}} {
		if flagName, v := f[0], f[1]; v == "" {
			fmt.Fprintf(env.Stderr, "konstapel bundle profile: %s is required\n\n", flagName)
			usage(env.Stderr)
			return 1
		}
	}
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "konstapel bundle profile: %s\nNo profile was generated.\n", strings.ReplaceAll(err.Error(), "\n", "\n  "))
		return 1
	}
	o := profilegen.Options{Layout: fs.Arg(0), Digest: *digest, Baseline: *baseline, Policies: policies, Name: *name}
	if *values != "" {
		raw, err := readBounded(*values, profilegen.MaxValuesBytes)
		if err != nil {
			return fail(fmt.Errorf("--values: %w", err))
		}
		if o.Values, err = profilegen.ParseValues(raw); err != nil {
			return fail(fmt.Errorf("--values %s: %w", *values, err))
		}
	}
	if *out != "" {
		if _, err := os.Lstat(*out); err == nil {
			return fail(fmt.Errorf("--out %s exists; the command writes only a new file", *out))
		}
	}
	r, err := profilegen.Generate(o)
	if err != nil {
		var p *profilegen.Problems
		if errors.As(err, &p) {
			return fail(fmt.Errorf("%d problems:\n%s", len(p.List), err))
		}
		return fail(err)
	}
	summary := env.Stderr
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return fail(err)
		}
		_, werr := f.Write(r.YAML)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(*out)
			return fail(werr)
		}
		summary = env.Stdout
	} else if _, err := env.Stdout.Write(r.YAML); err != nil {
		return fail(err)
	}
	fmt.Fprintf(summary, "Generated ComplianceProfile %s for bundle %s %s, baseline %s: %d selected checks.\n",
		r.Profile.Name, r.Bundle, r.Version, r.Profile.Spec.Baseline, len(r.Profile.Spec.Policies))
	if len(r.NotSelected) > 0 {
		fmt.Fprintf(summary, "  mapped by the baseline, not selected: %s\n", strings.Join(r.NotSelected, ", "))
	}
	if len(r.Unmapped) > 0 {
		fmt.Fprintf(summary, "  not mapped by the baseline: %s\n", strings.Join(r.Unmapped, ", "))
	}
	if *out != "" {
		fmt.Fprintf(summary, "Proposal: %s\n", *out)
	}
	fmt.Fprint(summary, "The profile is not applied. Review it, then apply it and write a ComplianceBinding for the mode and the namespaces.\n")
	return 0
}

// readBounded reads a regular file of at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s has more than %d bytes", path, limit)
	}
	return raw, nil
}
