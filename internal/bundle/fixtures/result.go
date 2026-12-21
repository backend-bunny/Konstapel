package fixtures

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// ResultFile is the fixture result in the project directory.
const ResultFile = "test-result.json"

// MaxResultBytes bounds a fixture result.
const MaxResultBytes = 16 << 20

// Errors of CheckResult.
var (
	// ErrNoResult: the project has no fixture result.
	ErrNoResult = errors.New("no fixture result")
	// ErrStaleResult: the result is for other inputs, rendered policies
	// or another Kyverno CLI version.
	ErrStaleResult = errors.New("stale fixture result")
	// ErrFailedResult: the result records a failed test.
	ErrFailedResult = errors.New("failed fixture result")
)

// Result is a fixture result (bundle.TestResultFormatV1). It binds the
// outcome of a test run to everything that the outcome depends on: the
// bytes of every input file, the parameter contract, the effective
// parameters and the rendered policy of each configuration, and the Kyverno
// CLI version. It records no time, duration, host or absolute path, so the
// same inputs and outcomes give the same bytes.
type Result struct {
	Format string `json:"format"`
	Bundle struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"bundle"`
	// ParameterContract is the contract that rendered the policies.
	ParameterContract string `json:"parameterContract"`
	// Kyverno is the Kyverno CLI version that evaluated the resources.
	Kyverno string `json:"kyverno"`
	// Inputs are bundle.yaml and every file below policies/, schemas/ and
	// tests/, in path order.
	Inputs   []Input        `json:"inputs"`
	Policies []PolicyResult `json:"policies"`
	// Passed is true when every case has its expected result.
	Passed bool `json:"passed"`
}

// PolicyResult is the result of one policy.
type PolicyResult struct {
	Name    string `json:"name"`
	RuleID  string `json:"ruleID"`
	CheckID string `json:"checkID"`
	// Source is the SHA-256 of the policy file.
	Source            string                `json:"source"`
	Configurations    []ConfigurationResult `json:"configurations"`
	InvalidParameters []InvalidResult       `json:"invalidParameters,omitempty"`
}

// ConfigurationResult is the result of one configuration.
type ConfigurationResult struct {
	Name       string `json:"name"`
	Parameters string `json:"parameters,omitempty"`
	// Effective is the SHA-256 of the canonical JSON of the effective
	// parameters, if the policy has a parameter schema.
	Effective string `json:"effective,omitempty"`
	// Policy is the name of the rendered policy, and Rendered the SHA-256
	// of its JSON.
	Policy   string       `json:"policy"`
	Rendered string       `json:"rendered"`
	Cases    []CaseResult `json:"cases"`
}

// CaseResult is the result of one resource.
type CaseResult struct {
	File     string `json:"file"`
	Document int    `json:"document"`
	Resource string `json:"resource"`
	Expected string `json:"expected"`
	// Result is the result that Kyverno reported: pass, fail, excluded or
	// error. The case passes when it is Expected.
	Result string `json:"result"`
	// Reason is the reason of the Kyverno report when Result is not
	// Expected.
	Reason string `json:"reason,omitempty"`
}

// InvalidResult is the result of one invalid-parameter fixture: the error
// with which the contract refused the values.
type InvalidResult struct {
	Name       string `json:"name"`
	Parameters string `json:"parameters"`
	Rejection  string `json:"rejection"`
}

// newResult is the result of plan with the given outcomes (nil for a
// result to compare, with the outcomes left empty).
func newResult(p *Plan, kyverno string, outcomes [][][]Outcome) *Result {
	r := &Result{Format: bundle.TestResultFormatV1, ParameterContract: parameters.ContractV1, Kyverno: kyverno, Inputs: p.Inputs, Passed: true}
	r.Bundle.Name, r.Bundle.Version = p.Definition.Name, p.Definition.Version
	sums := map[string]string{}
	for _, in := range p.Inputs {
		sums[in.Path] = in.SHA256
	}
	for i, pp := range p.Policies {
		pr := PolicyResult{Name: pp.Name, RuleID: pp.RuleID, CheckID: pp.CheckID, Source: sums[pp.Path]}
		for j, cp := range pp.Configurations {
			cr := ConfigurationResult{Name: cp.Name, Parameters: cp.Parameters, Policy: cp.PolicyName, Rendered: hexSum(cp.Rendered)}
			if cp.Effective != nil {
				cr.Effective = hexSum(cp.Effective)
			}
			for k, c := range cp.Cases {
				cs := CaseResult{File: c.File, Document: c.Document, Resource: c.Resource(), Expected: c.Expected}
				if outcomes != nil {
					o := outcomes[i][j][k]
					cs.Result = o.Result
					if o.Result != c.Expected {
						cs.Reason = o.Reason
						r.Passed = false
					}
				}
				cr.Cases = append(cr.Cases, cs)
			}
			pr.Configurations = append(pr.Configurations, cr)
		}
		for _, v := range pp.Invalid {
			pr.InvalidParameters = append(pr.InvalidParameters, InvalidResult{Name: v.Name, Parameters: v.Parameters, Rejection: v.Rejection})
		}
		r.Policies = append(r.Policies, pr)
	}
	return r
}

// Encode returns the canonical bytes of the result: indented JSON in the
// member order of the types, with a final newline.
func (r *Result) Encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// ParseResult strictly decodes a fixture result: the format
// bundle.TestResultFormatV1 by name, no unknown or repeated member, no
// trailing data, and the canonical encoding.
func ParseResult(raw []byte) (*Result, error) {
	if len(raw) > MaxResultBytes {
		return nil, fmt.Errorf("%d bytes is more than the limit of %d", len(raw), MaxResultBytes)
	}
	if err := bundle.NoDuplicateJSONKeys(raw); err != nil {
		return nil, err
	}
	var head struct {
		Format string `json:"format"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&head); err != nil {
		return nil, err
	}
	if head.Format != bundle.TestResultFormatV1 {
		return nil, fmt.Errorf("%w %q: this reader reads %q", bundle.ErrUnsupportedFormat, head.Format, bundle.TestResultFormatV1)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r Result
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON document")
	}
	enc, err := r.Encode()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(enc, raw) {
		return nil, errors.New("the result is not in the canonical form that konstapel bundle test writes; do not edit it")
	}
	return &r, nil
}

// WriteResult writes the result to ResultFile in dir. It replaces the file
// in one step (a temporary file and a rename), and refuses a symbolic link
// or a file that is not regular at that path.
func WriteResult(dir string, r *Result) error {
	enc, err := r.Encode()
	if err != nil {
		return err
	}
	target := filepath.Join(dir, ResultFile)
	if info, err := os.Lstat(target); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file; remove it", target)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(dir, "."+ResultFile+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(enc); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

// ReadResult reads ResultFile of the project in dir. A missing file is
// ErrNoResult.
func ReadResult(dir string) (*Result, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open bundle project: %w", err)
	}
	defer root.Close()
	raw, err := readFile(root, ResultFile, MaxResultBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s does not exist; run konstapel bundle test", ErrNoResult, ResultFile)
	}
	if err != nil {
		return nil, err
	}
	r, err := ParseResult(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ResultFile, err)
	}
	return r, nil
}

// CheckResult is the fixture gate of a distributable build. It prepares
// the project in dir again (Prepare: the current inputs, policies,
// effective parameters and rendered policies of this Konstapel build) and
// accepts the recorded result only when it is for exactly these, for
// KyvernoVersion, and passed. It runs no tool. The error wraps
// ErrNoResult, ErrStaleResult or ErrFailedResult, or is a Prepare error.
func CheckResult(_ context.Context, dir string) (*Result, error) {
	got, err := ReadResult(dir)
	if err != nil {
		return nil, err
	}
	p, err := Prepare(dir)
	if err != nil {
		return nil, err
	}
	if err := Compare(p, got); err != nil {
		return got, err
	}
	return got, nil
}

// Compare checks a recorded result against the plan of the current
// project. It names the first differences.
func Compare(p *Plan, got *Result) error {
	want := newResult(p, KyvernoVersion, nil)
	var diffs []string
	add := func(format string, a ...any) {
		if len(diffs) < 16 {
			diffs = append(diffs, fmt.Sprintf(format, a...))
		}
	}
	if got.Bundle != want.Bundle {
		add("the bundle is %s %s, the result is for %s %s", want.Bundle.Name, want.Bundle.Version, got.Bundle.Name, got.Bundle.Version)
	}
	if got.ParameterContract != want.ParameterContract {
		add("the parameter contract is %s, the result is for %s", want.ParameterContract, got.ParameterContract)
	}
	if got.Kyverno != want.Kyverno {
		add("this Konstapel build supports Kyverno CLI %s, the result is from %s", want.Kyverno, got.Kyverno)
	}
	diffInputs(want.Inputs, got.Inputs, add)
	// The outcomes are not part of the comparison: blank them in a copy.
	blank := make([]PolicyResult, len(got.Policies))
	for i, pr := range got.Policies {
		pr.Configurations = slices.Clone(pr.Configurations)
		for j, cr := range pr.Configurations {
			cr.Cases = slices.Clone(cr.Cases)
			for k := range cr.Cases {
				cr.Cases[k].Result, cr.Cases[k].Reason = "", ""
			}
			pr.Configurations[j] = cr
		}
		blank[i] = pr
	}
	if len(diffs) == 0 {
		wantJSON, _ := json.Marshal(want.Policies)
		gotJSON, _ := json.Marshal(blank)
		if !bytes.Equal(wantJSON, gotJSON) {
			diffPolicies(want.Policies, blank, add)
		}
	}
	if len(diffs) > 0 {
		return fmt.Errorf("%w: %s is not for the current project; run konstapel bundle test again:\n  %s",
			ErrStaleResult, ResultFile, strings.Join(diffs, "\n  "))
	}
	var failed []string
	passed := true
	for _, pr := range got.Policies {
		for _, cr := range pr.Configurations {
			for _, cs := range cr.Cases {
				if cs.Result != cs.Expected {
					passed = false
					failed = append(failed, fmt.Sprintf("policy %s, configuration %s: %s (%s#%d): expected %s, got %s", pr.Name, cr.Name, cs.Resource, cs.File, cs.Document, cs.Expected, cs.Result))
				}
			}
		}
	}
	if passed != got.Passed {
		return fmt.Errorf("%w: %s records passed %t, but its cases say %t", ErrStaleResult, ResultFile, got.Passed, passed)
	}
	if !passed {
		if len(failed) > 16 {
			failed = append(failed[:16], fmt.Sprintf("and %d more", len(failed)-16))
		}
		return fmt.Errorf("%w: %s records failed cases:\n  %s", ErrFailedResult, ResultFile, strings.Join(failed, "\n  "))
	}
	return nil
}

func diffInputs(want, got []Input, add func(string, ...any)) {
	w, g := map[string]string{}, map[string]string{}
	for _, in := range want {
		w[in.Path] = in.SHA256
	}
	for _, in := range got {
		g[in.Path] = in.SHA256
	}
	for _, in := range want {
		switch sum, ok := g[in.Path]; {
		case !ok:
			add("%s is new", in.Path)
		case sum != in.SHA256:
			add("%s changed", in.Path)
		}
	}
	for _, in := range got {
		if _, ok := w[in.Path]; !ok {
			add("%s was removed", in.Path)
		}
	}
	if len(want) == len(got) && !slices.Equal(want, got) {
		add("the input list is not in path order")
	}
}

func diffPolicies(want, got []PolicyResult, add func(string, ...any)) {
	gp := map[string]PolicyResult{}
	for _, pr := range got {
		gp[pr.Name] = pr
	}
	for _, w := range want {
		g, ok := gp[w.Name]
		if !ok {
			add("policy %s has no result", w.Name)
			continue
		}
		gc := map[string]ConfigurationResult{}
		for _, c := range g.Configurations {
			gc[c.Name] = c
		}
		for _, wc := range w.Configurations {
			c, ok := gc[wc.Name]
			switch {
			case !ok:
				add("policy %s: configuration %s has no result", w.Name, wc.Name)
			case c.Effective != wc.Effective:
				add("policy %s: configuration %s: the effective parameters changed", w.Name, wc.Name)
			case c.Rendered != wc.Rendered || c.Policy != wc.Policy:
				add("policy %s: configuration %s: the rendered policy changed (another renderer or policy source)", w.Name, wc.Name)
			}
		}
	}
	add("the recorded policies, configurations, cases or invalid-parameter fixtures differ from the current plan")
}
