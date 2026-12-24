package buildrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// MaxResultBytes bounds a fixture result.
const MaxResultBytes = 16 << 20

// ErrFailedResult: the fixture result records a failed test.
var ErrFailedResult = errors.New("failed fixture result")

// Input is one input file of a test run with its SHA-256.
type Input struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Result is a fixture result (bundle.TestResultFormatV1), which
// "konstapel bundle test" writes (package fixtures). It binds the outcome
// of a test run to everything that the outcome depends on: the bytes of
// every input file, the parameter contract, the effective parameters and
// the rendered policy of each configuration, and the Kyverno CLI version.
// It records no time, duration, host or absolute path, so the same inputs
// and outcomes give the same bytes.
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
