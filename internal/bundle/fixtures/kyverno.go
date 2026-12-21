package fixtures

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// KyvernoTool is the executable that Kyverno looks up in PATH.
	KyvernoTool = "kyverno"
	// KyvernoVersion is the exact tested Kyverno CLI release. Keep it
	// equal to the kyverno package of devbox.json; a test checks it.
	KyvernoVersion = "1.19.2"
	// KyvernoDocs is where the installation instructions are.
	KyvernoDocs = "docs/policy-bundles.md#test-toolchain"

	// DefaultTimeout bounds one Kyverno invocation.
	DefaultTimeout = 5 * time.Minute
	// maxOutputBytes bounds the output of one invocation.
	maxOutputBytes = 8 << 20
	// maxDiagnosticBytes bounds tool output in an error message.
	maxDiagnosticBytes = 2048
	versionTimeout     = time.Minute
)

// ErrToolchain marks a missing, broken or unsupported Kyverno CLI.
var ErrToolchain = errors.New("Kyverno CLI toolchain")

// ErrNetwork marks a Kyverno run that tried to use the network.
var ErrNetwork = errors.New("network use during a fixture test")

// Kyverno runs the explicitly installed Kyverno CLI. The zero value looks
// up KyvernoTool in PATH and uses DefaultTimeout.
type Kyverno struct {
	// Path is the executable. Empty means KyvernoTool in PATH.
	Path string
	// Timeout bounds each invocation. Zero means DefaultTimeout.
	Timeout time.Duration
}

// Toolchain identifies the Kyverno CLI that ran.
type Toolchain struct {
	Version string
	// Path is local information; a result does not record it.
	Path string
}

func kyvernoHint() string {
	return fmt.Sprintf("install exactly the Kyverno CLI %s (the kyverno program of the Kyverno release v%s) in PATH; see %s. Konstapel does not download it",
		KyvernoVersion, KyvernoVersion, KyvernoDocs)
}

func (k Kyverno) timeout() time.Duration {
	if k.Timeout > 0 {
		return k.Timeout
	}
	return DefaultTimeout
}

var kyvernoVersionLine = regexp.MustCompile(`(?m)^Version: v?([0-9][0-9A-Za-z.+-]*)\s*$`)

// Check finds the Kyverno CLI and verifies its exact version. It runs only
// "kyverno version".
func (k Kyverno) Check(ctx context.Context) (Toolchain, error) {
	name := k.Path
	if name == "" {
		name = KyvernoTool
	}
	exe, err := exec.LookPath(name)
	if err != nil {
		return Toolchain{}, fmt.Errorf("%w: %s not found: %s", ErrToolchain, name, kyvernoHint())
	}
	home, err := os.MkdirTemp("", "konstapel-kyverno-")
	if err != nil {
		return Toolchain{}, err
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(ctx, min(k.timeout(), versionTimeout))
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "version")
	cmd.Env = toolEnv(home, "")
	var out bounded
	out.limit = maxDiagnosticBytes * 8
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return Toolchain{}, fmt.Errorf("%w: %s version failed: %v: %s; %s", ErrToolchain, exe, err, diagnostic(out.Bytes()), kyvernoHint())
	}
	m := kyvernoVersionLine.FindSubmatch(out.Bytes())
	if m == nil {
		return Toolchain{}, fmt.Errorf("%w: %s version: the output names no version: %s; %s", ErrToolchain, exe, diagnostic(out.Bytes()), kyvernoHint())
	}
	if v := string(m[1]); v != KyvernoVersion {
		return Toolchain{}, fmt.Errorf("%w: %s is Kyverno CLI %s, which is not supported: %s", ErrToolchain, exe, v, kyvernoHint())
	}
	return Toolchain{Version: KyvernoVersion, Path: exe}, nil
}

// Outcome is the result of one case as the Kyverno CLI reports it.
type Outcome struct {
	// Result is "pass" or "fail" when Kyverno evaluated the resource,
	// "excluded" when the policy does not apply to it, and "error" for
	// every other report.
	Result string
	// Reason is the reason of the Kyverno report ("Ok" when the result is
	// the expected result) and, for another result, its message.
	Reason string
}

// maxReasonBytes bounds the reason of an outcome.
const maxReasonBytes = 512

func clip(s string) string {
	if len(s) > maxReasonBytes {
		return s[:maxReasonBytes] + "…"
	}
	return s
}

// kyvernoRow is one row of "kyverno test -o json".
type kyvernoRow struct {
	ID       int    `json:"ID"`
	Policy   string `json:"POLICY"`
	Reason   string `json:"REASON"`
	Resource string `json:"RESOURCE"`
	Result   string `json:"RESULT"`
	Rule     string `json:"RULE"`
	Message  string `json:"Message"`
}

var (
	kyvernoSummary = regexp.MustCompile(`(?m)^Test Summary: ([0-9]+) tests passed and ([0-9]+) tests failed\s*$`)
	wantGot        = regexp.MustCompile(`^Want ([a-z]+), got ([a-z]+)$`)
	// httpBlocked is the error of the HTTP library of the Kyverno 1.19 CEL
	// environment for a refused request.
	httpBlocked = regexp.MustCompile(`request failed: .*(is blocked|blocked: IP)`)
)

// runConfiguration runs one rendered configuration with "kyverno test" in
// a new directory below work and returns the outcome of each case, in case
// order. Kyverno gets a private HOME, no KUBECONFIG, and a loopback
// sentinel as every proxy: a connection attempt through a proxy makes the
// run fail with ErrNetwork.
func (k Kyverno) runConfiguration(ctx context.Context, tc Toolchain, work string, cp ConfigurationPlan) ([]Outcome, error) {
	dir, err := os.MkdirTemp(work, "case-")
	if err != nil {
		return nil, err
	}
	var resources bytes.Buffer
	type group struct {
		kind, result string
		resources    []string
	}
	var groups []*group
	index := map[string]*group{}
	for i, c := range cp.Cases {
		if i > 0 {
			resources.WriteString("---\n")
		}
		resources.Write(c.JSON)
		resources.WriteString("\n")
		key := c.Kind + "\x00" + c.Expected
		g := index[key]
		if g == nil {
			g = &group{kind: c.Kind, result: c.Expected}
			index[key] = g
			groups = append(groups, g)
		}
		g.resources = append(g.resources, c.Namespace+"/"+c.Name)
	}
	results := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		results = append(results, map[string]any{
			"isValidatingPolicy": true, "policy": cp.PolicyName, "kind": g.kind, "resources": g.resources, "result": g.result,
		})
	}
	test, err := json.Marshal(map[string]any{
		"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test",
		"metadata":  map[string]any{"name": "konstapel-bundle-test"},
		"policies":  []string{"policy.yaml"},
		"resources": []string{"resources.yaml"},
		"results":   results,
	})
	if err != nil {
		return nil, err
	}
	for name, data := range map[string][]byte{"policy.yaml": cp.Rendered, "resources.yaml": resources.Bytes(), "kyverno-test.yaml": test} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return nil, err
		}
	}
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return nil, err
	}
	s, err := startSentinel()
	if err != nil {
		return nil, err
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(ctx, k.timeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, tc.Path, "test", ".", "--require-tests", "--remove-color", "--detailed-results", "-o", "json")
	cmd.Dir = dir
	cmd.Env = toolEnv(home, s.URL())
	var out, diag bounded
	out.limit, diag.limit = maxOutputBytes, maxOutputBytes
	cmd.Stdout, cmd.Stderr = &out, &diag
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	n, err := s.Count()
	if err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, fmt.Errorf("%w: the Kyverno CLI made %d connection attempts through the proxy; a policy under test must not use the network", ErrNetwork, n)
	}
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("kyverno test did not finish within %s", k.timeout())
	}
	if out.over {
		return nil, fmt.Errorf("kyverno test wrote more than %d bytes", maxOutputBytes)
	}
	text := append(append([]byte{}, out.Bytes()...), diag.Bytes()...)
	rows, err := parseRows(out.Bytes())
	if err != nil {
		return nil, fmt.Errorf("kyverno test: %v (%v): %s", err, runErr, diagnostic(text))
	}
	m := kyvernoSummary.FindSubmatch(out.Bytes())
	if m == nil {
		return nil, fmt.Errorf("kyverno test: no test summary (%v): %s", runErr, diagnostic(text))
	}
	passed, _ := strconv.Atoi(string(m[1]))
	failed, _ := strconv.Atoi(string(m[2]))
	if passed+failed != len(rows) || len(rows) != len(cp.Cases) {
		return nil, fmt.Errorf("kyverno test reported %d results (%d passed, %d failed) for %d resources: %s",
			len(rows), passed, failed, len(cp.Cases), diagnostic(text))
	}
	if (failed == 0) != (runErr == nil) {
		return nil, fmt.Errorf("kyverno test: %d failed tests, but the exit status is %v: %s", failed, runErr, diagnostic(text))
	}
	byResource := map[string]kyvernoRow{}
	for _, r := range rows {
		if _, dup := byResource[r.Resource]; dup {
			return nil, fmt.Errorf("kyverno test reported %s more than one time", r.Resource)
		}
		if r.Policy != cp.PolicyName {
			return nil, fmt.Errorf("kyverno test reported the policy %q, not %q", r.Policy, cp.PolicyName)
		}
		// Kyverno refuses an HTTP connection to a loopback address, so a
		// request through the sentinel proxy fails in the policy and
		// never reaches it. The message names the sentinel.
		// A request to a host name is refused before the proxy when
		// Kyverno cannot resolve the name or the name is a blocked
		// address.
		if strings.Contains(r.Message, s.ln.Addr().String()) || httpBlocked.MatchString(r.Message) {
			return nil, fmt.Errorf("%w: the policy tried to connect to the network while Kyverno evaluated %s: %s", ErrNetwork, r.Resource, clip(r.Message))
		}
		byResource[r.Resource] = r
	}
	outcomes := make([]Outcome, len(cp.Cases))
	for i, c := range cp.Cases {
		r, found := byResource[c.Resource()]
		if !found {
			return nil, fmt.Errorf("kyverno test reported no result for %s (%s#%d)", c.Resource(), c.File, c.Document)
		}
		outcomes[i] = outcomeOf(c.Expected, r)
	}
	return outcomes, nil
}

// outcomeOf interprets one Kyverno row. Only RESULT "Pass" with REASON
// "Ok" is the expected result: the Kyverno CLI also reports an excluded
// resource as RESULT "Pass" when the expected result is fail.
func outcomeOf(expected string, r kyvernoRow) Outcome {
	switch {
	case r.Result == "Pass" && r.Reason == "Ok":
		return Outcome{Result: expected, Reason: r.Reason}
	case r.Reason == "Excluded":
		return Outcome{Result: "excluded", Reason: "Excluded: the policy does not apply to the resource"}
	}
	reason := r.Reason
	if r.Message != "" {
		reason += ": " + r.Message
	}
	reason = clip(strings.ToValidUTF8(reason, "\ufffd"))
	if m := wantGot.FindStringSubmatch(r.Reason); m != nil && (m[2] == Pass || m[2] == Fail) {
		return Outcome{Result: m[2], Reason: reason}
	}
	return Outcome{Result: "error", Reason: reason}
}

// parseRows finds the JSON array of results in the output.
func parseRows(out []byte) ([]kyvernoRow, error) {
	i := bytes.Index(out, []byte("\n[\n"))
	if i < 0 {
		return nil, errors.New("the output has no JSON results")
	}
	dec := json.NewDecoder(bytes.NewReader(out[i+1:]))
	dec.DisallowUnknownFields()
	var rows []kyvernoRow
	if err := dec.Decode(&rows); err != nil {
		return nil, fmt.Errorf("the JSON results do not decode: %w", err)
	}
	return rows, nil
}

// toolEnv is the environment of the Kyverno CLI: the caller's environment
// without Kubernetes, registry and proxy settings, with a private HOME and,
// when proxy is set, proxy as every proxy.
func toolEnv(home, proxy string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(name) {
		case "HOME", "KUBECONFIG", "DOCKER_CONFIG", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
			"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "XDG_CACHE_HOME="+filepath.Join(home, ".cache"))
	if proxy != "" {
		for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			env = append(env, n+"="+proxy)
		}
	}
	return env
}

// sentinel is a loopback listener that counts connections. The Kyverno CLI
// uses it as every proxy, so an HTTP request to a host that is not a
// loopback address reaches it instead of the network.
type sentinel struct {
	ln      net.Listener
	mu      sync.Mutex
	count   int // every accepted connection, markers included
	markers int
	marked  chan struct{}
	done    chan struct{}
}

// markerByte starts a marker connection. A proxy client never sends it.
const markerByte = 0

func startSentinel() (*sentinel, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start the network sentinel: %w", err)
	}
	s := &sentinel{ln: ln, done: make(chan struct{}), marked: make(chan struct{}, 1)}
	go func() {
		defer close(s.done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.count++
			s.mu.Unlock()
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				var b [1]byte
				if n, _ := c.Read(b[:]); n == 1 && b[0] == markerByte {
					s.mu.Lock()
					s.markers++
					s.mu.Unlock()
					s.marked <- struct{}{}
				}
			}()
		}
	}()
	return s, nil
}

func (s *sentinel) URL() string { return "http://" + s.ln.Addr().String() }

// Count returns the connections so far that are not markers. It first
// connects a marker and waits until the listener has accepted it: the
// listener accepts connections in order, so every earlier connection is
// then counted.
func (s *sentinel) Count() (int, error) {
	c, err := net.Dial("tcp", s.ln.Addr().String())
	if err != nil {
		return 0, fmt.Errorf("check the network sentinel: %w", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{markerByte}); err != nil {
		return 0, fmt.Errorf("check the network sentinel: %w", err)
	}
	select {
	case <-s.marked:
	case <-time.After(10 * time.Second):
		return 0, errors.New("check the network sentinel: the marker connection was not accepted")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count - s.markers, nil
}

func (s *sentinel) Close() {
	s.ln.Close()
	<-s.done
}

// bounded keeps the first limit bytes and discards the rest.
type bounded struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (b *bounded) Write(p []byte) (int, error) {
	room := b.limit - b.buf.Len()
	if len(p) > room {
		b.over = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
	} else {
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *bounded) Bytes() []byte { return b.buf.Bytes() }

// diagnostic returns tool output for an error message: bounded, on one
// line.
func diagnostic(raw []byte) string {
	text := strings.Join(strings.Fields(string(raw)), " ")
	if text == "" {
		return "(no output)"
	}
	if len(text) > maxDiagnosticBytes {
		text = text[len(text)-maxDiagnosticBytes:]
		text = "…" + text
	}
	return text
}
