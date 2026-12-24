// Package oscalresolve resolves OSCAL profiles into catalogs at build time
// through the explicitly installed OSCAL CLI.
//
// The resolver is an external tool: the user installs it, and Konstapel only
// checks its exact version (SupportedVersion). Konstapel never downloads it.
// The adapter reads a local document closure, refuses remote or escaping
// references before the tool starts, runs the tool with a network sentinel,
// rejects outputs that the tool accepts but that do not meet the resolution
// contract (unknown selected controls, duplicate identifiers), and writes a
// canonical, path-independent catalog. Runtime reconciliation never calls
// this package.
package oscalresolve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	// ToolName is the executable that Resolver looks up in PATH.
	ToolName = "oscal-cli"
	// SupportedVersion is the exact tested OSCAL CLI release. Keep it equal to
	// the version in nix/oscal-cli/flake.nix.
	SupportedVersion = "3.2.0"
	// SupportedLibraryVersion is the liboscal-java release inside
	// SupportedVersion. A rebuilt tool with another library is refused.
	SupportedLibraryVersion = "7.2.0"
	// Distribution names the release archive to install.
	Distribution = "dev.metaschema.oscal:oscal-cli-enhanced:" + SupportedVersion

	// DocsReference is where the installation instructions are.
	DocsReference = "docs/policy-bundles.md#oscal-profile-resolver"

	// DefaultTimeout bounds one resolver invocation.
	DefaultTimeout = 5 * time.Minute
	// MaxDocumentBytes bounds each source document of the closure.
	MaxDocumentBytes = 64 << 20
	// MaxDocuments bounds the number of documents in one closure.
	MaxDocuments = 256
	// MaxOutputBytes bounds one resolved catalog.
	MaxOutputBytes = 128 << 20
	// maxDiagnosticBytes bounds the tool output kept for an error message.
	maxDiagnosticBytes = 16 << 10
	// versionTimeout bounds the version check.
	versionTimeout = 2 * time.Minute
)

// Toolchain identifies the resolver that produced a catalog.
type Toolchain struct {
	// Name is ToolName.
	Name string `json:"name"`
	// Version is the OSCAL CLI version, equal to SupportedVersion.
	Version string `json:"version"`
	// Library is the liboscal-java version, equal to SupportedLibraryVersion.
	Library string `json:"library"`
	// Path is the executable that ran. It is local information and is not
	// part of a reproducible record.
	Path string `json:"-"`
}

// Resolver runs the installed OSCAL CLI. The zero value looks up ToolName in
// PATH and uses DefaultTimeout.
type Resolver struct {
	// Path is the executable. Empty means ToolName in PATH.
	Path string
	// Timeout bounds each invocation. Zero means DefaultTimeout.
	Timeout time.Duration
}

// ErrToolchain marks a missing, broken or unsupported resolver installation.
var ErrToolchain = errors.New("OSCAL profile resolver toolchain")

func installHint() string {
	return fmt.Sprintf("install exactly %s %s (Maven Central %s) with a Java runtime (tested: Azul Zulu 25, OpenJDK 21 and, before 2026-12-24, Eclipse Temurin 25); see %s. Konstapel does not download it",
		ToolName, SupportedVersion, Distribution, DocsReference)
}

func (r Resolver) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return DefaultTimeout
}

func (r Resolver) executable() (string, error) {
	name := r.Path
	if name == "" {
		name = ToolName
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%w: %s not found: %s", ErrToolchain, name, installHint())
	}
	return path, nil
}

// Check finds the resolver and verifies its exact version. It runs only
// "oscal-cli --version".
func (r Resolver) Check(ctx context.Context) (Toolchain, error) {
	path, err := r.executable()
	if err != nil {
		return Toolchain{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, min(r.timeout(), versionTimeout))
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = toolEnv(nil)
	cmd.Stdin = nil
	var out boundedBuffer
	out.limit = maxDiagnosticBytes
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return Toolchain{}, fmt.Errorf("%w: %s --version failed: %v: %s; %s",
			ErrToolchain, path, err, diagnostic(out.Bytes()), installHint())
	}
	tc, err := parseVersion(out.Bytes())
	if err != nil {
		return Toolchain{}, fmt.Errorf("%w: %s: %v; %s", ErrToolchain, path, err, installHint())
	}
	tc.Path = path
	return tc, nil
}

var (
	ansiEscape  = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	versionLine = regexp.MustCompile(`^(oscal-cli|liboscal-java) v?([0-9][0-9A-Za-z.+-]*) built at `)
)

// parseVersion reads the output of "oscal-cli --version" and requires the
// supported tool and library versions.
func parseVersion(raw []byte) (Toolchain, error) {
	text := ansiEscape.ReplaceAllString(string(raw), "")
	found := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		m := versionLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		if _, dup := found[m[1]]; dup {
			return Toolchain{}, fmt.Errorf("version output names %s twice", m[1])
		}
		found[m[1]] = m[2]
	}
	tool, ok := found["oscal-cli"]
	if !ok {
		return Toolchain{}, fmt.Errorf("version output does not name an oscal-cli version: %s", diagnostic(raw))
	}
	if tool != SupportedVersion {
		return Toolchain{}, fmt.Errorf("oscal-cli %s is not supported: Konstapel requires exactly oscal-cli %s", tool, SupportedVersion)
	}
	lib, ok := found["liboscal-java"]
	if !ok {
		return Toolchain{}, fmt.Errorf("version output does not name a liboscal-java version: %s", diagnostic(raw))
	}
	if lib != SupportedLibraryVersion {
		return Toolchain{}, fmt.Errorf("oscal-cli %s with liboscal-java %s is not supported: the release contains liboscal-java %s",
			tool, lib, SupportedLibraryVersion)
	}
	return Toolchain{Name: ToolName, Version: tool, Library: lib}, nil
}

// toolEnv is the environment of the resolver. It drops the variables that
// could replace the network sentinel options and sets JAVA_OPTS.
func toolEnv(javaOpts []string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "JAVA_OPTS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH":
			continue
		}
		env = append(env, kv)
	}
	if len(javaOpts) > 0 {
		env = append(env, "JAVA_OPTS="+strings.Join(javaOpts, " "))
	}
	return env
}

// diagnostic returns tool output for an error message: no color, bounded,
// on one line.
func diagnostic(raw []byte) string {
	text := ansiEscape.ReplaceAllString(string(raw), "")
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "(no output)"
	}
	if len(text) > 2048 {
		text = text[:2048] + "…"
	}
	return text
}

// boundedBuffer keeps the first limit bytes and discards the rest.
type boundedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte { return b.buf.Bytes() }
