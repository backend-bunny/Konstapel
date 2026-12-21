package oscalresolve

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Result is a resolved profile.
type Result struct {
	// Catalog is the canonical resolved catalog in JSON: sorted member names,
	// two-space indentation and a final newline. It does not depend on the
	// location of the closure or on the time of resolution.
	Catalog []byte
	// Toolchain is the resolver that produced Catalog.
	Toolchain Toolchain
	// Documents lists every document of the closure with its source digest.
	Documents []Document
}

// ErrNetwork marks a resolver run that opened a network connection.
var ErrNetwork = errors.New("OSCAL profile resolver used the network")

// resolvedNamespace is the UUID namespace of the deterministic identifier of
// a resolved catalog (UUID version 5).
var resolvedNamespace = [16]byte{0x8a, 0x17, 0xe1, 0x38, 0x2a, 0xe9, 0x47, 0x73, 0xb8, 0xc7, 0xd4, 0x0a, 0xd8, 0xeb, 0xa5, 0x5d}

// Resolve checks the toolchain, loads the local closure of req.Profile and
// resolves it. It resolves each profile of the closure, imported profiles
// first, so that every identifier that a profile selects is checked against
// its own sources.
func (r Resolver) Resolve(ctx context.Context, req Request) (Result, error) {
	tc, err := r.Check(ctx)
	if err != nil {
		return Result{}, err
	}
	cl, err := loadClosure(req, nil)
	if err != nil {
		return Result{}, err
	}
	defer cl.Close()

	work, err := os.MkdirTemp("", "konstapel-oscal-resolve-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(work)
	src := filepath.Join(work, "src")
	if err := cl.stage(src); err != nil {
		return Result{}, fmt.Errorf("stage the closure: %w", err)
	}

	sentinel, err := startSentinel()
	if err != nil {
		return Result{}, err
	}
	defer sentinel.Close()

	var catalog []byte
	for i, p := range cl.profiles {
		out := filepath.Join(work, "out", strconv.Itoa(i)+".json")
		raw, err := r.run(ctx, tc.Path, src, p, out, sentinel)
		if err != nil {
			return Result{}, err
		}
		cat, err := checkOutput(raw, cl.docs[p], work)
		if err != nil {
			return Result{}, err
		}
		if p == cl.profiles[len(cl.profiles)-1] {
			if catalog, err = normalize(cat, cl.docs[p]); err != nil {
				return Result{}, err
			}
		}
	}
	return Result{Catalog: catalog, Toolchain: tc, Documents: cl.documents()}, nil
}

// run resolves one staged profile with the network sentinel as the only
// proxy of the Java runtime.
func (r Resolver) run(ctx context.Context, exe, src, profile, out string, s *sentinel) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()
	base := (&url.URL{Scheme: "file", Path: filepath.ToSlash(src) + "/"}).String()
	cmd := exec.CommandContext(ctx, exe, "resolve-profile", "--to=json", "--no-color",
		"--relative-to", base, filepath.Join(src, filepath.FromSlash(profile)), out)
	cmd.Env = toolEnv(s.javaOptions())
	cmd.Dir = src
	var diag boundedBuffer
	diag.limit = maxDiagnosticBytes
	cmd.Stdout = &diag
	cmd.Stderr = &diag
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	n, cerr := s.Count()
	if cerr != nil {
		return nil, cerr
	}
	if n > 0 {
		return nil, fmt.Errorf("%w: resolving %s made %d connection attempts; resolution must run offline", ErrNetwork, profile, n)
	}
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("resolve %s: %s did not finish within %s", profile, ToolName, r.timeout())
	}
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %s failed: %v: %s", profile, ToolName, err, diagnostic(diag.Bytes()))
	}
	info, err := os.Stat(out)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %s wrote no catalog: %s", profile, ToolName, diagnostic(diag.Bytes()))
	}
	if info.Size() > MaxOutputBytes {
		return nil, fmt.Errorf("resolve %s: the resolved catalog is larger than %d bytes", profile, MaxOutputBytes)
	}
	return os.ReadFile(out)
}

// checkOutput applies the checks that the resolver itself does not make.
func checkOutput(raw []byte, profile *document, work string) (map[string]any, error) {
	if bytes.Contains(raw, []byte(filepath.ToSlash(work))) {
		return nil, fmt.Errorf("resolve %s: the resolved catalog contains a local working path", profile.path)
	}
	top, err := decodeObject(raw)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: resolved catalog: %v", profile.path, err)
	}
	cat, ok := top["catalog"].(map[string]any)
	if !ok || len(top) != 1 {
		return nil, fmt.Errorf("resolve %s: the resolver output is not a catalog", profile.path)
	}
	ids := map[string]string{}
	if err := collectIDs(cat, ids); err != nil {
		return nil, fmt.Errorf("resolve %s: %v; give each control of the selected source catalogs a distinct identifier", profile.path, err)
	}
	for i, sel := range profile.imports {
		for _, id := range sel.include {
			if excluded(id, sel) {
				continue
			}
			if ids[id] != "control" {
				return nil, fmt.Errorf("resolve %s: import %d %q selects control %q, which its source does not provide", profile.path, i+1, sel.href, id)
			}
		}
	}
	return cat, nil
}

func excluded(id string, sel selection) bool {
	for _, x := range sel.exclude {
		if x == id {
			return true
		}
	}
	for _, pattern := range sel.match {
		if ok, _ := path.Match(pattern, id); ok {
			return true
		}
	}
	return false
}

// collectIDs records the identifier of each group, control, parameter and
// part. An identifier that appears twice fails.
func collectIDs(node map[string]any, ids map[string]string) error {
	for _, member := range []struct{ key, kind string }{
		{"groups", "group"}, {"controls", "control"}, {"params", "parameter"}, {"parts", "part"},
	} {
		list, _ := node[member.key].([]any)
		for _, raw := range list {
			child, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if id, ok := child["id"].(string); ok && id != "" {
				if prev, dup := ids[id]; dup {
					return fmt.Errorf("identifier %q appears more than once (%s and %s)", id, prev, member.kind)
				}
				ids[id] = member.kind
			}
			if err := collectIDs(child, ids); err != nil {
				return err
			}
		}
	}
	return nil
}

// normalize replaces the values that the resolver derives from the time of
// resolution: last-modified becomes the last-modified of the profile and the
// uuid becomes a UUID version 5 of the remaining content.
func normalize(cat map[string]any, profile *document) ([]byte, error) {
	meta, _ := cat["metadata"].(map[string]any)
	pmeta, _ := profile.body["metadata"].(map[string]any)
	modified, _ := pmeta["last-modified"].(string)
	if meta == nil || modified == "" {
		return nil, fmt.Errorf("resolve %s: the profile or the resolved catalog has no metadata last-modified", profile.path)
	}
	meta["last-modified"] = modified
	links, _ := meta["links"].([]any)
	for _, raw := range links {
		link, _ := raw.(map[string]any)
		if link["rel"] == "source-profile" && link["href"] != profile.path {
			return nil, fmt.Errorf("resolve %s: the source-profile link is %v, not the closure path", profile.path, link["href"])
		}
	}
	delete(cat, "uuid")
	content, err := canonicalJSON(map[string]any{"catalog": cat})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(content)
	cat["uuid"] = uuidV5(resolvedNamespace, "konstapel.oscal.resolved-catalog/v1:"+hex.EncodeToString(sum[:]))
	return canonicalJSON(map[string]any{"catalog": cat})
}

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func uuidV5(ns [16]byte, name string) string {
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	var u [16]byte
	copy(u[:], h.Sum(nil))
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:])
}

// sentinel is a loopback listener that the Java runtime uses as every proxy.
// The offline closure needs no connection, so any accepted connection means
// that the resolver tried to use the network.
type sentinel struct {
	ln       net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	cond     *sync.Cond
	accepted []string
	markers  map[string]bool
}

func startSentinel() (*sentinel, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start the network sentinel: %w", err)
	}
	s := &sentinel{ln: ln, markers: map[string]bool{}}
	s.cond = sync.NewCond(&s.mu)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.accepted = append(s.accepted, conn.RemoteAddr().String())
			s.cond.Broadcast()
			s.mu.Unlock()
			conn.Close()
		}
	}()
	return s, nil
}

// Count returns the number of connections that the resolver opened. It
// first connects a marker and waits until the listener accepts it, so that
// every earlier connection in the accept queue is counted.
func (s *sentinel) Count() (int, error) {
	conn, err := net.DialTimeout("tcp", s.ln.Addr().String(), 5*time.Second)
	if err != nil {
		return 0, fmt.Errorf("check the network sentinel: %w", err)
	}
	defer conn.Close()
	marker := conn.LocalAddr().String()
	timedOut := false
	timer := time.AfterFunc(10*time.Second, func() {
		s.mu.Lock()
		timedOut = true
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer timer.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.markers[marker] = true
	for !slices.Contains(s.accepted, marker) {
		if timedOut {
			return 0, errors.New("check the network sentinel: the marker connection was not accepted")
		}
		s.cond.Wait()
	}
	n := 0
	for _, addr := range s.accepted {
		if !s.markers[addr] {
			n++
		}
	}
	return n, nil
}

func (s *sentinel) Close() {
	s.ln.Close()
	s.wg.Wait()
}

func (s *sentinel) port() string {
	return strconv.Itoa(s.ln.Addr().(*net.TCPAddr).Port)
}

// javaOptions direct every HTTP, HTTPS, FTP and SOCKS connection of the Java
// runtime to the sentinel, including connections to local hosts.
func (s *sentinel) javaOptions() []string {
	port := s.port()
	opts := []string{"-Djava.net.useSystemProxies=false", "-Dhttp.nonProxyHosts=", "-Dftp.nonProxyHosts="}
	for _, p := range []string{"http", "https", "ftp"} {
		opts = append(opts, "-D"+p+".proxyHost=127.0.0.1", "-D"+p+".proxyPort="+port)
	}
	return append(opts, "-DsocksProxyHost=127.0.0.1", "-DsocksProxyPort="+port)
}
