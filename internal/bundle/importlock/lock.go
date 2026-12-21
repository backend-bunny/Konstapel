// Package importlock pins the remote OSCAL imports of a bundle project
// (enable-independent-bundle-authoring task 1.4).
//
// An OSCAL profile of a project can import a catalog or a profile by an
// https URL. Only an explicit lock operation (Update) fetches such an
// import. It stores the unchanged bytes below ImportsDir and records the
// URL, the local path and the SHA-256 in the lock file (File, format
// bundle.LockFormatV1). Every other operation is offline: Verify and
// Request give the OSCAL resolver adapter (package oscalresolve) the locked
// copies and their digests, and a missing or changed copy fails. A changed
// upstream document is adopted only by an Update with Refresh.
//
// The local copy keeps the source bytes, so its digest stays the digest of
// the source. References inside a copy stay relative to its URL; the
// adapter maps them through the lock (oscalresolve.Request.Links) instead
// of rewriting the copy.
package importlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

const (
	// File is the lock file, at the project root next to bundle.yaml.
	File = "bundle.lock"
	// ImportsDir holds the locked copies. The lock operation owns it: an
	// author file there fails, and Update removes copies that the lock
	// no longer lists.
	ImportsDir = "oscal/imports/"
	// OSCALDir holds every OSCAL document of a project, locked or not.
	OSCALDir = "oscal/"
	// MaxLockBytes bounds the lock file before it is decoded.
	MaxLockBytes = 1 << 20
	// MaxURLBytes bounds a locked URL.
	MaxURLBytes = 2048
)

// Formats are the lock formats that this build reads.
var Formats = []string{bundle.LockFormatV1}

// Lock is a decoded lock file.
type Lock struct {
	Format string `json:"format"`
	// Imports are sorted by URL, and each URL appears once.
	Imports []Import `json:"imports"`
}

// Import is one locked remote document.
type Import struct {
	// URL is the absolute https reference that a project document
	// imports, after resolution against the URL of a locked copy. It is
	// the source of the copy. A redirect target is not recorded.
	URL string `json:"url"`
	// Path is the local copy, LocalPath(URL).
	Path string `json:"path"`
	// Model is "profile" or "catalog".
	Model string `json:"model"`
	// Size and SHA256 identify the unchanged source bytes.
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

var (
	hexDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// CheckURL accepts an absolute https URL with a host, without user
// information or a fragment, of at most MaxURLBytes. Credentials never go
// in a URL: the lock file records the URL.
func CheckURL(ref string) (*url.URL, error) {
	if len(ref) > MaxURLBytes {
		return nil, fmt.Errorf("the reference is longer than %d bytes", MaxURLBytes)
	}
	u, err := url.Parse(ref)
	switch {
	case err != nil:
		return nil, fmt.Errorf("invalid reference: %v", err)
	case u.Scheme != "https":
		return nil, fmt.Errorf("only https imports can be locked, not %q", ref)
	case u.Host == "" || u.Hostname() == "":
		return nil, errors.New("the URL has no host")
	case u.User != nil:
		return nil, errors.New("the URL contains user information: put no credentials in a reference; configure a credential for the origin")
	case u.Fragment != "" || strings.HasSuffix(ref, "#"):
		return nil, errors.New("the URL has a fragment")
	}
	return u, nil
}

// LocalPath is the path of the locked copy of an https URL:
// oscal/imports/<host>/<name>-<hash>.json. <host> is the host name, with
// "_<port>" for a port; <name> is the last path segment without its
// extension, limited to safe characters; <hash> is the first 16 hex digits
// of the SHA-256 of the URL. The name depends only on the URL, so a
// refresh replaces the copy in place.
func LocalPath(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" {
		host += "_" + p
	}
	host = strings.Trim(unsafeChars.ReplaceAllString(host, "-"), ".-")
	if host == "" {
		host = "host"
	}
	name := path.Base(u.Path)
	name = strings.TrimSuffix(name, path.Ext(name))
	name = strings.Trim(unsafeChars.ReplaceAllString(name, "-"), ".-")
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		name = "document"
	}
	sum := sha256.Sum256([]byte(u.String()))
	return ImportsDir + host + "/" + name + "-" + hex.EncodeToString(sum[:8]) + ".json"
}

// Parse strictly decodes and validates a lock file. It refuses, with the
// reason: more than MaxLockBytes; repeated JSON keys; a format other than
// Formats, by name (bundle.ErrUnsupportedFormat), before other members;
// unknown members and trailing data; and every invalid entry.
func Parse(data []byte) (*Lock, error) {
	if len(data) > MaxLockBytes {
		return nil, fmt.Errorf("%s: %d bytes is more than the limit of %d", File, len(data), MaxLockBytes)
	}
	if err := bundle.NoDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("decode %s: %w", File, err)
	}
	var head struct {
		Format *string `json:"format"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, fmt.Errorf("decode %s: %w", File, err)
	}
	if head.Format == nil {
		return nil, fmt.Errorf("decode %s: the format member is missing", File)
	}
	if !slices.Contains(Formats, *head.Format) {
		return nil, fmt.Errorf("%s: %w %q: this reader reads %q", File, bundle.ErrUnsupportedFormat, *head.Format, bundle.LockFormatV1)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var l Lock
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("decode %s: %w", File, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode %s: unexpected data after the lock", File)
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return &l, nil
}

// Validate checks every entry and the canonical order.
func (l *Lock) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !slices.Contains(Formats, l.Format) {
		fail("unsupported format %q", l.Format)
	}
	if l.Imports == nil {
		fail("imports is missing")
	}
	if len(l.Imports) > oscalresolve.MaxDocuments {
		fail("more than %d imports", oscalresolve.MaxDocuments)
	}
	for i, e := range l.Imports {
		at := fmt.Sprintf("imports[%d]", i)
		u, err := CheckURL(e.URL)
		if err != nil {
			fail("%s.url: %v", at, err)
		} else if want := LocalPath(u); e.Path != want {
			fail("%s.path: %q must be %q", at, e.Path, want)
		}
		if i > 0 && e.URL <= l.Imports[i-1].URL {
			fail("%s.url: imports must be sorted by url, each url once; lock the imports again", at)
		}
		if e.Model != "profile" && e.Model != "catalog" {
			fail("%s.model: %q must be profile or catalog", at, e.Model)
		}
		if e.Size <= 0 || e.Size > oscalresolve.MaxDocumentBytes {
			fail("%s.size: %d must be from 1 to %d", at, e.Size, oscalresolve.MaxDocumentBytes)
		}
		if !hexDigest.MatchString(e.SHA256) {
			fail("%s.sha256: %q must be 64 lowercase hex digits", at, e.SHA256)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s: %w", File, errors.Join(errs...))
	}
	return nil
}

// Encode writes the canonical lock: two-space indentation, a final newline
// and no wall-clock time, so the same imports give the same bytes.
func (l *Lock) Encode() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(l); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Request is the adapter request for a profile of the project at dir: the
// locked copies as Links and their pinned digests.
func (l *Lock) Request(dir, profile string) oscalresolve.Request {
	req := oscalresolve.Request{Root: dir, Profile: profile, Links: map[string]string{}, Digests: map[string]string{}}
	for _, e := range l.Imports {
		req.Links[e.URL] = e.Path
		req.Digests[e.Path] = e.SHA256
	}
	return req
}

// Read reads the lock file of the project at dir. A project without a lock
// file has an empty lock, and exists is false.
func Read(dir string) (l *Lock, exists bool, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	raw, exists, err := readLock(root)
	if err != nil || !exists {
		return &Lock{Format: bundle.LockFormatV1, Imports: []Import{}}, false, err
	}
	l, err = Parse(raw)
	return l, true, err
}

func readLock(root *os.Root) ([]byte, bool, error) {
	f, err := root.Open(File)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return nil, false, err
	} else if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", File)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxLockBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > MaxLockBytes {
		return nil, false, fmt.Errorf("%s is larger than %d bytes", File, MaxLockBytes)
	}
	return raw, true, nil
}

// Verify loads the closure of each profile of the project at dir offline,
// from the lock and the local copies. It never uses the network. It fails
// when: the lock file is invalid; a profile is not under oscal/; a closure
// document is outside oscal/; a locked copy is missing or has other bytes,
// size or model than the lock records; a remote reference has no lock
// entry; a file in oscal/imports/ is not a locked copy; or a lock entry is
// not used by any profile. The last three mean that the lock is out of
// date: run the lock operation again.
//
// A build, validation or test calls Verify before it resolves a profile
// with Lock.Request, and includes the returned documents in the bundle.
func Verify(dir string, profiles []string) (*Lock, []oscalresolve.Closure, error) {
	l, _, err := Read(dir)
	if err != nil {
		return nil, nil, err
	}
	byURL := map[string]Import{}
	for _, e := range l.Imports {
		byURL[e.URL] = e
	}
	used := map[string]bool{}
	var closures []oscalresolve.Closure
	for _, p := range uniqueProfiles(profiles) {
		if err := checkProfile(p); err != nil {
			return nil, nil, err
		}
		cl, err := oscalresolve.LoadClosure(l.Request(dir, p))
		if err != nil {
			return nil, nil, fmt.Errorf("profile %s: %w", p, err)
		}
		if err := checkDocuments(p, cl, byURL); err != nil {
			return nil, nil, err
		}
		for ref := range cl.Links {
			used[ref] = true
		}
		closures = append(closures, cl)
	}
	for _, e := range l.Imports {
		if !used[e.URL] {
			return nil, nil, fmt.Errorf("%s: no profile imports %s: lock the imports again", File, e.URL)
		}
	}
	return l, closures, nil
}

func uniqueProfiles(profiles []string) []string {
	var out []string
	for _, p := range profiles {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func checkProfile(p string) error {
	if !strings.HasPrefix(p, OSCALDir) || strings.HasPrefix(p, ImportsDir) {
		return fmt.Errorf("profile %q must be an authored document under %s", p, OSCALDir)
	}
	return nil
}

// checkDocuments applies the project rules to a loaded closure. byURL is
// the lock that the closure must match: each used link and its copy.
func checkDocuments(profile string, cl oscalresolve.Closure, byURL map[string]Import) error {
	copies := map[string]string{}
	for ref, local := range cl.Links {
		copies[local] = ref
	}
	for _, d := range cl.Documents {
		switch {
		case !strings.HasPrefix(d.Path, OSCALDir):
			return fmt.Errorf("profile %s: %s is outside %s: put every OSCAL document of a project under %s", profile, d.Path, OSCALDir, OSCALDir)
		case strings.HasPrefix(d.Path, ImportsDir):
			ref, ok := copies[d.Path]
			if !ok {
				return fmt.Errorf("profile %s: %s is in %s, but no import reaches it through a locked URL: import a remote document by its URL, and keep authored documents out of %s", profile, d.Path, ImportsDir, ImportsDir)
			}
			e, ok := byURL[ref]
			if !ok {
				return fmt.Errorf("profile %s: %s has no lock entry: lock the imports again", profile, ref)
			}
			if e.Path != d.Path || e.SHA256 != d.SHA256 || e.Size != d.Size || e.Model != d.Model {
				return fmt.Errorf("profile %s: %s (%s, %d bytes, %s) does not match its lock entry (%s, %d bytes, %s): restore the locked copy, or refresh the lock explicitly",
					profile, d.Path, d.Model, d.Size, d.SHA256, e.Model, e.Size, e.SHA256)
			}
		}
	}
	return nil
}

// osPath converts a slash-separated project path for os.Root.
func osPath(p string) string { return filepath.FromSlash(p) }
