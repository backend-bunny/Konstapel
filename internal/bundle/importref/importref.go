// Package importref holds the naming rules of locked OSCAL imports that a
// runtime reader needs without the authoring lock operation (package
// importlock): the project directories, the accepted import URLs and the
// path of the local copy of a URL. Runtime readers of resolution records
// (package baselinecheck) use it; importlock uses the same functions.
package importref

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

const (
	// ImportsDir holds the locked copies.
	ImportsDir = "oscal/imports/"
	// OSCALDir holds every OSCAL document of a project, locked or not.
	OSCALDir = "oscal/"
	// MaxURLBytes bounds a locked URL.
	MaxURLBytes = 2048
)

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// ErrURLCredential: a URL contains user information, for example
// "user@" or "user:password@". Konstapel refuses such a URL before any
// request: the lock file and the documents record the URLs, and the lock
// operation uses no credentials.
var ErrURLCredential = errors.New("the URL contains user information: Konstapel refuses credentials in import URLs")

// ErrURLQuery: a URL contains a query, also an empty one ("?" with nothing
// after it). Konstapel refuses such a URL before any request. A query can
// contain a credential, for example a signed URL or a token, and the lock
// file records the URLs. Konstapel does not remove the query, because the
// query can change the document that the server returns.
var ErrURLQuery = errors.New("the URL contains a query: Konstapel refuses queries in import URLs and does not remove them")

// HasQuery reports whether u has a query, also an empty one.
func HasQuery(u *url.URL) bool { return u.RawQuery != "" || u.ForceQuery }

// Redact returns a form of ref that is safe for an error message: the
// scheme, the host and the path of an absolute reference, or the path of a
// relative reference. It removes user information, the query and the
// fragment, which can contain a credential. A fragment-only reference
// ("#uuid", a back-matter import) stays as it is. A reference that does not
// parse gives a fixed text.
func Redact(ref string) string {
	if strings.HasPrefix(ref, "#") {
		return ref
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "[unparsable reference]"
	}
	safe := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}
	if u.Opaque != "" {
		// For example "mailto:..." or "https:host": keep only the scheme.
		safe = url.URL{Scheme: u.Scheme, Opaque: "[redacted]"}
	}
	return safe.String()
}

// parseError drops the *url.Error wrapper, whose message repeats the URL.
func parseError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// CheckURL accepts an absolute https URL with a host, without user
// information, a query or a fragment, of at most MaxURLBytes. Credentials
// never go in a URL: the lock file records the URL. A URL with user
// information gives an error that wraps ErrURLCredential. A URL with a
// query, also an empty one, gives an error that wraps ErrURLQuery. An error
// never repeats the user information, the query or the fragment of ref
// (see Redact).
func CheckURL(ref string) (*url.URL, error) {
	if len(ref) > MaxURLBytes {
		return nil, fmt.Errorf("the reference is longer than %d bytes", MaxURLBytes)
	}
	u, err := url.Parse(ref)
	switch {
	case err != nil:
		return nil, fmt.Errorf("invalid reference: %v", parseError(err))
	case u.User != nil:
		return nil, ErrURLCredential
	case HasQuery(u):
		return nil, ErrURLQuery
	case u.Scheme != "https":
		return nil, fmt.Errorf("only https imports can be locked, not %q", Redact(ref))
	case u.Host == "" || u.Hostname() == "":
		return nil, errors.New("the URL has no host")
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
