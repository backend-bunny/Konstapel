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
