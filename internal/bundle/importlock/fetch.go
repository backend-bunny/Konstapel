package importlock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle/importref"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// Limits bound the lock operation. A zero field uses its DefaultLimits
// value. Exceeding a limit is an error, never a truncation.
type Limits struct {
	// DocumentBytes bounds one fetched document, after content decoding.
	DocumentBytes int64
	// TotalBytes bounds all documents that one Update fetches.
	TotalBytes int64
	// Documents bounds the number of documents that one Update fetches.
	Documents int
	// Redirects bounds the redirects of one document.
	Redirects int
	// RequestTimeout bounds one document: every redirect and the body.
	RequestTimeout time.Duration
	// Timeout bounds one Update.
	Timeout time.Duration
}

// DefaultLimits are the limits of the lock operation.
func DefaultLimits() Limits {
	return Limits{
		DocumentBytes:  oscalresolve.MaxDocumentBytes,
		TotalBytes:     256 << 20,
		Documents:      oscalresolve.MaxDocuments,
		Redirects:      5,
		RequestTimeout: time.Minute,
		Timeout:        10 * time.Minute,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.DocumentBytes <= 0 || l.DocumentBytes > d.DocumentBytes {
		l.DocumentBytes = d.DocumentBytes
	}
	if l.TotalBytes <= 0 {
		l.TotalBytes = d.TotalBytes
	}
	if l.Documents <= 0 || l.Documents > d.Documents {
		l.Documents = d.Documents
	}
	if l.Redirects <= 0 {
		l.Redirects = d.Redirects
	}
	if l.RequestTimeout <= 0 {
		l.RequestTimeout = d.RequestTimeout
	}
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	return l
}

// Credential is an Authorization header value for one origin. It formats
// as [REDACTED], so it does not appear in an error or a log.
type Credential struct{ header string }

// BearerToken is a credential that sends "Bearer <token>".
func BearerToken(token string) Credential { return Credential{header: "Bearer " + token} }

// AuthorizationHeader is a credential that sends value unchanged.
func AuthorizationHeader(value string) Credential { return Credential{header: value} }

func (Credential) String() string   { return "[REDACTED]" }
func (Credential) GoString() string { return "[REDACTED]" }

// Errors of a fetch. Each fetch error wraps one of them.
var (
	// ErrInsecure: a reference or a redirect is not https, or carries
	// user information or a query.
	ErrInsecure = errors.New("insecure import reference")
	// ErrURLCredential: a reference or a redirect target carries user
	// information ("user@" or "user:password@"). Konstapel refuses it
	// before a request to that URL. An error that wraps it also wraps
	// ErrInsecure.
	ErrURLCredential = importref.ErrURLCredential
	// ErrURLQuery: a reference or a redirect target has a query, also an
	// empty one. Konstapel refuses it before a request to that URL and
	// does not remove the query. An error that wraps it also wraps
	// ErrInsecure.
	ErrURLQuery = importref.ErrURLQuery
	// ErrLimit: a size, count, redirect or time limit was exceeded.
	ErrLimit = errors.New("import limit exceeded")
	// ErrStatus: the server did not return the document.
	ErrStatus = errors.New("import not available")
	// ErrAccessDenied: the server refused the request with HTTP 401 or
	// 403, for example because the source needs a credential. An error
	// that wraps it also wraps ErrStatus.
	ErrAccessDenied = errors.New("access denied")
)

// Fetcher fetches remote OSCAL documents for Update. It sends a credential
// only to its own origin, and only on requests that stay on the origin of
// the reference: after a redirect leaves that origin, no request of the
// chain carries a credential, also when it returns. It follows only https
// redirects without user information and without a query. It uses no
// cookies.
type Fetcher struct {
	// Transport carries the TLS trust. Nil is a clone of
	// http.DefaultTransport (system roots and the proxy environment). A
	// transport that skips TLS verification is refused. In an
	// *http.Transport, Fetch replaces http.ProxyFromEnvironment with a
	// selection from the same variables that refuses a request when the
	// variable that applies to it is not a valid proxy URL (ErrProxyConfig).
	Transport http.RoundTripper
	// Credentials maps an origin, "https://host" or "https://host:port",
	// to its credential.
	Credentials map[string]Credential
	// Limits bound the operation. Zero fields use DefaultLimits.
	Limits Limits
}

// origin is the scheme, the lowercase host and a port other than 443.
func origin(u *url.URL) string {
	o := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && !(p == "443" && strings.EqualFold(u.Scheme, "https")) {
		o += ":" + p
	}
	return o
}

func (f *Fetcher) credential(o string) (Credential, bool, error) {
	for key, c := range f.Credentials {
		u, err := url.Parse(key)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return Credential{}, false, fmt.Errorf("credential origin %q must be https://host or https://host:port", key)
		}
		if origin(u) == o {
			return c, c.header != "", nil
		}
	}
	return Credential{}, false, nil
}

// proxySecrets keeps a proxy URL out of the errors of a fetch. A proxy
// selection function can give an error that repeats the configured value
// with its user information. The wrapper replaces such an error with a
// fixed text, except an error of the environment proxy (ErrProxyConfig),
// which names only the variable. (http.ProxyFromEnvironment does not give
// an error for an https request: it ignores a value that does not parse,
// and the request then goes directly to the origin. Thus the fetcher uses
// proxyEnv in its place.) It also records the user
// information of each selected proxy, so that a transport error that
// repeats it is redacted. The user information goes to the proxy only,
// in Proxy-Authorization or the SOCKS5 authentication.
type proxySecrets struct {
	mu      sync.Mutex
	secrets []string
}

// errProxyConfig replaces an error of the proxy selection.
var errProxyConfig = errors.New("the proxy selection failed (the error is not shown because it can contain a proxy credential)")

func (p *proxySecrets) wrap(proxy func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		u, err := proxy(req)
		if err != nil {
			if errors.Is(err, ErrProxyConfig) {
				return nil, err
			}
			return nil, errProxyConfig
		}
		if u != nil && u.User != nil {
			p.mu.Lock()
			p.secrets = append(p.secrets, u.User.String())
			if pw, ok := u.User.Password(); ok {
				p.secrets = append(p.secrets, u.User.Username()+":"+pw)
			}
			p.mu.Unlock()
		}
		return u, nil
	}
}

// redact returns err with the recorded proxy user information removed
// from its message. The error chain stays.
func (p *proxySecrets) redact(err error) error {
	if p == nil || err == nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	msg := err.Error()
	for _, s := range p.secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	if msg == err.Error() {
		return err
	}
	return redactedError{msg: msg, err: err}
}

type redactedError struct {
	msg string
	err error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.err }

func (f *Fetcher) client() (*http.Client, *proxySecrets, error) {
	t := f.Transport
	if t == nil {
		t = http.DefaultTransport.(*http.Transport).Clone()
	}
	if ht, ok := t.(*http.Transport); ok && ht.TLSClientConfig != nil && ht.TLSClientConfig.InsecureSkipVerify {
		return nil, nil, errors.New("the import transport skips TLS verification")
	}
	var proxies *proxySecrets
	if ht, ok := t.(*http.Transport); ok && ht.Proxy != nil {
		ht = ht.Clone()
		proxies = &proxySecrets{}
		proxy := ht.Proxy
		if isProxyFromEnvironment(proxy) {
			// The same variables, but a value that is not valid stops
			// the request instead of a direct connection.
			proxy = environmentProxy()
		}
		ht.Proxy = proxies.wrap(proxy)
		t = ht
	}
	return &http.Client{
		Transport: t,
		// Fetch follows each redirect itself, so that it decides the
		// credential of every request.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, proxies, nil
}

// Fetch returns the bytes of an https reference within the document limits.
func (f *Fetcher) Fetch(ctx context.Context, ref string) ([]byte, error) {
	limits := f.Limits.withDefaults()
	u, err := CheckURL(ref)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInsecure, importref.Redact(ref), err)
	}
	client, proxies, err := f.client()
	if err != nil {
		return nil, err
	}
	if proxies != nil {
		// client() cloned the transport for this fetch.
		defer client.CloseIdleConnections()
	}
	raw, err := f.fetch(ctx, client, u, ref, limits)
	return raw, proxies.redact(err)
}

// fetch is Fetch after the checks of ref and of the transport.
func (f *Fetcher) fetch(ctx context.Context, client *http.Client, u *url.URL, ref string, limits Limits) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limits.RequestTimeout)
	defer cancel()
	start := origin(u)
	left := false
	for hop := 0; ; hop++ {
		if origin(u) != start {
			left = true
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if !left {
			c, ok, err := f.credential(start)
			if err != nil {
				return nil, err
			}
			if ok {
				req.Header.Set("Authorization", c.header)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				return nil, fmt.Errorf("%w: %s did not finish within %s", ErrLimit, redact(u), limits.RequestTimeout)
			}
			return nil, fmt.Errorf("get %s: %w", redact(u), unwrapURLError(err))
		}
		switch resp.StatusCode {
		case http.StatusOK:
			defer resp.Body.Close()
			return readBody(ctx, resp, u, limits)
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			loc := resp.Header.Get("Location")
			_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
			resp.Body.Close()
			if hop >= limits.Redirects {
				return nil, fmt.Errorf("%w: %s: more than %d redirects", ErrLimit, importref.Redact(ref), limits.Redirects)
			}
			if loc == "" {
				return nil, fmt.Errorf("%w: %s: HTTP %d without a Location", ErrStatus, redact(u), resp.StatusCode)
			}
			next, err := u.Parse(loc)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: invalid redirect: %v", ErrStatus, redact(u), err)
			}
			next.Fragment, next.RawFragment = "", ""
			if next.User != nil {
				return nil, fmt.Errorf("%w: %s redirects to %s: %w", ErrInsecure, redact(u), redact(next), ErrURLCredential)
			}
			if importref.HasQuery(next) {
				return nil, fmt.Errorf("%w: %s redirects to %s: %w", ErrInsecure, redact(u), redact(next), ErrURLQuery)
			}
			if next.Scheme != "https" || next.Hostname() == "" {
				return nil, fmt.Errorf("%w: %s redirects to %s: only https redirects without user information are followed", ErrInsecure, redact(u), redact(next))
			}
			u = next
		case http.StatusUnauthorized, http.StatusForbidden:
			_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
			resp.Body.Close()
			return nil, fmt.Errorf("%w: %w: %s: HTTP %d", ErrStatus, ErrAccessDenied, redact(u), resp.StatusCode)
		default:
			_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
			resp.Body.Close()
			return nil, fmt.Errorf("%w: %s: HTTP %d", ErrStatus, redact(u), resp.StatusCode)
		}
	}
}

func readBody(ctx context.Context, resp *http.Response, u *url.URL, limits Limits) ([]byte, error) {
	if resp.ContentLength > limits.DocumentBytes {
		return nil, fmt.Errorf("%w: %s declares %d bytes, more than %d", ErrLimit, redact(u), resp.ContentLength, limits.DocumentBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limits.DocumentBytes+1))
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("%w: %s did not finish within %s", ErrLimit, redact(u), limits.RequestTimeout)
		}
		return nil, fmt.Errorf("read %s: %w", redact(u), err)
	}
	if int64(len(raw)) > limits.DocumentBytes {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrLimit, redact(u), limits.DocumentBytes)
	}
	return raw, nil
}

// redact is importref.Redact for a parsed URL: the scheme, the host and
// the path, without user information, query or fragment.
func redact(u *url.URL) string { return importref.Redact(u.String()) }

// unwrapURLError drops the *url.Error wrapper, whose message repeats the
// URL that the caller already names.
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
