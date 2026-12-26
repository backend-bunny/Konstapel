package importlock

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"

	"golang.org/x/net/http/httpproxy"
)

// ErrProxyConfig: the proxy variable that applies to a request URL has a
// value that is not a valid proxy URL. Konstapel refuses the request and
// does not connect without the proxy. The error names the variable, but
// not its value, because the value can contain a proxy credential.
var ErrProxyConfig = errors.New("invalid proxy setting")

// proxyValue is a proxy variable of the environment: the name of the
// variable that has the value, and the value.
type proxyValue struct{ name, value string }

// proxyEnv is the proxy configuration of the environment, as
// http.ProxyFromEnvironment reads it (golang.org/x/net/http/httpproxy),
// with one difference: a value of HTTPS_PROXY or HTTP_PROXY that is not
// a valid proxy URL is an error for each request that the variable
// applies to. net/http instead ignores such a value, and the request goes
// directly to the origin.
//
// The variable that applies to a request is the variable of the scheme of
// its URL: HTTPS_PROXY (or https_proxy) for https, HTTP_PROXY (or
// http_proxy) for http. The uppercase name has priority. The check
// applies also when NO_PROXY or a loopback host exempts the request from
// the proxy: Konstapel does not connect when the proxy configuration is
// not valid. For a valid configuration, the selection, the NO_PROXY
// exclusions and the CGI rule are those of httpproxy.
type proxyEnv struct {
	https, http proxyValue
	httpsErr    error
	httpErr     error
	selectProxy func(*url.URL) (*url.URL, error)
}

// newProxyEnv reads the proxy variables through getenv.
func newProxyEnv(getenv func(string) string) *proxyEnv {
	first := func(names ...string) proxyValue {
		for _, n := range names {
			if v := getenv(n); v != "" {
				return proxyValue{name: n, value: v}
			}
		}
		return proxyValue{name: names[0]}
	}
	p := &proxyEnv{
		https: first("HTTPS_PROXY", "https_proxy"),
		http:  first("HTTP_PROXY", "http_proxy"),
	}
	cfg := httpproxy.Config{
		NoProxy: first("NO_PROXY", "no_proxy").value,
		CGI:     getenv("REQUEST_METHOD") != "",
	}
	cfg.HTTPSProxy, p.httpsErr = checkProxyValue(p.https)
	cfg.HTTPProxy, p.httpErr = checkProxyValue(p.http)
	p.selectProxy = cfg.ProxyFunc()
	return p
}

// proxy is the Proxy function of an http.Transport.
func (p *proxyEnv) proxy(req *http.Request) (*url.URL, error) {
	switch req.URL.Scheme {
	case "https":
		if p.httpsErr != nil {
			return nil, p.httpsErr
		}
	case "http":
		if p.httpErr != nil {
			return nil, p.httpErr
		}
	}
	return p.selectProxy(req.URL)
}

// checkProxyValue returns the proxy URL of v in a form that httpproxy
// parses to the same URL, or an error that wraps ErrProxyConfig. An empty
// value is no proxy.
//
// The supported forms are those of httpproxy: a URL with the scheme http,
// https, socks5 or socks5h, and the short form "host", "host:port" or
// "user:password@host:port" without a scheme, which means http. Unlike
// httpproxy, a value with "://" that does not parse, or that has no host,
// is an error: httpproxy tries such a value again with "http://" in
// front, and then ignores it or uses a different host.
//
// The error does not contain the value or a parse error (which repeats
// the value), because the value can contain a proxy credential.
func checkProxyValue(v proxyValue) (string, error) {
	if v.value == "" {
		return "", nil
	}
	raw := v.value
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "", fmt.Errorf("%w: the value of %s is not a valid URL (the value is not shown because it can contain a proxy credential)", ErrProxyConfig, v.name)
	case u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h":
		return "", fmt.Errorf("%w: the value of %s does not use the scheme http, https, socks5 or socks5h (the value is not shown because it can contain a proxy credential)", ErrProxyConfig, v.name)
	case u.Hostname() == "" || u.Opaque != "":
		return "", fmt.Errorf("%w: the value of %s has no host (the value is not shown because it can contain a proxy credential)", ErrProxyConfig, v.name)
	}
	return u.String(), nil
}

// environmentProxy is the proxy function of the process environment. It
// reads the environment one time in each process, as
// http.ProxyFromEnvironment does.
var environmentProxy = sync.OnceValue(func() func(*http.Request) (*url.URL, error) {
	return newProxyEnv(os.Getenv).proxy
})

// isProxyFromEnvironment reports whether f is http.ProxyFromEnvironment,
// which ignores a proxy value that does not parse.
func isProxyFromEnvironment(f func(*http.Request) (*url.URL, error)) bool {
	return f != nil && reflect.ValueOf(f).Pointer() == reflect.ValueOf(http.ProxyFromEnvironment).Pointer()
}
