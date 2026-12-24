// Package proxytest is an in-process HTTP CONNECT proxy for the tests of
// the import lock. It records the headers of each request that it gets and
// requires one Proxy-Authorization value. It never uses the internet: a
// CONNECT target goes to the address that Hosts gives, or to the target
// itself.
package proxytest

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// Request is one request to the proxy.
type Request struct {
	Method, Target, ProxyAuthorization, Authorization string
}

// Proxy is the test proxy.
type Proxy struct {
	Server *httptest.Server
	want   string
	hosts  map[string]string
	mu     sync.Mutex
	log    []Request
}

// Basic is the Proxy-Authorization value for user and password.
func Basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// New starts a proxy that requires the Basic credential of user and
// password. hosts maps a CONNECT target ("host:port") to the address that
// the proxy dials; other targets are dialed as they are.
func New(t testing.TB, user, password string, hosts map[string]string) *Proxy {
	t.Helper()
	p := &Proxy{want: Basic(user, password), hosts: hosts}
	p.Server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.Server.Close)
	return p
}

// URL is the proxy URL with user information.
func (p *Proxy) URL(user, password string) *url.URL {
	u, _ := url.Parse(p.Server.URL)
	u.User = url.UserPassword(user, password)
	return u
}

// Requests returns the requests that the proxy got.
func (p *Proxy) Requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Request(nil), p.log...)
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.log = append(p.log, Request{Method: r.Method, Target: r.Host, ProxyAuthorization: r.Header.Get("Proxy-Authorization"), Authorization: r.Header.Get("Authorization")})
	p.mu.Unlock()
	if r.Method != http.MethodConnect {
		http.Error(w, "only CONNECT", http.StatusBadGateway)
		return
	}
	if r.Header.Get("Proxy-Authorization") != p.want {
		w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	target := r.Host
	if a, ok := p.hosts[target]; ok {
		target = a
	}
	up, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		up.Close()
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		up.Close()
		return
	}
	go func() {
		defer up.Close()
		_, _ = io.Copy(up, rw)
	}()
	go func() {
		defer conn.Close()
		_, _ = io.Copy(conn, up)
	}()
}
