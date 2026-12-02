package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ServiceAccountDir is where the kubelet mounts a Pod's ServiceAccount
// token and the cluster CA.
const ServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// maxObjectBytes bounds one object response.
const maxObjectBytes = 1 << 20

// ErrForbidden is a workload read the API server denied: the worker's
// ServiceAccount is not granted that resource.
var ErrForbidden = errors.New("forbidden")

// Kubernetes reads objects from the Kubernetes API with the Pod's own
// ServiceAccount: one get per inventory subject, nothing else. It is the
// source worker's only source access; the reference chart grants that
// ServiceAccount get on namespaces and get, list and watch on the workload
// resources its values name, and nothing more.
//
// It talks to the API over plain HTTPS rather than through client-go, so
// the example module stays small. The token is re-read for every request,
// because the kubelet rotates projected tokens.
type Kubernetes struct {
	// Server is the API server's base URL.
	Server string
	// TokenFile holds the bearer token.
	TokenFile string
	client    *http.Client
}

// InCluster returns the source for the Pod's own API server and
// ServiceAccount, from the environment and files the kubelet provides.
func InCluster() (*Kubernetes, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set; not running in a Pod")
	}
	return NewKubernetes("https://"+net.JoinHostPort(host, port), filepath.Join(ServiceAccountDir, "token"), filepath.Join(ServiceAccountDir, "ca.crt"))
}

// NewKubernetes returns a source for server, authenticating with the token
// in tokenFile and trusting only the CA certificates in caFile.
func NewKubernetes(server, tokenFile, caFile string) (*Kubernetes, error) {
	if _, err := url.Parse(server); err != nil || !strings.HasPrefix(server, "https://") {
		return nil, fmt.Errorf("API server %q must be an https URL", server)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read the API server CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no CA certificate", caFile)
	}
	if _, err := os.Stat(tokenFile); err != nil {
		return nil, fmt.Errorf("ServiceAccount token: %w", err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, Proxy: nil,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxIdleConnsPerHost: 2}
	return &Kubernetes{Server: strings.TrimSuffix(server, "/"), TokenFile: tokenFile,
		client: &http.Client{Transport: transport, Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (*Kubernetes) String() string { return "the Kubernetes API" }

// Namespace gets one Namespace. 404 is an absent namespace; any other
// failure, a denied request included, is an error.
func (k *Kubernetes) Namespace(ctx context.Context, name string) (Namespace, bool, error) {
	obj, ok, err := k.get(ctx, "/api/v1/namespaces/"+url.PathEscape(name), "namespace "+name)
	if err != nil || !ok {
		return Namespace{}, ok, err
	}
	if obj.Kind != "Namespace" || obj.APIVersion != "v1" || obj.Metadata.Name != name || obj.Metadata.Namespace != "" {
		return Namespace{}, false, fmt.Errorf("the API returned %s %q for namespace %s", obj.Kind, obj.Metadata.Name, name)
	}
	return obj.object(), true, nil
}

// Workload gets one namespaced object of resource
// ("<group>/<version>/<resource>", empty group for the core group). 404 is
// an absent object; a denied request is ErrForbidden; any other failure is
// an error.
func (k *Kubernetes) Workload(ctx context.Context, resource, namespace, name string) (Object, bool, error) {
	group, version, plural, err := ParseResource(resource)
	if err != nil {
		return Object{}, false, err
	}
	path, apiVersion := "/api/"+version, version
	if group != "" {
		path, apiVersion = "/apis/"+group+"/"+version, group+"/"+version
	}
	what := resource + " " + namespace + "/" + name
	obj, ok, err := k.get(ctx, path+"/namespaces/"+url.PathEscape(namespace)+"/"+plural+"/"+url.PathEscape(name), what)
	if err != nil || !ok {
		return Object{}, ok, err
	}
	if obj.APIVersion != apiVersion || obj.Metadata.Name != name || obj.Metadata.Namespace != namespace {
		return Object{}, false, fmt.Errorf("the API returned %s %s/%s for %s", obj.APIVersion, obj.Metadata.Namespace, obj.Metadata.Name, what)
	}
	return obj.object(), true, nil
}

// resourcePart is one segment of a resource: a DNS label or subdomain.
var resourcePart = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

// ParseResource splits "<group>/<version>/<resource>" and refuses anything
// that is not a plain API path segment.
func ParseResource(resource string) (group, version, plural string, err error) {
	parts := strings.Split(resource, "/")
	if len(parts) != 3 || (parts[0] != "" && !resourcePart.MatchString(parts[0])) || !resourcePart.MatchString(parts[1]) ||
		!resourcePart.MatchString(parts[2]) || strings.Contains(parts[1], ".") || strings.Contains(parts[2], ".") {
		return "", "", "", fmt.Errorf("resource %q is not <group>/<version>/<resource>", resource)
	}
	return parts[0], parts[1], parts[2], nil
}

// apiObject is the part of an API object the source reads.
type apiObject struct {
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion"`
	Metadata   struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		UID       string            `json:"uid"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
}

func (o apiObject) object() Object {
	labels := o.Metadata.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return Object{UID: o.Metadata.UID, Labels: labels}
}

// get reads one object at path. 404 is absent, 403 is ErrForbidden.
func (k *Kubernetes) get(ctx context.Context, path, what string) (apiObject, bool, error) {
	token, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return apiObject{}, false, fmt.Errorf("read the ServiceAccount token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.Server+path, nil)
	if err != nil {
		return apiObject{}, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return apiObject{}, false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxObjectBytes+1))
	if err != nil {
		return apiObject{}, false, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return apiObject{}, false, nil
	case resp.StatusCode == http.StatusForbidden:
		return apiObject{}, false, fmt.Errorf("get %s: HTTP %d: %w", what, resp.StatusCode, ErrForbidden)
	case resp.StatusCode != http.StatusOK:
		return apiObject{}, false, fmt.Errorf("get %s: HTTP %d", what, resp.StatusCode)
	case len(body) > maxObjectBytes:
		return apiObject{}, false, fmt.Errorf("%s is larger than %d bytes", what, maxObjectBytes)
	}
	var obj apiObject
	if err := json.Unmarshal(body, &obj); err != nil {
		return apiObject{}, false, fmt.Errorf("%s: %w", what, err)
	}
	if obj.Metadata.UID == "" {
		return apiObject{}, false, fmt.Errorf("the API returned %s %q without a uid for %s", obj.Kind, obj.Metadata.Name, what)
	}
	return obj, true, nil
}
