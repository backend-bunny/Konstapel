package conformance

import (
	"context"
	"net"

	"google.golang.org/grpc"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// ServeConfig is how a Target serves the provider for one run.
type ServeConfig struct {
	// TLS are the server's mutual TLS files: a certificate for
	// ServerName and the CA bundle that certifies the host.
	TLS providerkit.TLSFiles
	// AuthorizedHosts are the host identities the provider authorizes:
	// HostName unless a mutation widens them.
	AuthorizedHosts []string
	// Handlers, when set, wraps the provider's kit handlers, and Server
	// the protocol server built on them. Kit applies both; RunMutations
	// breaks the provider through them.
	Handlers func(providerkit.Handlers) providerkit.Handlers
	Server   func(providerv1.AssessmentProviderServer) providerv1.AssessmentProviderServer
}

// Target serves the provider under test with c until ctx ends and returns
// the address it listens on. It serves Collect and Evaluate on that one
// endpoint. Each call is a fresh provider: no staging is shared between
// calls. ScanTarget is its counterpart for scan providers.
type Target func(ctx context.Context, c ServeConfig) (addr string, err error)

// Kit is a Target for a provider built on the kit: each run serves a
// providerkit.Server for desc over fresh handlers on a loopback port, with
// the kit's mutual TLS and transport limits, as a deployed provider does.
func Kit(desc *providerv1.DescribeResponse, handlers func() providerkit.Handlers) Target {
	return func(ctx context.Context, c ServeConfig) (string, error) {
		return serveKit(ctx, desc, handlers(), c)
	}
}

// serveKit serves a providerkit.Server for desc over h, with c's hooks
// applied, on a loopback port until ctx ends.
func serveKit(ctx context.Context, desc *providerv1.DescribeResponse, h providerkit.Handlers, c ServeConfig) (string, error) {
	if c.Handlers != nil {
		h = c.Handlers(h)
	}
	srv, err := providerkit.NewServer(desc, h)
	if err != nil {
		return "", err
	}
	mtls, err := providerkit.NewServerTLS(c.TLS, c.AuthorizedHosts)
	if err != nil {
		return "", err
	}
	opts, err := providerkit.ServerOptions(mtls, providerkit.TransportLimits{Protocol: srv.Limits()})
	if err != nil {
		return "", err
	}
	var s providerv1.AssessmentProviderServer = srv
	if c.Server != nil {
		s = c.Server(s)
	}
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	g := grpc.NewServer(opts...)
	providerv1.RegisterAssessmentProviderServer(g, s)
	go func() { _ = g.Serve(lis) }()
	go func() {
		<-ctx.Done()
		g.Stop()
	}()
	return lis.Addr().String(), nil
}
