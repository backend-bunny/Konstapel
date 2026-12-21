package publish

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
)

// The environment variables that hold the registry credential of a
// publisher: bundlerelease publish and mirror, and konstapel bundle push.
// The credential never comes from a flag.
const (
	EnvRegistryUsername = "BUNDLE_REGISTRY_USERNAME"
	EnvRegistryPassword = "BUNDLE_REGISTRY_PASSWORD"
)

// EnvCredential reads the registry credential from EnvRegistryUsername and
// EnvRegistryPassword and removes both from the environment, so that no
// child process inherits them. Both must be set. Its error names the
// variables and never contains a value.
func EnvCredential() (registry.Credential, error) {
	c := registry.Credential{Username: os.Getenv(EnvRegistryUsername), Password: os.Getenv(EnvRegistryPassword)}
	os.Unsetenv(EnvRegistryPassword)
	os.Unsetenv(EnvRegistryUsername)
	if c.Username == "" || c.Password == "" {
		return registry.Credential{}, fmt.Errorf("%w: %s and %s must be set", registry.ErrCredentials, EnvRegistryUsername, EnvRegistryPassword)
	}
	return c, nil
}

// RepositoryHost returns the registry host[:port] of a repository
// host[:port]/path, the only host that HostCredential answers for.
func RepositoryHost(repository string) string {
	host, _, _ := strings.Cut(repository, "/")
	return host
}

// HostCredential returns a credential provider that answers with cred only
// for the registry host; for any other host it returns an error and no
// credential.
func HostCredential(host string, cred registry.Credential) registry.CredentialProvider {
	return hostCredential{host: host, cred: cred}
}

type hostCredential struct {
	host string
	cred registry.Credential
}

func (h hostCredential) Credential(_ context.Context, _ bundle.BundleSource, host string) (registry.Credential, error) {
	if host != h.host {
		return registry.Credential{}, fmt.Errorf("no credential for %s", host)
	}
	return h.cred, nil
}
