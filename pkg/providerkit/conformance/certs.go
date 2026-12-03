package conformance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Peer names of the suite's throwaway material. Each is an exact DNS
// subject alternative name.
const (
	// ServerName is the name the provider's server certificate carries and
	// the suite's host expects.
	ServerName = "provider.conformance.test"
	// HostName is the only host identity the provider is told to
	// authorize.
	HostName = "host.conformance.test"
	// IntruderName is a client the trusted CA certified but the provider
	// must not authorize.
	IntruderName = "intruder.conformance.test"
)

// material is one run's mutual TLS material: a trusted CA that certifies
// the server, the host and an intruder, and a foreign CA that certifies an
// impostor under the host's name. Keys live only in dir.
type material struct {
	dir      string
	server   providerkit.TLSFiles
	host     providerkit.TLSFiles
	roots    *x509.CertPool
	hostCert tls.Certificate
	intruder tls.Certificate
	impostor tls.Certificate
	foreign  []byte // the foreign CA, PEM
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthority(name string, now time.Time) (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// leaf issues a certificate for name with usage; it returns the
// certificate and key as PEM.
func (a *authority) leaf(name string, usage x509.ExtKeyUsage, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// newMaterial writes the server's and the host's files under dir.
func newMaterial(dir string) (*material, error) {
	now := time.Now()
	trusted, err := newAuthority("konstapel conformance CA", now)
	if err != nil {
		return nil, err
	}
	foreign, err := newAuthority("konstapel conformance foreign CA", now)
	if err != nil {
		return nil, err
	}
	m := &material{dir: dir, roots: x509.NewCertPool(), foreign: foreign.pem}
	m.roots.AddCert(trusted.cert)
	write := func(side string, a *authority, name string, usage x509.ExtKeyUsage) (providerkit.TLSFiles, tls.Certificate, error) {
		crt, key, err := a.leaf(name, usage, now)
		if err != nil {
			return providerkit.TLSFiles{}, tls.Certificate{}, err
		}
		pair, err := tls.X509KeyPair(crt, key)
		if err != nil {
			return providerkit.TLSFiles{}, tls.Certificate{}, err
		}
		if side == "" {
			return providerkit.TLSFiles{}, pair, nil
		}
		out := filepath.Join(dir, side)
		if err := os.Mkdir(out, 0o700); err != nil {
			return providerkit.TLSFiles{}, tls.Certificate{}, err
		}
		files := providerkit.SecretFiles(out)
		for path, data := range map[string][]byte{files.Certificate: crt, files.Key: key, files.Trust: trusted.pem} {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				return providerkit.TLSFiles{}, tls.Certificate{}, err
			}
		}
		return files, pair, nil
	}
	if m.server, _, err = write("server", trusted, ServerName, x509.ExtKeyUsageServerAuth); err != nil {
		return nil, err
	}
	if m.host, m.hostCert, err = write("host", trusted, HostName, x509.ExtKeyUsageClientAuth); err != nil {
		return nil, err
	}
	if _, m.intruder, err = write("", trusted, IntruderName, x509.ExtKeyUsageClientAuth); err != nil {
		return nil, err
	}
	if _, m.impostor, err = write("", foreign, HostName, x509.ExtKeyUsageClientAuth); err != nil {
		return nil, err
	}
	return m, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}
