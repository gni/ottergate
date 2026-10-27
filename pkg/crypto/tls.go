package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"ottergate/pkg/config"
)

// ResolveTlsMaterial returns PEM bytes from raw PEM string or reads from file path.
func ResolveTlsMaterial(data string) ([]byte, error) {
	if strings.Contains(data, "-----BEGIN") {
		return []byte(data), nil
	}
	return os.ReadFile(data)
}

// LoadServerTlsConfig creates a *tls.Config for server endpoints (DoT, DoH, ControlPlane, SNI L7 termination)
// with dynamic certificate retrieval and TLS 1.2 minimum version.
func LoadServerTlsConfig(tc *config.TlsConfig) (*tls.Config, error) {
	if tc == nil {
		return nil, fmt.Errorf("nil tls config")
	}

	tlsCfg := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certBytes, err := ResolveTlsMaterial(tc.Cert)
			if err != nil {
				return nil, fmt.Errorf("failed to read cert: %w", err)
			}
			keyBytes, err := ResolveTlsMaterial(tc.Key)
			if err != nil {
				return nil, fmt.Errorf("failed to read key: %w", err)
			}
			cert, err := tls.X509KeyPair(certBytes, keyBytes)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
		MinVersion: tls.VersionTLS12,
	}

	if tc.Ca != "" {
		caBytes, err := ResolveTlsMaterial(tc.Ca)
		if err != nil {
			return nil, fmt.Errorf("failed to read ca: %w", err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("failed to parse ca certificate from pem: no certificates found")
		}
		tlsCfg.ClientCAs = caPool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return tlsCfg, nil
}

// LoadClientTlsConfig creates a *tls.Config for outbound client proxying.
func LoadClientTlsConfig(tc *config.TlsConfig) (*tls.Config, error) {
	if tc == nil {
		return nil, fmt.Errorf("nil tls config")
	}
	certBytes, err := ResolveTlsMaterial(tc.Cert)
	if err != nil {
		return nil, fmt.Errorf("failed to read cert: %w", err)
	}
	keyBytes, err := ResolveTlsMaterial(tc.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to read key: %w", err)
	}

	cert, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ServerName:   tc.ServerName,
		MinVersion:   tls.VersionTLS12,
	}

	if tc.Ca != "" {
		caBytes, err := ResolveTlsMaterial(tc.Ca)
		if err != nil {
			return nil, fmt.Errorf("failed to read ca: %w", err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("failed to parse ca certificate from pem: no certificates found")
		}
		tlsCfg.RootCAs = caPool
	}

	return tlsCfg, nil
}
