package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/rhobs/auth-gateway/pkg/api"
	"github.com/rhobs/auth-gateway/pkg/gateway"
)

const generatedDirectory = "generated"

func main() {
	if err := setup(); err != nil {
		fmt.Fprintf(os.Stderr, "prepare sandbox: %v\n", err)
		os.Exit(1)
	}
}

func setup() error {
	if err := os.MkdirAll(generatedDirectory, 0o755); err != nil {
		return err
	}
	var servers []api.Server
	for _, name := range []string{"api", "ui"} {
		path := filepath.Join("config", "envoy."+name+".yaml")
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		config, loadErr := gateway.Load(input)
		closeErr := input.Close()
		if loadErr != nil {
			return fmt.Errorf("load %s: %w", path, loadErr)
		}
		if closeErr != nil {
			return closeErr
		}
		servers = append(servers, config.Servers...)
		files, err := gateway.Generate(config)
		if err != nil {
			return err
		}
		for _, file := range files.All() {
			relative, err := filepath.Rel(gateway.EnvoyConfigDirectory, file.Path)
			if err != nil {
				return err
			}
			if err := write(filepath.Join(generatedDirectory, "envoy-"+name, relative), file.Contents); err != nil {
				return err
			}
		}
		for _, authenticator := range config.Authenticators {
			if authenticator.APIKey == nil {
				continue
			}
			credentials, err := writerCredentials()
			if err != nil {
				return err
			}
			data, err := gateway.GenerateAPIKeyECDS(authenticator, credentials)
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(gateway.EnvoyConfigDirectory, gateway.APIKeyECDSPath)
			if err != nil {
				return err
			}
			if err := write(filepath.Join(generatedDirectory, "envoy-"+name, relative), data); err != nil {
				return err
			}
		}
	}
	if err := certificates(servers); err != nil {
		return err
	}
	for _, name := range []string{"ext-proc.yaml", "oauth2.json", "prometheus-source.yaml", "authz.yaml"} {
		data, err := os.ReadFile(filepath.Join("config", name))
		if err != nil {
			return err
		}
		if err := write(filepath.Join(generatedDirectory, name), data); err != nil {
			return err
		}
	}
	fmt.Println("Generated API and UI entrypoints, demo certificates, and service configuration.")
	return nil
}

func writerCredentials() ([]api.APIKeyCredential, error) {
	var credentials []api.APIKeyCredential
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		for _, resource := range []string{"metrics", "logs"} {
			name := tenant + "-" + resource
			path := filepath.Join(generatedDirectory, "writers", name+".key")
			key, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				random := make([]byte, 32)
				if _, err := rand.Read(random); err != nil {
					return nil, err
				}
				key = []byte("sandbox-" + hex.EncodeToString(random))
				if err := write(path, key); err != nil {
					return nil, err
				}
			} else if err != nil {
				return nil, err
			}
			credentials = append(credentials, api.APIKeyCredential{
				Key: string(key),
				Attributes: map[string]string{
					"tenant_id": tenant,
					"namespace": "demo",
					"role":      resource + ":write",
				},
			})
			if resource == "logs" {
				headers, err := json.Marshal(map[string]string{"X-API-Key": string(key), "X-Tenant": tenant})
				if err != nil {
					return nil, err
				}
				if err := write(filepath.Join(generatedDirectory, "writers", name+".headers.yaml"), headers); err != nil {
					return nil, err
				}
			}
		}
	}
	return credentials, nil
}

func write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func certificates(servers []api.Server) error {
	if _, err := os.Stat("generated/tls.p12"); err == nil {
		// The previous sandbox certificate only covered per-tenant hosts.
		data, err := os.ReadFile("generated/tls.crt")
		if err != nil {
			return err
		}
		if block, _ := pem.Decode(data); block != nil {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil && time.Now().Before(cert.NotAfter) && !slices.ContainsFunc(servers, func(s api.Server) bool {
				return cert.VerifyHostname(s.Hostname) != nil
			}) {
				return nil
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: "Auth gateway sandbox CA"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	hosts := []string{"auth.127.0.0.1.nip.io"}
	for _, server := range servers {
		hosts = append(hosts, server.Hostname)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano() + 1),
		Subject:      pkix.Name{CommonName: "Auth gateway sandbox"}, DNSNames: hosts,
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	cookieKey := make([]byte, 32)
	if _, err := rand.Read(cookieKey); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"ca.crt":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"tls.crt":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"tls.key":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		"client-secret": []byte("sandbox-only"),
		"cookie-key":    []byte(hex.EncodeToString(cookieKey)),
	} {
		if err := write(filepath.Join(generatedDirectory, name), data); err != nil {
			return err
		}
	}
	// Only synthetic sandbox material is passed to openssl.
	cmd := exec.Command("openssl", "pkcs12", "-export", "-inkey", "generated/tls.key",
		"-in", "generated/tls.crt", "-certfile", "generated/ca.crt",
		"-out", "generated/tls.p12", "-passout", "pass:sandbox")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create mock provider keystore: %w: %s", err, output)
	}
	return nil
}
