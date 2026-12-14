//go:build envoyruntime

package gateway

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	gatewayapi "github.com/rhobs/auth-gateway/pkg/api"
)

func TestEnvoyOIDCControlPathsDoNotExportTraces(t *testing.T) {
	c := loadConfigCase(t, "oidc-auth")
	c.Kubernetes, c.Servers[0].TLSConfig = nil, nil
	c.Listener.Port = new(uint32(8080))
	c.Authenticators[0].OIDC.Credentials = gatewayapi.OIDCCredentials{
		ClientSecretFile: EnvoyConfigDirectory + "/client-secret",
		HMACSecretFile:   EnvoyConfigDirectory + "/hmac-secret",
	}
	c.Observability.Tracing = gatewayapi.ObservabilityTracing{
		Enabled: new(true), Endpoint: "unused.example.test:4317", SamplingPercentage: new(100.0),
	}
	files, err := Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	configDir := runtimeDirectory(t)
	for _, file := range files.All() {
		runtimeLiveWriteGeneratedFile(t, configDir, file)
	}
	runtimeWrite(t, filepath.Join(configDir, "client-secret"), []byte("dummy-client-secret"))
	runtimeWrite(t, filepath.Join(configDir, "hmac-secret"), []byte("0123456789abcdef0123456789abcdef"))
	runtimeWrite(t, filepath.Join(configDir, "collector.yaml"), []byte(`receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
`))
	address, envoyName := runtimeLiveStartEnvoy(t, configDir, nil, []string{"--concurrency", "1"})
	collectorName := envoyName + "-collector"
	runtimeLiveDocker(t, "run", "--detach", "--name", collectorName, "--network", "container:"+envoyName,
		"--volume", configDir+":/etc/runtime:ro", DefaultOTelCollectorImage, "--config=/etc/runtime/collector.yaml")
	t.Cleanup(func() { runtimeLiveDockerCleanup(t, "rm", "--force", collectorName) })
	transport := &http.Transport{Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	harness := &runtimeLiveHarness{address: address, envoyName: envoyName, httpClient: client}
	send := func(method, path string) (int, error) {
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "alerts.example.test"
		req.Header.Set("X-Client-Trace-Id", "11111111111111111111111111111111")
		req.Header.Set("Traceparent", "00-11111111111111111111111111111111-1111111111111111-01")
		res, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = res.Body.Close() }()
		_, err = io.Copy(io.Discard, res.Body)
		return res.StatusCode, err
	}
	runtimeLiveAwait(t, harness, "OIDC listener", time.Time{}, func() (bool, string) {
		code, err := send(http.MethodGet, "/")
		return err == nil && code == http.StatusFound, fmt.Sprintf("HTTP %d: %v", code, err)
	})
	const sensitive = "synthetic-oidc-control-query"
	for _, endpoint := range []string{"/oauth2/callback", "/oauth2/logout"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			code, err := send(method, endpoint+"?code="+sensitive+"&state="+sensitive)
			want := http.StatusMethodNotAllowed
			if method == http.MethodGet {
				want = http.StatusUnauthorized
				if endpoint == "/oauth2/logout" {
					want = http.StatusFound
				}
			}
			if err != nil || code != want {
				t.Fatalf("%s %s: HTTP %d, want %d: %v", method, endpoint, code, want, err)
			}
		}
	}
	const ordinary = "ordinary-query-is-traced"
	if code, err := send(http.MethodGet, "/?probe="+ordinary); err != nil || code != http.StatusFound {
		t.Fatalf("ordinary request: HTTP %d: %v", code, err)
	}
	runtimeLiveAwait(t, harness, "ordinary request trace", time.Time{}, func() (bool, string) {
		logs := runtimeLiveOutput(t, "logs", collectorName)
		return bytes.Contains(logs, []byte(ordinary)), "trace collector has not exported the ordinary request"
	})
	if bytes.Contains(runtimeLiveOutput(t, "logs", collectorName), []byte(sensitive)) {
		t.Fatal("OIDC control query appeared in exported traces")
	}
}
