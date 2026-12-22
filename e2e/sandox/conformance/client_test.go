//go:build conformance

package conformance

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const apiOrigin = "https://api.127.0.0.1.nip.io:9445"
const issuer = "https://auth.127.0.0.1.nip.io:9444/oidc"
const jaegerOrigin = "http://127.0.0.1:16687"

type tenant struct{ name, user, other string }

var tenants = []tenant{{"tenant-a", "alice", "tenant-b"}, {"tenant-b", "bob", "tenant-a"}}

type credentials struct{ token, key, tenant string }

type request struct {
	method, target string
	auth           credentials
	body           []byte
	headers        http.Header
}

type response struct {
	status  int
	body    []byte
	headers http.Header
	url     *url.URL
}

type cookieFlags struct {
	expired                  bool
	host, name, path, domain string
	secure, httpOnly         bool
	sameSite                 http.SameSite
}

type client struct {
	http      *http.Client
	transport *http.Transport
	cookies   []cookieFlags
}

type cookieTransport struct{ client *client }

func (r *cookieTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := r.client.transport.RoundTrip(req)
	if err == nil && strings.HasSuffix(req.URL.Hostname(), ".127.0.0.1.nip.io") {
		for _, cookie := range res.Cookies() {
			r.client.cookies = append(r.client.cookies, cookieFlags{
				host: req.URL.Hostname(), name: cookie.Name, path: cookie.Path, domain: cookie.Domain,
				secure: cookie.Secure, httpOnly: cookie.HttpOnly, sameSite: cookie.SameSite,
				expired: cookie.MaxAge < 0 || (!cookie.Expires.IsZero() && cookie.Expires.Before(time.Now())),
			})
		}
	}
	return res, err
}

func newClient() (*client, error) {
	ca, err := os.ReadFile(filepath.Join("..", "generated", "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("sandbox CA unavailable; run make sandbox-test")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("invalid sandbox CA")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	c := &client{transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if strings.HasSuffix(host, ".127.0.0.1.nip.io") {
				address = net.JoinHostPort("127.0.0.1", port)
			}
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, address)
		},
	}}
	c.http = &http.Client{Transport: &cookieTransport{client: c}, Jar: jar, Timeout: 10 * time.Second}
	return c, nil
}

func testClient(t *testing.T) *client {
	t.Helper()
	c, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.transport.CloseIdleConnections)
	return c
}

func (c *client) noRedirects() {
	c.http.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
}

func (c *client) do(in request) (response, error) {
	req, err := http.NewRequest(in.method, in.target, bytes.NewReader(in.body))
	if err != nil {
		return response{}, fmt.Errorf("invalid request URL")
	}
	if in.auth.token != "" {
		req.Header.Set("Authorization", "Bearer "+in.auth.token)
	}
	if in.auth.key != "" {
		req.Header.Set("X-API-Key", in.auth.key)
	}
	if in.auth.tenant != "" {
		req.Header.Set("X-Tenant", in.auth.tenant)
	}
	for name, values := range in.headers {
		req.Header[name] = values
	}
	res, err := c.http.Do(req)
	if err != nil {
		// Redirect URLs may contain codes. Never print URLs or credential values.
		return response{}, fmt.Errorf("%s %s: connection failed", in.method, req.URL.Path)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return response{}, fmt.Errorf("read response")
	}
	return response{status: res.StatusCode, body: body, headers: res.Header, url: res.Request.URL}, nil
}

func (c *client) call(t *testing.T, in request) response {
	t.Helper()
	res, err := c.do(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func status(t *testing.T, res response, want int) {
	t.Helper()
	if res.status != want {
		t.Fatalf("HTTP %d, want %d", res.status, want)
	}
}

func denied(t *testing.T, res response) {
	t.Helper()
	if res.status != http.StatusUnauthorized && res.status != http.StatusForbidden {
		t.Fatalf("HTTP %d, want 401 or 403", res.status)
	}
}

func jsonBody(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal("encode request JSON")
	}
	return data
}

func jsonHeaders() http.Header { return http.Header{"Content-Type": {"application/json"}} }

func await(t *testing.T, description string, check func() error) {
	t.Helper()
	if err := poll(45*time.Second, check); err != nil {
		t.Fatalf("%s: %v", description, err)
	}
}

func poll(timeout time.Duration, check func() error) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if last = check(); last == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return last
}

func unique(t *testing.T) string {
	t.Helper()
	var data [8]byte
	if _, err := rand.Read(data[:]); err != nil {
		t.Fatal("generate test identity")
	}
	return "conformance-" + hex.EncodeToString(data[:])
}

var suite struct {
	started time.Time
	tokens  map[string]string
	keys    map[string]string
}

func reader(tenant tenant) credentials {
	return credentials{token: suite.tokens[tenant.user], tenant: tenant.name}
}

func writer(tenant tenant, resource string) credentials {
	return credentials{key: suite.keys[tenant.name+"-"+resource], tenant: tenant.name}
}

func (c *client) token(user, origin string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"sandbox"}, "client_secret": {"sandbox-only"}, "subject": {user}}
	res, err := c.do(request{method: "POST", target: origin + "/token", body: []byte(form.Encode()), headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}})
	if err != nil {
		return "", err
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if res.status != 200 || json.Unmarshal(res.body, &token) != nil || token.AccessToken == "" {
		return "", fmt.Errorf("mock token endpoint returned no token (HTTP %d)", res.status)
	}
	return token.AccessToken, nil
}

func TestMain(m *testing.M) {
	if err := setupSuite(); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox conformance setup:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func setupSuite() error {
	c, err := newClient()
	if err != nil {
		return err
	}
	defer c.transport.CloseIdleConnections()
	suite.started = time.Now()
	if os.Getenv("SANDBOX_TENANCY") == "1" {
		return poll(2*time.Minute, alertmanagerReady)
	}
	suite.tokens = make(map[string]string)
	suite.keys = make(map[string]string)
	for _, tenant := range tenants {
		for _, resource := range []string{"metrics", "logs"} {
			name := tenant.name + "-" + resource
			key, err := os.ReadFile(filepath.Join("..", "generated", "writers", name+".key"))
			if err != nil {
				return fmt.Errorf("demo key %s unavailable; run make sandbox-test", name)
			}
			suite.keys[name] = string(key)
		}
	}
	return poll(2*time.Minute, func() error {
		for _, user := range []string{"alice", "bob", "unassigned"} {
			token, err := c.token(user, issuer)
			if err != nil {
				return err
			}
			suite.tokens[user] = token
		}
		return sandboxReady(c)
	})
}

func browserReady(origin, user string) error {
	browser, err := newClient()
	if err != nil {
		return err
	}
	defer browser.transport.CloseIdleConnections()
	return browser.tryLogin(origin, user)
}

func alertmanagerReady() error {
	return browserReady(alertsOrigin, "alice")
}

func sandboxReady(c *client) error {
	if err := alertmanagerReady(); err != nil {
		return fmt.Errorf("shared Alertmanager readiness: %w", err)
	}
	for _, tenant := range tenants {
		res, err := c.do(queryRequest("/prometheus/api/v1/query", "GET", "up", reader(tenant)))
		if err != nil {
			return err
		}
		if err := scopedQuery(res, tenant.name); err != nil {
			return fmt.Errorf("%s metrics readiness: %w", tenant.name, err)
		}
		if err := browserReady(prometheusOrigin(tenant.name), tenant.user); err != nil {
			return fmt.Errorf("%s prometheus browser readiness: %w", tenant.name, err)
		}
	}
	return nil
}
