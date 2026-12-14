//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/rhobs/auth-gateway/e2e/internal/framework"
	gatewayapi "github.com/rhobs/auth-gateway/pkg/api"
	gatewayconfig "github.com/rhobs/auth-gateway/pkg/gateway"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	oidcUIHost     = "alerts.oidc.auth-gateway.test"
	oidcPublicHost = "public.oidc.auth-gateway.test"
	oidcTestImage  = "auth-gateway-oidc-test:local"
)

var oidcNamespace = e2eNamespace("auth-gateway-oidc-e2e")

type oidcBrowser struct {
	client *http.Client
}

type oidcResponse struct {
	status  int
	headers http.Header
	body    []byte
}

var _ = Describe("OIDC browser login", Label("gateway", "oidc", "authentication", "authorization", "namespace-"+oidcNamespace), Ordered, func() {
	var gatewayAddress, providerAddress, issuerHost, adminAddress string
	var roots *x509.CertPool
	newBrowser := func() *oidcBrowser {
		jar, err := cookiejar.New(nil)
		Expect(err).NotTo(HaveOccurred())
		gatewayTarget, providerTarget := gatewayAddress, providerAddress
		transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				switch host {
				case oidcUIHost, oidcPublicHost:
					address = gatewayTarget
				case issuerHost:
					address = providerTarget
				default:
					return nil, fmt.Errorf("unexpected browser host %q", host)
				}
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		}
		DeferCleanup(transport.CloseIdleConnections)
		return &oidcBrowser{client: &http.Client{Transport: transport, Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
	}
	BeforeAll(func(ctx SpecContext) {
		DeferCleanup(func() { deleteNamespaceInBackground(oidcNamespace) })
		Expect(env.BuildAndLoadGoImage(ctx, "./e2e/cmd/oidc-test-server", oidcTestImage)).To(Succeed())
		Expect(resetE2ENamespace(ctx, oidcNamespace)).To(Succeed())
		issuerHost = "oidc." + oidcNamespace + ".svc.cluster.local"
		certificates, err := makeJWTTestCertificates([]string{issuerHost, oidcUIHost, oidcPublicHost})
		Expect(err).NotTo(HaveOccurred())
		roots = x509.NewCertPool()
		roots.AddCert(certificates.root)
		manifest, err := oidcProviderManifest(oidcNamespace, "https://"+issuerHost+":8443", certificates)
		Expect(err).NotTo(HaveOccurred())
		Expect(env.Apply(ctx, oidcNamespace, manifest)).To(Succeed())
		backend, err := env.Fixture("httpbin.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(env.Apply(ctx, oidcNamespace, backend)).To(Succeed())
		fixture, err := env.Fixture("oidc-gateway.yaml")
		Expect(err).NotTo(HaveOccurred())
		config, err := gatewayconfig.Load(bytes.NewReader(fixture))
		Expect(err).NotTo(HaveOccurred())
		config.Kubernetes.Namespace = oidcNamespace
		o := config.Authenticators[0].OIDC
		o.Issuer = "https://" + issuerHost + ":8443"
		o.AuthorizationEndpoint = o.Issuer + "/authorize"
		o.TokenEndpoint.URI = o.Issuer + "/token"
		o.JWKS.URI = o.Issuer + "/jwks"
		ca := &gatewayapi.TrustedCA{ConfigMap: &gatewayapi.CAConfigMap{Name: "oidc-ca", Key: "ca.pem"}}
		o.JWKS.TrustedCA, o.TokenEndpoint.TrustedCA = ca, ca
		resources, err := gatewayconfig.GenerateKubernetes(config)
		Expect(err).NotTo(HaveOccurred())
		generated, err := resources.YAML()
		Expect(err).NotTo(HaveOccurred())
		Expect(env.Apply(ctx, oidcNamespace, generated)).To(Succeed())
		for _, deployment := range []string{"oidc", "httpbin", "auth-gateway"} {
			Expect(env.WaitForDeployment(ctx, oidcNamespace, deployment, 4*time.Minute)).To(Succeed())
		}
		gatewayAddress = env.ForwardWithCleanup(ctx, oidcNamespace, "service/auth-gateway", 443)
		providerAddress = env.ForwardWithCleanup(ctx, oidcNamespace, "service/oidc", 8443)
		adminAddress = env.ForwardWithCleanup(ctx, oidcNamespace, "deployment/auth-gateway", 9901)
		warmup := newBrowser()
		Expect(waitForSuccessfulRequest(ctx, "OIDC provider and gateway", 45*time.Second, time.Second, func(ctx context.Context) error {
			target := "https://" + oidcUIHost + "/anything"
			if err := warmup.tryLogin(ctx, target, ""); err != nil {
				return err
			}
			response := warmup.request(ctx, http.MethodGet, target, "", nil)
			if response.status != http.StatusOK {
				return fmt.Errorf("authenticated request status %d", response.status)
			}
			return nil
		})).To(Succeed())
	}, NodeTimeout(12*time.Minute))

	BeforeEach(func(ctx SpecContext) {
		// A TLS reset must not close the forward used by later specs.
		gatewayAddress = env.ForwardWithCleanup(ctx, oidcNamespace, "service/auth-gateway", 443)
	})

	It("redirects anonymous browsers and restores the original path and query after PKCE login", func(ctx SpecContext) {
		browser := newBrowser()
		original := "https://" + oidcUIHost + "/anything/alerts?view=active"
		browser.login(ctx, original, "")
		status, body := expectUpstreamRequestDelta(ctx, adminAddress, "api-alertmanager", "OIDC session", 1, func() (int, []byte, error) {
			response := browser.request(ctx, http.MethodPost, original, "silence request", http.Header{"Content-Type": {"text/plain"}, "Origin": {"https://" + oidcUIHost}, "X-Forwarded-User": {"spoofed"}, "X-Forwarded-Email": {"spoofed"}, "Authorization": {"Bearer spoofed"}, "X-Auth-Gateway-Oidc-Id-Token": {"spoofed"}, "Cookie": {"app=keep"}})
			return response.status, response.body, nil
		})
		Expect(status).To(Equal(http.StatusOK), string(body))
		echo, err := decodeHTTPBinEcho(body)
		Expect(err).NotTo(HaveOccurred())
		Expect(echo.Method).To(Equal(http.MethodPost))
		Expect(echo.URL).To(HaveSuffix("/anything/alerts?view=active"))
		Expect(echo.Data).To(Equal("silence request"))
		Expect(headerValue(echo.Headers, "X-Forwarded-User")).To(Equal("test-user"))
		Expect(headerValue(echo.Headers, "X-Forwarded-Email")).To(Equal("test@example.test"))
		Expect(headerValue(echo.Headers, "Authorization")).To(BeEmpty())
		Expect(headerValue(echo.Headers, "X-Auth-Gateway-Oidc-Id-Token")).To(BeEmpty())
		Expect(headerValue(echo.Headers, "Cookie")).To(Equal("app=keep"))
	})

	It("rejects untrusted browser write origins before the backend", func(ctx SpecContext) {
		browser := newBrowser()
		origin := "https://" + oidcUIHost
		target := origin + "/anything"
		browser.login(ctx, target, "")
		for _, headers := range []http.Header{
			nil,
			{"Origin": {"https://evil.example.test"}},
			{"Origin": {"null"}},
			{"Origin": {origin + ":8443"}},
			{"Referer": {"https://evil.example.test/page"}},
			{"Origin": {"https://evil.example.test"}, "Referer": {origin + "/page"}},
		} {
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				expectDeniedBeforeUpstream(ctx, adminAddress, "api-alertmanager", "CSRF "+method, http.StatusForbidden, func() (int, []byte, error) {
					res := browser.request(ctx, method, target, "blocked write", headers)
					return res.status, res.body, nil
				})
			}
		}
		for _, headers := range []http.Header{{"Origin": {origin}}, {"Referer": {origin + "/page?values=a,b"}}} {
			headers.Set("Content-Type", "text/plain")
			status, body := expectUpstreamRequestDelta(ctx, adminAddress, "api-alertmanager", "same-origin write", 1, func() (int, []byte, error) {
				res := browser.request(ctx, http.MethodPost, target, "allowed write", headers)
				return res.status, res.body, nil
			})
			Expect(status).To(Equal(http.StatusOK), string(body))
			echo, err := decodeHTTPBinEcho(body)
			Expect(err).NotTo(HaveOccurred())
			Expect(echo.Method).To(Equal(http.MethodPost))
			Expect(echo.URL).To(HaveSuffix("/anything"))
			Expect(headerValue(echo.Headers, "Content-Type")).To(Equal("text/plain"))
			Expect(echo.Data).To(Equal("allowed write"))
		}
	}, NodeTimeout(3*time.Minute))

	It("denies untrusted ID tokens and users outside the required group before the backend", func(ctx SpecContext) {
		for _, test := range []struct {
			mode   string
			status int
		}{{"bad-signature", 401}, {"wrong-audience", 403}, {"wrong-issuer", 401}, {"denied", 403}, {"missing-subject", 401}, {"missing-expiry", 401}} {
			browser := newBrowser()
			target := "https://" + oidcUIHost + "/anything"
			browser.login(ctx, target, test.mode)
			expectDeniedBeforeUpstream(ctx, adminAddress, "api-alertmanager", test.mode, test.status, func() (int, []byte, error) {
				response := browser.request(ctx, http.MethodGet, target, "", nil)
				return response.status, response.body, nil
			})
		}
	})

	It("rejects forged sessions and keeps separate login flows isolated", func(ctx SpecContext) {
		browser := newBrowser()
		target := "https://" + oidcUIHost + "/anything"
		browser.login(ctx, target, "")
		isolated := browser.request(ctx, http.MethodGet, "https://"+oidcUIHost+"/other/anything", "", nil)
		Expect(isolated.status).To(Equal(http.StatusFound))
		u, err := url.Parse(target)
		Expect(err).NotTo(HaveOccurred())
		for _, cookie := range browser.client.Jar.Cookies(u) {
			if strings.HasSuffix(cookie.Name, "-HMAC") || strings.HasSuffix(cookie.Name, "-RefreshToken") {
				cookie.Value = "forged"
				cookie.Path = "/"
				cookie.Secure = true
				browser.client.Jar.SetCookies(u, []*http.Cookie{cookie})
			}
		}
		expectDeniedBeforeUpstream(ctx, adminAddress, "api-alertmanager", "forged cookie", http.StatusFound, func() (int, []byte, error) {
			response := browser.request(ctx, http.MethodGet, target, "", http.Header{"Authorization": {"Bearer forged"}, "X-Auth-Gateway-Oidc-Id-Token": {"forged"}})
			return response.status, response.body, nil
		})
	})

	It("refreshes expired sessions and uses the new ID-token claims", func(ctx SpecContext) {
		browser := newBrowser()
		target := "https://" + oidcUIHost + "/anything"
		browser.login(ctx, target, "refresh")
		Eventually(func() string {
			response := browser.request(ctx, http.MethodGet, target, "", nil)
			if response.status != http.StatusOK {
				return fmt.Sprintf("status %d", response.status)
			}
			echo, err := decodeHTTPBinEcho(response.body)
			if err != nil {
				return err.Error()
			}
			return headerValue(echo.Headers, "X-Forwarded-User")
		}).WithContext(ctx).WithTimeout(15 * time.Second).WithPolling(time.Second).Should(Equal("refreshed-user"))
	})

	It("clears the browser session on logout and leaves public routes accessible", func(ctx SpecContext) {
		browser := newBrowser()
		target := "https://" + oidcUIHost + "/anything"
		browser.login(ctx, target, "")
		logout := browser.request(ctx, http.MethodGet, "https://"+oidcUIHost+"/oauth2/logout", "", nil)
		Expect(logout.status).To(Equal(http.StatusFound))
		response := browser.request(ctx, http.MethodGet, target, "", nil)
		Expect(response.status).To(Equal(http.StatusFound))
		health := browser.request(ctx, http.MethodGet, "https://"+oidcUIHost+"/status/200", "", nil)
		Expect(health.status).To(Equal(http.StatusOK), string(health.body))
		public := browser.request(ctx, http.MethodGet, "https://"+oidcPublicHost+"/anything", "", http.Header{"Cookie": {"app=public; __Host-auth-gateway-forged=remove"}})
		Expect(public.status).To(Equal(http.StatusOK), string(public.body))
		echo, err := decodeHTTPBinEcho(public.body)
		Expect(err).NotTo(HaveOccurred())
		Expect(headerValue(echo.Headers, "Cookie")).To(Equal("app=public"))
	})

	It("reserves callback and logout paths for GET requests", func(ctx SpecContext) {
		browser := newBrowser()
		for _, path := range []string{"/oauth2/callback", "/oauth2/logout"} {
			expectDeniedBeforeUpstream(ctx, adminAddress, "api-alertmanager", "unsupported callback method", http.StatusMethodNotAllowed, func() (int, []byte, error) {
				response := browser.request(ctx, http.MethodPost, "https://"+oidcUIHost+path, "", nil)
				return response.status, response.body, nil
			})
		}
	})

	It("rejects callbacks without valid login state", func(ctx SpecContext) {
		browser := newBrowser()
		expectDeniedBeforeUpstream(ctx, adminAddress, "api-alertmanager", "forged callback", http.StatusUnauthorized, func() (int, []byte, error) {
			response := browser.request(ctx, http.MethodGet, "https://"+oidcUIHost+"/oauth2/callback?code=forged&state=forged", "", nil)
			return response.status, response.body, nil
		})
	})
})

func (b *oidcBrowser) request(ctx context.Context, method, target, body string, headers http.Header) oidcResponse {
	request, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	Expect(err).NotTo(HaveOccurred())
	if headers != nil {
		request.Header = headers.Clone()
	}
	response, err := b.client.Do(request)
	Expect(err).NotTo(HaveOccurred())
	defer func() { Expect(response.Body.Close()).To(Succeed()) }()
	data, err := io.ReadAll(response.Body)
	Expect(err).NotTo(HaveOccurred())
	return oidcResponse{status: response.StatusCode, headers: response.Header, body: data}
}

func (b *oidcBrowser) login(ctx context.Context, target, mode string) {
	Expect(b.tryLogin(ctx, target, mode)).To(Succeed())
}

func (b *oidcBrowser) tryLogin(ctx context.Context, target, mode string) error {
	initial := b.request(ctx, http.MethodGet, target, "", nil)
	if initial.status != http.StatusFound {
		return fmt.Errorf("login start status %d", initial.status)
	}
	for _, cookie := range (&http.Response{Header: initial.headers}).Cookies() {
		if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" || cookie.Path != "/" {
			return fmt.Errorf("login cookie %s lacks required security attributes", cookie.Name)
		}
	}
	authorize, err := url.Parse(initial.headers.Get("Location"))
	if err != nil {
		return err
	}
	query := authorize.Query()
	query.Set("test_mode", mode)
	authorize.RawQuery = query.Encode()
	callback := b.request(ctx, http.MethodGet, authorize.String(), "", nil)
	if callback.status != http.StatusFound {
		return fmt.Errorf("provider authorization status %d", callback.status)
	}
	completed := b.request(ctx, http.MethodGet, callback.headers.Get("Location"), "", nil)
	if completed.status != http.StatusFound {
		return fmt.Errorf("token exchange status %d", completed.status)
	}
	if completed.headers.Get("Location") != target {
		return fmt.Errorf("login did not restore original URL")
	}
	return nil
}

func oidcProviderManifest(namespace, issuer string, certificates *jwtTestCertificates) ([]byte, error) {
	labels := map[string]string{"app": "oidc"}
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: namespace} }
	tlsSecret := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: meta("alerts-tls"), Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: certificates.chainPEM, corev1.TLSPrivateKeyKey: certificates.keyPEM}}
	credentials := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: meta("browser-sso"), Data: map[string][]byte{"client-secret": []byte("dummy-oidc-client-secret"), "hmac-secret": []byte("0123456789abcdef0123456789abcdef")}}
	ca := &corev1.ConfigMap{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}, ObjectMeta: meta("oidc-ca"), Data: map[string]string{"ca.pem": string(certificates.caPEM)}}
	deployment := &appsv1.Deployment{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, ObjectMeta: meta("oidc"), Spec: appsv1.DeploymentSpec{
		Replicas: new(int32(1)), Selector: &metav1.LabelSelector{MatchLabels: labels}, Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "oidc", Image: oidcTestImage, ImagePullPolicy: corev1.PullNever, Args: []string{"-issuer", issuer}, Ports: []corev1.ContainerPort{{Name: "https", ContainerPort: 8443}}, ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(8443)}}, PeriodSeconds: 1}, VolumeMounts: []corev1.VolumeMount{{Name: "tls", MountPath: "/tls", ReadOnly: true}}}},
			Volumes:    []corev1.Volume{{Name: "tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "alerts-tls"}}}},
		}},
	}}
	service := &corev1.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: meta("oidc"), Spec: corev1.ServiceSpec{Selector: labels, Ports: []corev1.ServicePort{{Name: "https", Port: 8443, TargetPort: intstr.FromInt(8443)}}}}
	return yamlDocuments(tlsSecret, credentials, ca, deployment, service)
}

func TestOIDCScenarioConfig(t *testing.T) {
	root, err := framework.Root()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join(root, "e2e", "fixtures", "oidc-gateway.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := gatewayconfig.Load(bytes.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gatewayconfig.GenerateKubernetes(config); err != nil {
		t.Fatal(err)
	}
}
