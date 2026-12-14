package gateway

import (
	"slices"
	"strings"
	"testing"
	"time"

	csrf "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/csrf/v3"
	jwt "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/jwt_authn/v3"
	oauth "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/oauth2/v3"
	gatewayapi "github.com/rhobs/auth-gateway/pkg/api"
)

func TestValidateOIDC(t *testing.T) {
	for _, test := range []struct {
		name, want string
		edit       func(*gatewayapi.Config)
	}{
		{"missing issuer", ".issuer", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Issuer = "" }},
		{"HTTP issuer", ".issuer", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Issuer = "http://sso.example.test" }},
		{"HTTP authorize", ".authorization_endpoint", func(c *gatewayapi.Config) {
			c.Authenticators[0].OIDC.AuthorizationEndpoint = "http://sso.example.test/authorize"
		}},
		{"invalid token port", ".token_endpoint.uri", func(c *gatewayapi.Config) {
			c.Authenticators[0].OIDC.TokenEndpoint.URI = "https://sso.example.test:65536/token"
		}},
		{"token userinfo", ".token_endpoint.uri", func(c *gatewayapi.Config) {
			c.Authenticators[0].OIDC.TokenEndpoint.URI = "https://user@sso.example.test/token"
		}},
		{"token timeout", ".token_endpoint", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.TokenEndpoint.Timeout = duration(0) }},
		{"token connect timeout", ".token_endpoint", func(c *gatewayapi.Config) {
			c.Authenticators[0].OIDC.TokenEndpoint.ConnectTimeout = duration(6 * time.Second)
		}},
		{"token DNS", ".dns_lookup_family", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.TokenEndpoint.DNSLookupFamily = "unknown" }},
		{"HTTP JWKS", ".jwks.uri", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.JWKS.URI = "http://sso.example.test/jwks" }},
		{"missing client", ".client_id", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.ClientID = "" }},
		{"missing openid", ".scopes", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Scopes = []string{"email"} }},
		{"duplicate scope", ".scopes", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Scopes = []string{"openid", "openid"} }},
		{"scope whitespace", ".scopes", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Scopes = []string{"openid", "profile email"} }},
		{"missing secret", ".credentials.secret", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Credentials.Secret = "" }},
		{"invalid secret", ".credentials.secret", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Credentials.Secret = "Bad_Secret" }},
		{"secret and file", ".credentials", func(c *gatewayapi.Config) { c.Authenticators[0].OIDC.Credentials.ClientSecretFile = "/client" }},
		{"wrong authenticator type", "wrong type", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication = &gatewayapi.Authentication{JWT: &gatewayapi.JWTAuthentication{Providers: []string{"browser-sso"}}}
		}},
		{"multiple methods", "exactly one", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.APIKey = &gatewayapi.AuthenticatorReference{Authenticator: "browser-sso"}
		}},
		{"wrong callback host", ".redirect_uri", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.OIDC.RedirectURI = "https://other.example.test/callback"
		}},
		{"HTTP callback", ".redirect_uri", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.OIDC.RedirectURI = "http://alerts.example.test/callback"
		}},
		{"callback query", ".redirect_uri", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.OIDC.RedirectURI = "https://alerts.example.test/callback?x=y"
		}},
		{"callback template", ".redirect_uri", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.OIDC.RedirectURI = "https://%REQ(:authority)%/callback"
		}},
		{"root callback", ".redirect_uri", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.OIDC.RedirectURI = "https://alerts.example.test/"
		}},
		{"relative logout", ".logout_path", func(c *gatewayapi.Config) { c.Servers[0].APIs[0].Access[0].Authentication.OIDC.LogoutPath = "logout" }},
		{"callback logout overlap", ".logout_path", func(c *gatewayapi.Config) {
			c.Servers[0].APIs[0].Access[0].Authentication.OIDC.LogoutPath = "/oauth2/callback"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := loadConfigCase(t, "oidc-auth")
			test.edit(&c)
			if err := Validate(c); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() = %v, want %q", err, test.want)
			}
		})
	}
}

func TestOIDCFileCredentials(t *testing.T) {
	c := loadConfigCase(t, "oidc-auth")
	c.Kubernetes = nil
	c.Authenticators[0].OIDC.Credentials = gatewayapi.OIDCCredentials{ClientSecretFile: "/run/oidc/client", HMACSecretFile: "/run/oidc/hmac"}
	files, err := Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	secrets := decodeBootstrap(t, files.EnvoyBootstrap.Contents).StaticResources.Secrets
	if len(secrets) != 2 || secrets[0].GetGenericSecret().Secret.GetFilename() != "/run/oidc/client" || secrets[1].GetGenericSecret().Secret.GetFilename() != "/run/oidc/hmac" {
		t.Fatal("bootstrap must reference the two credential files")
	}
	c.Authenticators[0].OIDC.Credentials.HMACSecretFile = "relative"
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "hmac_secret_file") {
		t.Fatalf("relative file: %v", err)
	}
	c.Authenticators[0].OIDC.Credentials.HMACSecretFile = "/run/oidc/client"
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "different") {
		t.Fatalf("shared file: %v", err)
	}
}

func TestOIDCGeneratedBrowserFlow(t *testing.T) {
	c := loadConfigCase(t, "oidc-auth")
	files, err := Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	manager := firstHTTPManager(t, files.EnvoyBootstrap.Contents)
	var filterNames []string
	var verifier jwt.JwtAuthentication
	for _, filter := range manager.HttpFilters {
		filterNames = append(filterNames, filter.Name)
		if filter.Name == "envoy.filters.http.jwt_authn" {
			if err := filter.GetTypedConfig().UnmarshalTo(&verifier); err != nil {
				t.Fatal(err)
			}
		}
	}
	if slices.Index(filterNames, "envoy.filters.http.oauth2") >= slices.Index(filterNames, "envoy.filters.http.jwt_authn") || slices.Index(filterNames, "envoy.filters.http.jwt_authn") >= slices.Index(filterNames, "envoy.filters.http.rbac") {
		t.Fatal("browser session and ID token must be verified before authorization")
	}
	provider := verifier.Providers["browser-sso"]
	if provider == nil || !provider.RequireExpiration || !slices.Equal(provider.Audiences, []string{"alertmanager"}) || len(provider.FromHeaders) != 1 || provider.FromHeaders[0].Name != "x-auth-gateway-oidc-id-token" {
		t.Fatal("ID token must be read from the trusted internal header and checked for client audience and expiry")
	}
	routes := manager.GetRouteConfig().VirtualHosts[0].Routes
	if routes[0].Match.GetPath() != "/oauth2/callback" || routes[2].Match.GetPath() != "/oauth2/logout" {
		t.Fatal("callback and logout routes must precede the UI prefix")
	}
	for _, r := range routes[:4] {
		if r.Tracing == nil || r.Tracing.OverallSampling == nil || r.Tracing.OverallSampling.Numerator != 0 {
			t.Fatal("callback and logout routes must disable tracing, including unsupported methods")
		}
	}
	for _, index := range []int{0, 2, 4} {
		r := routes[index]
		var native oauth.OAuth2PerRoute
		if err := r.TypedPerFilterConfig["envoy.filters.http.oauth2"].UnmarshalTo(&native); err != nil {
			t.Fatal(err)
		}
		if native.Config.ForwardIdToken.GetHeader() != "x-auth-gateway-oidc-id-token" || native.Config.ForwardBearerToken || native.Config.DisableTokenEncryption || native.Config.PreserveAuthorizationHeader {
			t.Fatal("browser flow must use encrypted cookies and provide only the ID token internally")
		}
		if native.Config.OriginalRequestUri != "https://alerts.example.test" || !slices.Equal(native.Config.AllowedRedirectDomains, []string{"alerts.example.test"}) {
			t.Fatal("redirect origins must be fixed to the configured UI host")
		}
	}
	resources, err := GenerateKubernetes(c)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, volume := range resources.Deployment.Spec.Template.Spec.Volumes {
		if volume.Name == "oidc-browser-sso" {
			found = volume.Secret != nil && volume.Secret.SecretName == "browser-sso" && len(volume.Secret.Items) == 2
		}
	}
	if !found {
		t.Fatal("missing existing OIDC credential Secret mount")
	}
}

func TestOIDCFlowSharingAndPathIsolation(t *testing.T) {
	c := loadConfigCase(t, "oidc-auth")
	secondAPI := cloneAPI(c.APIs[0])
	secondAPI.Name = "other-ui"
	secondAPI.Routes[0].Path.Value.Text = "/other/"
	c.APIs[0].Routes[0].Path.Value.Text = "/alerts/"
	c.APIs = append(c.APIs, secondAPI)
	secondBinding := cloneAPIBinding(c.Servers[0].APIs[0])
	secondBinding.Name = secondAPI.Name
	c.Servers[0].APIs = append(c.Servers[0].APIs, secondBinding)
	resolved := resolveTestConfig(t, c)
	if len(resolved.servers[0].oidc) != 1 {
		t.Fatal("identical provider and callback settings must share a browser session")
	}
	c.Servers[0].APIs[1].Access[0].Authentication.OIDC.RedirectURI = "https://alerts.example.test/other/callback"
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("overlapping logout paths: %v", err)
	}
	c.Servers[0].APIs[1].Access[0].Authentication.OIDC.LogoutPath = "/other/logout"
	resolved = resolveTestConfig(t, c)
	if len(resolved.servers[0].oidc) != 2 || resolved.servers[0].bindings[0].access[0].oidc.id == resolved.servers[0].bindings[1].access[0].oidc.id {
		t.Fatal("different flows must have independent cookie identities")
	}
}

func TestOIDCCSRFOnlyAppliesToBrowserRoutes(t *testing.T) {
	files, err := Generate(loadConfigCase(t, "oidc-auth"))
	if err != nil {
		t.Fatal(err)
	}
	manager := firstHTTPManager(t, files.EnvoyBootstrap.Contents)
	csrfIndex, oauthIndex := -1, -1
	for index, filter := range manager.HttpFilters {
		if filter.Name == "envoy.filters.http.oauth2" {
			oauthIndex = index
		}
		if filter.Name != "envoy.filters.http.csrf" {
			continue
		}
		csrfIndex = index
		var policy csrf.CsrfPolicy
		if err := filter.GetTypedConfig().UnmarshalTo(&policy); err != nil {
			t.Fatal(err)
		}
		if policy.FilterEnabled == nil || policy.FilterEnabled.DefaultValue == nil || policy.FilterEnabled.DefaultValue.Numerator != 0 {
			t.Fatal("CSRF must default to disabled outside browser routes")
		}
	}
	if csrfIndex < 0 || oauthIndex < 0 || csrfIndex >= oauthIndex {
		t.Fatal("CSRF must run before browser login")
	}
	for _, r := range manager.GetRouteConfig().VirtualHosts[0].Routes {
		config := r.TypedPerFilterConfig["envoy.filters.http.csrf"]
		browser := r.GetRoute() != nil && r.TypedPerFilterConfig["envoy.filters.http.oauth2"] != nil
		if !browser {
			if config != nil {
				t.Fatalf("control or fallback route %q must not enable CSRF", r.Name)
			}
			continue
		}
		var policy csrf.CsrfPolicy
		if config == nil {
			t.Fatalf("browser route %q has no CSRF policy", r.Name)
		}
		if err := config.UnmarshalTo(&policy); err != nil {
			t.Fatal(err)
		}
		if policy.GetFilterEnabled().GetDefaultValue().GetNumerator() != 100 || policy.ShadowEnabled != nil || len(policy.AdditionalOrigins) != 0 {
			t.Fatal("browser CSRF must be enforced for every request without additional origins")
		}
	}
}
