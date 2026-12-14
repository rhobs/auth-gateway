package gateway

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	cluster "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	route "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	csrf "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/csrf/v3"
	lua "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/lua/v3"
	oauth "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/oauth2/v3"
	httpRBAC "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/rbac/v3"
	hcm "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tls "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcher "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	envoytype "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	gatewayapi "github.com/rhobs/auth-gateway/pkg/api"
	"google.golang.org/protobuf/types/known/anypb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	oidcFilterName        = "envoy.filters.http.oauth2"
	csrfFilterName        = "envoy.filters.http.csrf"
	oidcIDTokenHeader     = "x-auth-gateway-oidc-id-token"
	oidcCookieFilterName  = "auth_gateway.oidc.cookies"
	oidcSecretDirectory   = "/etc/auth-gateway-oidc"
	oidcClientSecretKey   = "client-secret"
	oidcHMACSecretKey     = "hmac-secret"
	defaultOIDCLogoutPath = "/oauth2/logout"
)

type resolvedOIDC struct {
	id             string
	authentication gatewayapi.OIDCAuthentication
	authenticator  gatewayapi.Authenticator
	hostname       string
}

// authenticatorJWT describes the token verified by the native JWT filter.
func authenticatorJWT(a gatewayapi.Authenticator) *gatewayapi.JWTAuthenticator {
	if a.OIDC != nil {
		return &gatewayapi.JWTAuthenticator{Issuer: a.OIDC.Issuer, JWKS: a.OIDC.JWKS, Audiences: []string{a.OIDC.ClientID}}
	}
	return a.JWT
}

func cloneOIDC(o gatewayapi.OIDCAuthenticator) gatewayapi.OIDCAuthenticator {
	o.JWKS = cloneJWKSConfig(o.JWKS)
	o.Scopes = slices.Clone(o.Scopes)
	o.TokenEndpoint.Timeout = clonePointer(o.TokenEndpoint.Timeout)
	o.TokenEndpoint.ConnectTimeout = clonePointer(o.TokenEndpoint.ConnectTimeout)
	o.TokenEndpoint.TrustedCA = cloneConfigPointer(o.TokenEndpoint.TrustedCA, cloneTrustedCA)
	return o
}

func withDefaultsOIDC(o gatewayapi.OIDCAuthenticator) gatewayapi.OIDCAuthenticator {
	o.JWKS = withDefaultsJWKSConfig(o.JWKS)
	o.TokenEndpoint.Timeout = withDefaultDuration(o.TokenEndpoint.Timeout, 5*time.Second)
	o.TokenEndpoint.ConnectTimeout = withDefaultDuration(o.TokenEndpoint.ConnectTimeout, 5*time.Second)
	if o.TokenEndpoint.DNSLookupFamily == "" {
		o.TokenEndpoint.DNSLookupFamily = jwksDNSLookupFamilyV4Only
	}
	if o.Scopes == nil {
		o.Scopes = []string{"openid"}
	}
	return o
}

func validateHTTPSURL(field, value string, allowQuery bool) error {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != httpsProtocolToken || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t#") {
		return fmt.Errorf("%s must be an absolute HTTPS URL without user information or a fragment", field)
	}
	if !validHost(strings.ToLower(u.Hostname())) || strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("%s must use a valid DNS name or IP address and optional port", field)
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%s must use a valid port", field)
		}
	}
	if !allowQuery && (u.RawQuery != "" || u.ForceQuery) {
		return fmt.Errorf("%s must not contain query parameters", field)
	}
	return nil
}

func validateOIDC(field string, o gatewayapi.OIDCAuthenticator, kubernetes bool) error {
	for _, setting := range []struct {
		name, value string
		query       bool
	}{
		{"issuer", o.Issuer, false},
		{"authorization_endpoint", o.AuthorizationEndpoint, true},
		{"token_endpoint.uri", o.TokenEndpoint.URI, true},
	} {
		if err := validateHTTPSURL(field+"."+setting.name, setting.value, setting.query); err != nil {
			return err
		}
	}
	if !validCredentialText(o.ClientID) {
		return fmt.Errorf("%s.client_id must be nonempty without controls or surrounding whitespace", field)
	}
	if err := validateJWTAuthenticator(field, *authenticatorJWT(gatewayapi.Authenticator{OIDC: &o})); err != nil {
		return err
	}
	if err := validateJWKSConfig(o.JWKS, field+".jwks", kubernetes); err != nil {
		return err
	}
	if err := validateOIDCTokenEndpoint(field+".token_endpoint", o.TokenEndpoint, kubernetes); err != nil {
		return err
	}
	if !slices.Contains(o.Scopes, "openid") {
		return fmt.Errorf("%s.scopes must include openid", field)
	}
	seen := make(map[string]bool)
	for _, scope := range o.Scopes {
		if seen[scope] || scope == "" || strings.ContainsFunc(scope, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' || r == '\\' }) {
			return fmt.Errorf("%s.scopes must contain unique OAuth scope tokens", field)
		}
		seen[scope] = true
	}
	return validateOIDCCredentials(field+".credentials", o.Credentials, kubernetes)
}

func validateOIDCTokenEndpoint(field string, e gatewayapi.OIDCTokenEndpoint, kubernetes bool) error {
	if err := validateDNSLookupFamily(field+".dns_lookup_family", e.DNSLookupFamily); err != nil {
		return err
	}
	if err := validateDuration(field+".timeout", e.Timeout, false); err != nil {
		return err
	}
	if err := validateDuration(field+".connect_timeout", e.ConnectTimeout, false); err != nil {
		return err
	}
	if *e.ConnectTimeout > *e.Timeout {
		return fmt.Errorf("%s.connect_timeout must not exceed timeout", field)
	}
	return validateTrustedCA(field+".trusted_ca", e.TrustedCA, kubernetes)
}

func validateOIDCCredentials(field string, c gatewayapi.OIDCCredentials, kubernetes bool) error {
	if c.Secret != "" {
		if len(validation.IsDNS1123Subdomain(c.Secret)) != 0 {
			return fmt.Errorf("%s.secret must be a Kubernetes Secret name", field)
		}
		if c.ClientSecretFile != "" || c.HMACSecretFile != "" {
			return fmt.Errorf("%s must select secret or credential files", field)
		}
		return nil
	}
	if kubernetes {
		return fmt.Errorf("%s.secret is required when generating Kubernetes resources", field)
	}
	for _, file := range []struct{ name, value string }{{"client_secret_file", c.ClientSecretFile}, {"hmac_secret_file", c.HMACSecretFile}} {
		if !path.IsAbs(file.value) || path.Clean(file.value) != file.value || file.value == "/" || strings.ContainsAny(file.value, invalidControlCharacters) {
			return fmt.Errorf("%s.%s must be a clean absolute file path", field, file.name)
		}
	}
	if c.ClientSecretFile == c.HMACSecretFile {
		return fmt.Errorf("%s credential files must be different", field)
	}
	return nil
}

func oidcCredentialPaths(a gatewayapi.Authenticator) (string, string) {
	if c := a.OIDC.Credentials; c.Secret == "" {
		return c.ClientSecretFile, c.HMACSecretFile
	}
	directory := path.Join(oidcSecretDirectory, a.Name)
	return path.Join(directory, oidcClientSecretKey), path.Join(directory, oidcHMACSecretKey)
}

func resolveOIDCAccess(server *resolvedServer, access *resolvedAccess, field string, index int) error {
	if access.Authentication == nil || access.Authentication.OIDC == nil {
		return nil
	}
	o := *access.Authentication.OIDC
	field += ".authentication.oidc"
	if err := validateHTTPSURL(field+".redirect_uri", o.RedirectURI, false); err != nil {
		return err
	}
	u, _ := url.Parse(o.RedirectURI)
	if u.Hostname() != server.Hostname || u.Path == "" || u.Path == "/" || u.RawPath != "" {
		return fmt.Errorf("%s.redirect_uri must use the server hostname and a non-root callback path", field)
	}
	if err := validatePath(field+".redirect_uri path", u.Path); err != nil {
		return err
	}
	if err := validatePath(field+".logout_path", o.LogoutPath); err != nil {
		return err
	}
	if o.LogoutPath == "/" || o.LogoutPath == u.Path {
		return fmt.Errorf("%s.logout_path must differ from the callback path and /", field)
	}
	for _, previous := range server.oidc {
		if previous.authentication == o {
			access.oidc = previous
			return nil
		}
		callback, _ := url.Parse(previous.authentication.RedirectURI)
		if slices.Contains([]string{callback.Path, previous.authentication.LogoutPath}, u.Path) || slices.Contains([]string{callback.Path, previous.authentication.LogoutPath}, o.LogoutPath) {
			return fmt.Errorf("%s callback and logout paths overlap another OIDC flow", field)
		}
	}
	flow := &resolvedOIDC{id: fmt.Sprintf("server-%d-oidc-%d", index, len(server.oidc)), authentication: o, authenticator: access.authenticators[0], hostname: server.Hostname}
	server.oidc = append(server.oidc, flow)
	access.oidc = flow
	return nil
}

func (c resolvedConfig) usesOIDC() bool {
	for _, server := range c.servers {
		if len(server.oidc) != 0 {
			return true
		}
	}
	return false
}

func oidcHTTPFilter() (*hcm.HttpFilter, error) {
	packed, err := packEnvoy(&oauth.OAuth2{})
	if err != nil {
		return nil, err
	}
	return &hcm.HttpFilter{Name: oidcFilterName, ConfigType: &hcm.HttpFilter_TypedConfig{TypedConfig: packed}}, nil
}

func oidcCSRFConfig(percentage uint32) (*anypb.Any, error) {
	return packEnvoy(&csrf.CsrfPolicy{FilterEnabled: &core.RuntimeFractionalPercent{
		DefaultValue: &envoytype.FractionalPercent{Numerator: percentage, Denominator: envoytype.FractionalPercent_HUNDRED},
	}})
}

func oidcCSRFFilter() (*hcm.HttpFilter, error) {
	config, err := oidcCSRFConfig(0)
	if err != nil {
		return nil, err
	}
	return &hcm.HttpFilter{Name: csrfFilterName, ConfigType: &hcm.HttpFilter_TypedConfig{TypedConfig: config}}, nil
}

func oidcPath(value string) *matcher.PathMatcher {
	return &matcher.PathMatcher{Rule: &matcher.PathMatcher_Path{Path: &matcher.StringMatcher{MatchPattern: &matcher.StringMatcher_Exact{Exact: value}}}}
}

func oidcPerRouteConfig(flow *resolvedOIDC) (*anypb.Any, error) {
	o := flow.authenticator.OIDC
	u, _ := url.Parse(flow.authentication.RedirectURI)
	prefix := "__Host-auth-gateway-" + flow.id + "-"
	cookie := &oauth.CookieConfig{SameSite: oauth.CookieConfig_LAX, Path: "/"}
	return packEnvoy(&oauth.OAuth2PerRoute{Config: &oauth.OAuth2Config{
		TokenEndpoint:         &core.HttpUri{Uri: o.TokenEndpoint.URI, HttpUpstreamType: &core.HttpUri_Cluster{Cluster: "oidc-" + flow.authenticator.Name}, Timeout: protobufDuration(o.TokenEndpoint.Timeout)},
		AuthorizationEndpoint: o.AuthorizationEndpoint,
		Credentials: &oauth.OAuth2Credentials{ClientId: o.ClientID,
			TokenSecret:    &tls.SdsSecretConfig{Name: "oidc-client-" + flow.authenticator.Name},
			TokenFormation: &oauth.OAuth2Credentials_HmacSecret{HmacSecret: &tls.SdsSecretConfig{Name: "oidc-hmac-" + flow.authenticator.Name}},
			CookieNames:    &oauth.OAuth2Credentials_CookieNames{BearerToken: prefix + "AccessToken", OauthHmac: prefix + "HMAC", OauthExpires: prefix + "Expires", IdToken: prefix + "IdToken", RefreshToken: prefix + "RefreshToken", OauthNonce: prefix + "Nonce", CodeVerifier: prefix + "CodeVerifier"},
		},
		RedirectUri: flow.authentication.RedirectURI, RedirectPathMatcher: oidcPath(u.Path), SignoutPath: oidcPath(flow.authentication.LogoutPath),
		OriginalRequestUri: u.Scheme + "://" + u.Host, AllowedRedirectDomains: []string{flow.hostname},
		ForwardIdToken: &oauth.OAuth2TokenForwarding{Header: oidcIDTokenHeader},
		AuthScopes:     o.Scopes, AuthType: oauth.OAuth2Config_BASIC_AUTH,
		CookieConfigs: &oauth.CookieConfigs{BearerTokenCookieConfig: cookie, OauthHmacCookieConfig: cookie, OauthExpiresCookieConfig: cookie, IdTokenCookieConfig: cookie, RefreshTokenCookieConfig: cookie, OauthNonceCookieConfig: cookie, CodeVerifierCookieConfig: cookie},
		StatPrefix:    flow.id,
	}})
}

func oidcRoutes(server resolvedServer) ([]*route.Route, error) {
	var routes []*route.Route
	disabled, err := packEnvoy(&httpRBAC.RBACPerRoute{})
	if err != nil {
		return nil, err
	}
	for _, flow := range server.oidc {
		config, err := oidcPerRouteConfig(flow)
		if err != nil {
			return nil, err
		}
		u, _ := url.Parse(flow.authentication.RedirectURI)
		for _, endpoint := range []struct{ name, path string }{{"callback", u.Path}, {"logout", flow.authentication.LogoutPath}} {
			routes = append(routes, &route.Route{Name: flow.id + "-" + endpoint.name,
				Match:                &route.RouteMatch{PathSpecifier: &route.RouteMatch_Path{Path: endpoint.path}, Headers: []*route.HeaderMatcher{methodsHeader([]string{"GET"})}},
				Action:               &route.Route_DirectResponse{DirectResponse: &route.DirectResponseAction{Status: 403}},
				Tracing:              &route.Tracing{OverallSampling: &envoytype.FractionalPercent{}},
				TypedPerFilterConfig: map[string]*anypb.Any{oidcFilterName: config},
			})
			routes = append(routes, &route.Route{Name: flow.id + "-" + endpoint.name + "-method-denied",
				Match:                &route.RouteMatch{PathSpecifier: &route.RouteMatch_Path{Path: endpoint.path}},
				Action:               &route.Route_DirectResponse{DirectResponse: &route.DirectResponseAction{Status: 405}},
				Tracing:              &route.Tracing{OverallSampling: &envoytype.FractionalPercent{}},
				TypedPerFilterConfig: map[string]*anypb.Any{authorizationFilterName: disabled},
			})
		}
	}
	return routes, nil
}

func oidcSecrets(c resolvedConfig) []*tls.Secret {
	var secrets []*tls.Secret
	for _, a := range c.Authenticators {
		if a.OIDC == nil || !c.authenticatorUsed(a.Name) {
			continue
		}
		client, hmac := oidcCredentialPaths(a)
		for _, secret := range []struct{ name, file string }{{"oidc-client-" + a.Name, client}, {"oidc-hmac-" + a.Name, hmac}} {
			secrets = append(secrets, &tls.Secret{Name: secret.name, Type: &tls.Secret_GenericSecret{GenericSecret: &tls.GenericSecret{Secret: fileDataSource(secret.file)}}})
		}
	}
	return secrets
}

func addOIDCSecretVolumes(deployment *appsv1.Deployment, c resolvedConfig) {
	for _, a := range c.Authenticators {
		if a.OIDC == nil || !c.authenticatorUsed(a.Name) {
			continue
		}
		name := "oidc-" + a.Name
		deployment.Spec.Template.Spec.Volumes = append(deployment.Spec.Template.Spec.Volumes, corev1.Volume{
			Name: name, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName: a.OIDC.Credentials.Secret, DefaultMode: new(int32(0o444)),
				Items: []corev1.KeyToPath{{Key: oidcClientSecretKey, Path: oidcClientSecretKey}, {Key: oidcHMACSecretKey, Path: oidcHMACSecretKey}},
			}},
		})
		envoy := &deployment.Spec.Template.Spec.Containers[0]
		envoy.VolumeMounts = append(envoy.VolumeMounts, corev1.VolumeMount{Name: name, MountPath: path.Join(oidcSecretDirectory, a.Name), ReadOnly: true})
	}
}

func oidcClusters(c resolvedConfig) ([]*cluster.Cluster, error) {
	var clusters []*cluster.Cluster
	for _, a := range c.Authenticators {
		if a.OIDC == nil || !c.authenticatorUsed(a.Name) {
			continue
		}
		o := a.OIDC.TokenEndpoint
		item, err := remoteTLSCluster("oidc-"+a.Name, gatewayapi.JWKSConfig{URI: o.URI, ConnectTimeout: o.ConnectTimeout, DNSLookupFamily: o.DNSLookupFamily, TrustedCA: o.TrustedCA})
		if err != nil {
			return nil, err
		}
		clusters = append(clusters, item)
	}
	return clusters, nil
}

// Native header mutation cannot remove individual cookies.
const oidcCookieCleanupScript = `function envoy_on_request(handle)
  local headers = handle:headers()
  local keep = {}
  for i = 0, headers:getNumValues("cookie") - 1 do
    for cookie in string.gmatch(headers:getAtIndex("cookie", i), "[^;]+") do
      local name = string.match(cookie, "^%s*([^%s=]+)%s*=")
      if name and string.sub(name, 1, 20) ~= "__Host-auth-gateway-" then
        table.insert(keep, (string.gsub(cookie, "^%s+", "")))
      end
    end
  end
  headers:remove("cookie")
  if #keep > 0 then headers:add("cookie", table.concat(keep, "; ")) end
end
`

func oidcCookieCleanupFilter() (*hcm.HttpFilter, error) {
	packed, err := packEnvoy(&lua.Lua{DefaultSourceCode: &core.DataSource{Specifier: &core.DataSource_InlineString{InlineString: oidcCookieCleanupScript}}})
	if err != nil {
		return nil, err
	}
	return &hcm.HttpFilter{Name: oidcCookieFilterName, ConfigType: &hcm.HttpFilter_TypedConfig{TypedConfig: packed}}, nil
}
