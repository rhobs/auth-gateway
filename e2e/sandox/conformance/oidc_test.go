//go:build conformance

package conformance

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	amalert "github.com/prometheus/alertmanager/api/v2/client/alert"
)

func uiOrigin(tenant, service string) string {
	return "https://" + tenant + "." + service + ".127.0.0.1.nip.io:9443"
}

func uiLanding(service string) string {
	if service == "prometheus" {
		return "/query"
	}
	return "/"
}

func (c *client) login(t *testing.T, origin, user string) {
	t.Helper()
	if err := c.tryLogin(origin, user); err != nil {
		t.Fatal(err)
	}
}

func (c *client) tryLogin(origin, user string) error {
	page, err := c.do(request{method: "GET", target: origin + "/"})
	if err != nil {
		return err
	}
	if page.status != http.StatusOK {
		return fmt.Errorf("sign-in page returned HTTP %d", page.status)
	}
	if !strings.HasPrefix(page.url.String(), issuer+"/") || !bytes.Contains(page.body, []byte("Sandbox sign in")) {
		return fmt.Errorf("UI did not redirect to mock sign-in")
	}
	form := url.Values{"username": {user}}
	completed, err := c.do(request{method: "POST", target: page.url.String(), headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, body: []byte(form.Encode())})
	if err != nil {
		return err
	}
	if completed.status != 200 || !strings.HasPrefix(completed.url.String(), origin+"/") {
		return fmt.Errorf("browser login failed (HTTP %d)", completed.status)
	}
	return nil
}

func TestOIDCAuthorizationRedirect(t *testing.T) {
	for _, tenant := range tenants {
		for _, service := range []string{"alertmanager", "prometheus"} {
			t.Run(tenant.name+"/"+service, func(t *testing.T) {
				origin := uiOrigin(tenant.name, service)
				c := testClient(t)
				c.noRedirects()
				res := c.call(t, request{method: "GET", target: origin + "/"})
				status(t, res, 302)
				location, err := url.Parse(res.headers.Get("Location"))
				if err != nil || location.Scheme+"://"+location.Host+location.Path != issuer+"/authorize" {
					t.Fatal("unexpected authorization destination")
				}
				query := location.Query()
				if query.Get("client_id") != "sandbox" || query.Get("redirect_uri") != origin+"/oauth2/callback" || query.Get("response_type") != "code" {
					t.Fatal("authorization parameters do not match the UI")
				}
				if query.Get("state") == "" || query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256" {
					t.Fatal("authorization request omitted state or PKCE")
				}
				if !strings.Contains(query.Get("scope"), "openid") {
					t.Fatal("authorization request omitted the openid scope")
				}
			})
		}
	}
}

func TestOIDCSessions(t *testing.T) {
	for _, tenant := range tenants {
		for _, service := range []string{"alertmanager", "prometheus"} {
			t.Run(tenant.name+"/"+service, func(t *testing.T) {
				c := testClient(t)
				origin := uiOrigin(tenant.name, service)
				c.login(t, origin, tenant.user)
				t.Run("session_reuse", func(t *testing.T) {
					c.noRedirects()
					res := c.call(t, request{method: "GET", target: origin + uiLanding(service)})
					status(t, res, 200)
				})
				t.Run("cookie_scope", func(t *testing.T) {
					found := false
					host, _ := url.Parse(origin)
					for _, cookie := range c.cookies {
						if cookie.host != host.Hostname() || cookie.expired {
							continue
						}
						found = true
						if !strings.HasPrefix(cookie.name, "__Host-auth-gateway-") || !cookie.secure || !cookie.httpOnly || cookie.path != "/" || cookie.domain != "" || cookie.sameSite != http.SameSiteLaxMode {
							t.Fatalf("gateway cookie metadata: name=%s secure=%t httpOnly=%t path=%q domain=%q sameSite=%d", cookie.name, cookie.secure, cookie.httpOnly, cookie.path, cookie.domain, cookie.sameSite)
						}
					}
					if !found {
						t.Fatal("login did not issue gateway cookies")
					}
				})
				t.Run("backend_query", func(t *testing.T) {
					if service == "prometheus" {
						in := queryRequest("/prometheus/api/v1/query", "GET", "count by (tenant) (up)", credentials{})
						in.target = origin + strings.TrimPrefix(in.target, apiOrigin+"/prometheus")
						res := c.call(t, in)
						if err := scopedQuery(res, tenant.name); err != nil {
							t.Fatal(err)
						}
					} else {
						api := c.alertmanagerAt(t, origin, credentials{})
						_, err := api.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()))
						apiOK(t, err)
					}
				})
				t.Run("foreign_host_requires_login", func(t *testing.T) {
					res := c.call(t, request{method: "GET", target: uiOrigin(tenant.other, service) + "/"})
					status(t, res, 302)
				})
				t.Run("logout", func(t *testing.T) {
					status(t, c.call(t, request{method: "GET", target: origin + "/oauth2/logout"}), 302)
					res := c.call(t, request{method: "GET", target: origin + uiLanding(service)})
					status(t, res, 302)
					if !strings.HasPrefix(res.headers.Get("Location"), issuer+"/authorize?") {
						t.Fatal("logout did not require a fresh authorization flow")
					}
				})
			})
		}
	}
}

func TestOIDCTenantAuthorization(t *testing.T) {
	for _, tenant := range tenants {
		for _, service := range []string{"alertmanager", "prometheus"} {
			t.Run(tenant.name+"/"+service, func(t *testing.T) {
				c := testClient(t)
				origin := uiOrigin(tenant.other, service)
				page := c.call(t, request{method: "GET", target: origin + "/"})
				status(t, page, 200)
				form := url.Values{"username": {tenant.user}}
				res := c.call(t, request{method: "POST", target: page.url.String(), headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, body: []byte(form.Encode())})
				status(t, res, 403)
			})
		}
	}
}

func TestOIDCReadAndWriteRoles(t *testing.T) {
	for _, user := range []string{"alice", "reader"} {
		t.Run(user, func(t *testing.T) {
			c := testClient(t)
			origin := uiOrigin("tenant-a", "alertmanager")
			c.login(t, origin, user)
			api := c.alertmanagerAt(t, origin, credentials{})
			_, err := api.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()))
			apiOK(t, err)
			name := unique(t)
			_, err = api.Alert.PostAlerts(amalert.NewPostAlertsParamsWithContext(t.Context()).WithAlerts(alertBody(name, false)))
			if user == "reader" {
				apiStatus(t, err, 403)
			} else {
				apiOK(t, err)
				defer func() {
					_, _ = api.Alert.PostAlerts(amalert.NewPostAlertsParams().WithAlerts(alertBody(name, true)))
				}()
			}
		})
	}
}

func TestOIDCCSRF(t *testing.T) {
	c := testClient(t)
	origin := uiOrigin("tenant-a", "alertmanager")
	c.login(t, origin, "alice")
	c.noRedirects()
	api := c.alertmanagerAt(t, origin, credentials{})
	for _, test := range []struct {
		name, source, referer string
		want                  int
	}{
		{"missing source", "", "", 403},
		{"foreign origin", "https://evil.127.0.0.1.nip.io:9443", "", 403},
		{"null origin", "null", "", 403},
		{"malformed origin", "not-an-origin", "", 403},
		{"wrong port", "https://tenant-a.alertmanager.127.0.0.1.nip.io:9444", "", 403},
		{"foreign referer", "", "https://evil.127.0.0.1.nip.io:9443/", 403},
		{"foreign origin with matching referer", "https://evil.127.0.0.1.nip.io:9443", origin + "/", 403},
		{"matching origin", origin, "", 200},
		{"matching referer", "", origin + "/?values=a,b", 200},
		{"matching origin with foreign referer", origin, "https://evil.127.0.0.1.nip.io:9443/", 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := unique(t)
			t.Cleanup(func() {
				headers := jsonHeaders()
				headers.Set("Origin", origin)
				res, err := c.do(request{method: "POST", target: origin + "/api/v2/alerts", headers: headers, body: jsonBody(t, alertBody(name, true))})
				if err != nil || res.status != 200 {
					t.Error("could not expire test alert")
				}
			})
			headers := jsonHeaders()
			if test.source != "" {
				headers.Set("Origin", test.source)
			}
			if test.referer != "" {
				headers.Set("Referer", test.referer)
			}
			res := c.call(t, request{method: "POST", target: origin + "/api/v2/alerts", headers: headers, body: jsonBody(t, alertBody(name, false))})
			status(t, res, test.want)
			if test.want == 403 {
				result, err := api.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()).WithFilter(alertFilters(name, "")))
				apiOK(t, err)
				if len(result.Payload) != 0 {
					t.Fatal("CSRF request created an alert")
				}
			}
		})
	}
	status(t, c.call(t, request{method: "GET", target: origin + "/api/v2/alerts", headers: http.Header{"Origin": {"https://evil.127.0.0.1.nip.io:9443"}}}), 200)
}

func TestOIDCControlPaths(t *testing.T) {
	for _, service := range []string{"alertmanager", "prometheus"} {
		t.Run(service, func(t *testing.T) {
			origin := uiOrigin("tenant-a", service)
			c := testClient(t)
			c.noRedirects()
			for _, path := range []string{"/oauth2/callback", "/oauth2/logout"} {
				t.Run("post"+path, func(t *testing.T) {
					status(t, c.call(t, request{method: "POST", target: origin + path}), 405)
				})
			}
			t.Run("invalid_state", func(t *testing.T) {
				status(t, c.call(t, request{method: "GET", target: origin + "/oauth2/callback?code=forged&state=forged"}), 401)
			})
		})
	}
	t.Run("ui_cannot_remote_write", func(t *testing.T) {
		c := testClient(t)
		origin := uiOrigin("tenant-a", "prometheus")
		c.login(t, origin, "alice")
		status(t, c.call(t, request{method: "POST", target: origin + "/api/v1/write"}), 405)
	})
}

func TestOIDCLogoutHostIsolation(t *testing.T) {
	c := testClient(t)
	alerts := uiOrigin("tenant-a", "alertmanager")
	metrics := uiOrigin("tenant-a", "prometheus")
	c.login(t, alerts, "alice")
	c.login(t, metrics, "alice")
	c.noRedirects()
	status(t, c.call(t, request{method: "GET", target: alerts + "/oauth2/logout"}), 302)
	status(t, c.call(t, request{method: "GET", target: alerts + "/"}), 302)
	status(t, c.call(t, request{method: "GET", target: metrics + "/query"}), 200)
}
