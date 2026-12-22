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

const alertsOrigin = "https://alertmanager.127.0.0.1.nip.io:9443"

func prometheusOrigin(tenant string) string {
	return "https://" + tenant + ".prometheus.127.0.0.1.nip.io:9443"
}

var browserUIs = []struct {
	name, origin, user, landing, other, metricsTenant string
}{
	{"alertmanager", alertsOrigin, "alice", "/", prometheusOrigin("tenant-a"), ""},
	{"prometheus-a", prometheusOrigin("tenant-a"), "alice", "/query", prometheusOrigin("tenant-b"), "tenant-a"},
	{"prometheus-b", prometheusOrigin("tenant-b"), "bob", "/query", prometheusOrigin("tenant-a"), "tenant-b"},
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
	for _, ui := range browserUIs {
		t.Run(ui.name, func(t *testing.T) {
			origin := ui.origin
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

func TestOIDCSessions(t *testing.T) {
	for _, ui := range browserUIs {
		t.Run(ui.name, func(t *testing.T) {
			c := testClient(t)
			origin := ui.origin
			c.login(t, origin, ui.user)
			t.Run("session_reuse", func(t *testing.T) {
				c.noRedirects()
				res := c.call(t, request{method: "GET", target: origin + ui.landing})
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
				if ui.metricsTenant != "" {
					in := queryRequest("/prometheus/api/v1/query", "GET", "count by (tenant) (up)", credentials{})
					in.target = origin + strings.TrimPrefix(in.target, apiOrigin+"/prometheus")
					res := c.call(t, in)
					if err := scopedQuery(res, ui.metricsTenant); err != nil {
						t.Fatal(err)
					}
				} else {
					api := c.alertmanager(t)
					_, err := api.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()))
					apiOK(t, err)
				}
			})
			t.Run("foreign_host_requires_login", func(t *testing.T) {
				res := c.call(t, request{method: "GET", target: ui.other + "/"})
				status(t, res, 302)
			})
			t.Run("logout", func(t *testing.T) {
				status(t, c.call(t, request{method: "GET", target: origin + "/oauth2/logout"}), 302)
				res := c.call(t, request{method: "GET", target: origin + ui.landing})
				status(t, res, 302)
				if !strings.HasPrefix(res.headers.Get("Location"), issuer+"/authorize?") {
					t.Fatal("logout did not require a fresh authorization flow")
				}
			})
		})
	}
}

func TestOIDCTenantAuthorization(t *testing.T) {
	for _, tenant := range tenants {
		t.Run(tenant.name, func(t *testing.T) {
			requireLoginDenied(t, prometheusOrigin(tenant.other), tenant.user)
		})
	}
}

func requireLoginDenied(t *testing.T, origin, user string) {
	t.Helper()
	c := testClient(t)
	page := c.call(t, request{method: "GET", target: origin + "/"})
	status(t, page, http.StatusOK)
	form := url.Values{"username": {user}}
	res := c.call(t, request{method: "POST", target: page.url.String(), headers: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, body: []byte(form.Encode())})
	status(t, res, http.StatusForbidden)
	if !strings.HasPrefix(res.url.String(), origin+"/") {
		t.Fatal("login was not denied at the gateway")
	}
}

func TestOIDCCSRF(t *testing.T) {
	c := testClient(t)
	origin := alertsOrigin
	c.login(t, origin, "daniel")
	c.noRedirects()
	api := c.alertmanager(t)
	for _, test := range []struct {
		name, source, referer string
		want                  int
	}{
		{"missing source", "", "", 403},
		{"foreign origin", "https://evil.127.0.0.1.nip.io:9443", "", 403},
		{"null origin", "null", "", 403},
		{"malformed origin", "not-an-origin", "", 403},
		{"wrong port", "https://alertmanager.127.0.0.1.nip.io:9444", "", 403},
		{"foreign referer", "", "https://evil.127.0.0.1.nip.io:9443/", 403},
		{"foreign origin with matching referer", "https://evil.127.0.0.1.nip.io:9443", origin + "/", 403},
		{"matching origin", origin, "", 200},
		{"matching referer", "", origin + "/?values=a,b", 200},
		{"matching origin with foreign referer", origin, "https://evil.127.0.0.1.nip.io:9443/", 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := createSharedSilence(t, api, api, sharedSilence(unique(t), "tenant-a"))
			headers := jsonHeaders()
			if test.source != "" {
				headers.Set("Origin", test.source)
			}
			if test.referer != "" {
				headers.Set("Referer", test.referer)
			}
			res := c.call(t, request{method: "DELETE", target: origin + "/api/v2/silence/" + string(id), headers: headers})
			status(t, res, test.want)
			if test.want == http.StatusForbidden {
				current := getSharedSilence(t, api, id)
				if *current.Status.State != "active" {
					t.Fatal("rejected request expired the silence")
				}
			}
		})
	}
	status(t, c.call(t, request{method: "GET", target: origin + "/api/v2/alerts", headers: http.Header{"Origin": {"https://evil.127.0.0.1.nip.io:9443"}}}), 200)
}

func TestOIDCControlPaths(t *testing.T) {
	for _, ui := range browserUIs {
		t.Run(ui.name, func(t *testing.T) {
			origin := ui.origin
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
		origin := prometheusOrigin("tenant-a")
		c.login(t, origin, "alice")
		status(t, c.call(t, request{method: "POST", target: origin + "/api/v1/write"}), 405)
	})
}

func TestOIDCLogoutHostIsolation(t *testing.T) {
	c := testClient(t)
	alerts := alertsOrigin
	metrics := prometheusOrigin("tenant-a")
	c.login(t, alerts, "alice")
	c.login(t, metrics, "alice")
	c.noRedirects()
	status(t, c.call(t, request{method: "GET", target: alerts + "/oauth2/logout"}), 302)
	status(t, c.call(t, request{method: "GET", target: alerts + "/"}), 302)
	status(t, c.call(t, request{method: "GET", target: metrics + "/query"}), 200)
}
