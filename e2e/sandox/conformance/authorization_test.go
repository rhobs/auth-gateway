//go:build conformance

package conformance

import (
	"net/http"
	"strings"
	"testing"
)

var readEndpoints = []struct{ name, method, path string }{
	{"metrics", "GET", "/prometheus/api/v1/query?query=up"},
	{"metrics_form", "POST", "/prometheus/api/v1/query"},
	{"logs", "GET", "/loki/api/v1/query_range?query=%7Bservice_name%3D%22sandbox-logs%22%7D"},
	{"logs_form", "POST", "/loki/api/v1/query_range"},
	{"alerts", "GET", "/alertmanager/api/v2/alerts"},
	{"silences", "GET", "/alertmanager/api/v2/silences"},
}

var writeEndpoints = []struct{ name, resource, path string }{
	{"metrics", "metrics", "/prometheus/api/v1/write"},
	{"logs_push", "logs", "/loki/api/v1/push"},
	{"logs_otlp", "logs", "/loki/otlp/v1/logs"},
	{"alerts", "alerts", "/alertmanager/api/v2/alerts"},
	{"silences", "alerts", "/alertmanager/api/v2/silences"},
}

func TestReadAuthentication(t *testing.T) {
	for _, endpoint := range readEndpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, scenario := range []string{"missing", "malformed_jwt", "api_key", "mixed_credentials"} {
				t.Run(scenario, func(t *testing.T) {
					c := testClient(t)
					auth := credentials{tenant: "tenant-a"}
					switch scenario {
					case "malformed_jwt":
						auth.token = "not-a-jwt"
					case "api_key":
						auth = writer(tenants[0], "logs")
					case "mixed_credentials":
						auth = reader(tenants[0])
						auth.key = writer(tenants[0], "logs").key
					}
					res := c.call(t, request{method: endpoint.method, target: apiOrigin + endpoint.path, auth: auth})
					denied(t, res)
					if scenario == "mixed_credentials" {
						status(t, res, http.StatusForbidden)
					}
				})
			}
		})
	}
}

func TestJWTVerification(t *testing.T) {
	c := testClient(t)
	t.Run("signature", func(t *testing.T) {
		parts := strings.Split(suite.tokens["alice"], ".")
		if len(parts) != 3 || parts[2] == "" {
			t.Fatal("mock issuer did not return a signed JWT")
		}
		if parts[2][0] == 'A' {
			parts[2] = "B" + parts[2][1:]
		} else {
			parts[2] = "A" + parts[2][1:]
		}
		res := c.call(t, request{method: "GET", target: apiOrigin + "/prometheus/api/v1/query?query=up", auth: credentials{token: strings.Join(parts, "."), tenant: "tenant-a"}})
		status(t, res, http.StatusUnauthorized)
	})
	t.Run("issuer", func(t *testing.T) {
		token, err := c.token("alice", "https://auth.127.0.0.1.nip.io:9444/untrusted")
		if err != nil {
			t.Fatal(err)
		}
		res := c.call(t, request{method: "GET", target: apiOrigin + "/prometheus/api/v1/query?query=up", auth: credentials{token: token, tenant: "tenant-a"}})
		status(t, res, http.StatusUnauthorized)
	})
}

func TestExternalAuthorization(t *testing.T) {
	for _, endpoint := range readEndpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, tenant := range tenants {
				t.Run(tenant.name, func(t *testing.T) {
					for _, scenario := range []string{"foreign_tenant", "missing_tenant", "unknown_tenant", "unassigned_subject"} {
						t.Run(scenario, func(t *testing.T) {
							auth := reader(tenant)
							switch scenario {
							case "foreign_tenant":
								auth.tenant = tenant.other
							case "missing_tenant":
								auth.tenant = ""
							case "unknown_tenant":
								auth.tenant = "unknown"
							case "unassigned_subject":
								auth.token = suite.tokens["unassigned"]
							}
							res := testClient(t).call(t, request{method: endpoint.method, target: apiOrigin + endpoint.path, auth: auth})
							status(t, res, http.StatusForbidden)
						})
					}
				})
			}
		})
	}
	t.Run("reader_role", func(t *testing.T) {
		for _, path := range []string{"/prometheus/api/v1/query?query=up", "/loki/api/v1/query_range?query=up", "/alertmanager/api/v2/alerts", "/alertmanager/api/v2/silences"} {
			t.Run(strings.Split(path, "/")[1]+path, func(t *testing.T) {
				res := testClient(t).call(t, request{method: "GET", target: apiOrigin + path, auth: credentials{token: suite.tokens["reader"], tenant: "tenant-a"}})
				want := http.StatusForbidden
				if strings.HasPrefix(path, "/alertmanager/") {
					want = http.StatusOK
				}
				status(t, res, want)
			})
		}
	})
}

func TestNativeWriterAuthorization(t *testing.T) {
	for _, endpoint := range writeEndpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			for _, tenant := range tenants {
				t.Run(tenant.name, func(t *testing.T) {
					for _, scenario := range []string{"missing", "invalid_key", "jwt", "foreign_tenant", "missing_tenant", "unknown_tenant", "wrong_role", "mixed_credentials", "spoofed_identity"} {
						t.Run(scenario, func(t *testing.T) {
							auth := writer(tenant, endpoint.resource)
							headers := jsonHeaders()
							switch scenario {
							case "missing":
								auth.key = ""
							case "invalid_key":
								auth.key = "invalid-sandbox-key"
							case "jwt":
								auth = reader(tenant)
							case "foreign_tenant":
								auth.tenant = tenant.other
							case "missing_tenant":
								auth.tenant = ""
							case "unknown_tenant":
								auth.tenant = "unknown"
							case "wrong_role":
								resource := "metrics"
								if endpoint.resource == resource {
									resource = "logs"
								}
								auth = writer(tenant, resource)
							case "mixed_credentials":
								auth.token = reader(tenant).token
							case "spoofed_identity":
								auth.key = ""
								headers.Set("X-Auth-Gateway-API-Key-Client", "tenant_id="+tenant.name+";namespace=demo;role="+endpoint.resource+":write")
							}
							res := testClient(t).call(t, request{method: "POST", target: apiOrigin + endpoint.path, auth: auth, headers: headers, body: []byte(`{}`)})
							denied(t, res)
							if scenario == "wrong_role" || scenario == "foreign_tenant" || scenario == "mixed_credentials" {
								status(t, res, http.StatusForbidden)
							}
						})
					}
				})
			}
		})
	}
}

func TestAPIEndpointExposure(t *testing.T) {
	for _, path := range []string{"/prometheus/api/v1/admin/tsdb/delete_series", "/loki/api/v1/delete", "/loki/api/v1/rules", "/ready", "/metrics"} {
		t.Run(path, func(t *testing.T) {
			res := testClient(t).call(t, request{method: "POST", target: apiOrigin + path, auth: writer(tenants[0], "logs"), headers: jsonHeaders(), body: []byte(`{}`)})
			status(t, res, http.StatusNotFound)
		})
	}
}
