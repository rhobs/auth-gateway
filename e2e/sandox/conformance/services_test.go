//go:build conformance

package conformance

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/go-openapi/runtime"
	httptransport "github.com/go-openapi/runtime/client"
	"github.com/go-openapi/strfmt"
	amclient "github.com/prometheus/alertmanager/api/v2/client"
	promclient "github.com/prometheus/client_golang/api"
	promv1 "github.com/prometheus/client_golang/api/prometheus/v1"
	"github.com/prometheus/common/model"
)

type authTransport struct {
	base   http.RoundTripper
	auth   credentials
	origin string
}

func (r *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	if r.auth.token != "" {
		copy.Header.Set("Authorization", "Bearer "+r.auth.token)
	}
	if r.auth.key != "" {
		copy.Header.Set("X-API-Key", r.auth.key)
	}
	if r.auth.tenant != "" {
		copy.Header.Set("X-Tenant", r.auth.tenant)
	}
	if r.origin != "" {
		copy.Header.Set("Origin", r.origin)
	}
	return r.base.RoundTrip(copy)
}

func (c *client) authenticated(auth credentials, origin string) *http.Client {
	copy := *c.http
	copy.Transport = &authTransport{base: c.http.Transport, auth: auth, origin: origin}
	return &copy
}

func (c *client) prometheus(t *testing.T, auth credentials) promv1.API {
	t.Helper()
	api, err := promclient.NewClient(promclient.Config{Address: apiOrigin + "/prometheus", Client: c.authenticated(auth, "")})
	if err != nil {
		t.Fatal("create official Prometheus client")
	}
	return promv1.NewAPI(api)
}

func (c *client) alertmanager(t *testing.T, auth credentials) *amclient.AlertmanagerAPI {
	t.Helper()
	return c.alertmanagerAt(t, apiOrigin+"/alertmanager", auth)
}

func (c *client) alertmanagerAt(t *testing.T, origin string, auth credentials) *amclient.AlertmanagerAPI {
	t.Helper()
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal("invalid Alertmanager origin")
	}
	browserOrigin := ""
	if auth.token == "" && auth.key == "" {
		browserOrigin = u.Scheme + "://" + u.Host
	}
	transport := httptransport.NewWithClient(u.Host, u.JoinPath("api/v2").Path, []string{u.Scheme}, c.authenticated(auth, browserOrigin))
	transport.Debug = false
	return amclient.New(transport, strfmt.Default)
}

func apiOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		if value, ok := err.(interface{ Code() int }); ok {
			t.Fatalf("official client request failed: HTTP %d", value.Code())
		}
		t.Fatalf("official client request failed (%T)", err)
	}
}

func apiStatus(t *testing.T, err error, want int) {
	t.Helper()
	if value, ok := err.(*runtime.APIError); ok && value.Code == want {
		return
	}
	if value, ok := err.(interface{ Code() int }); !ok || value.Code() != want {
		t.Fatalf("official client error %T, want HTTP %d", err, want)
	}
}

func scopedSamples(value model.Value, tenant string) error {
	var metrics []model.Metric
	switch samples := value.(type) {
	case model.Vector:
		for _, sample := range samples {
			metrics = append(metrics, sample.Metric)
		}
	case model.Matrix:
		for _, stream := range samples {
			if len(stream.Values) == 0 {
				return fmt.Errorf("query returned no samples")
			}
			metrics = append(metrics, stream.Metric)
		}
	default:
		return fmt.Errorf("unexpected Prometheus result type %T", value)
	}
	if len(metrics) == 0 {
		return fmt.Errorf("query returned no data")
	}
	for _, metric := range metrics {
		if string(metric["tenant"]) != tenant {
			return fmt.Errorf("query returned samples outside %s", tenant)
		}
	}
	return nil
}
