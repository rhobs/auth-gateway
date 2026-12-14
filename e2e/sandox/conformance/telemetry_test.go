//go:build conformance

package conformance

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestTelemetryServices(t *testing.T) {
	c := testClient(t)
	_, _, _, err := c.prometheus(t, reader(tenants[0])).Query(t.Context(), "up", time.Now())
	apiOK(t, err)
	status(t, c.call(t, queryRequest("/loki/api/v1/query_range", "GET", `{service_name="sandbox-logs"}`, reader(tenants[0]))), 200)
	c.login(t, uiOrigin("tenant-a", "alertmanager"), "alice")
	await(t, "managed service traces", func() error {
		res, err := c.do(request{method: "GET", target: jaegerOrigin + "/api/v3/services"})
		if err != nil {
			return err
		}
		var result struct{ Services []string }
		if res.status != 200 || json.Unmarshal(res.body, &result) != nil {
			return fmt.Errorf("invalid Jaeger service response")
		}
		for _, name := range []string{"auth-gateway-api", "auth-gateway-ui", "rhobs-ext-authz", "obs-ext-proc", "prometheus", "prometheus-source", "alertmanager", "loki-all", "otel-collector-api", "otel-collector-ui", "jaeger"} {
			if !slices.Contains(result.Services, name) {
				return fmt.Errorf("missing traces for %s", name)
			}
		}
		return nil
	})
}

func traceHeaders(t *testing.T) (http.Header, string) {
	t.Helper()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal("generate trace ID")
	}
	traceID := hex.EncodeToString(id[:])
	return http.Header{"Traceparent": {"00-" + traceID + "-0123456789abcdef-01"}}, traceID
}

func traceServices(res response) (map[string]bool, error) {
	type resourceSpan struct {
		Resource struct {
			Attributes []struct {
				Key   string
				Value struct{ StringValue string }
			}
		}
	}
	services := make(map[string]bool)
	decoder := json.NewDecoder(bytes.NewReader(res.body))
	for {
		var chunk struct {
			ResourceSpans []resourceSpan
			Result        struct{ ResourceSpans []resourceSpan }
		}
		if err := decoder.Decode(&chunk); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("invalid Jaeger trace response")
		}
		for _, span := range append(chunk.ResourceSpans, chunk.Result.ResourceSpans...) {
			for _, attribute := range span.Resource.Attributes {
				if attribute.Key == "service.name" {
					services[attribute.Value.StringValue] = true
				}
			}
		}
	}
	return services, nil
}

func requireTrace(t *testing.T, c *client, id string, want ...string) {
	t.Helper()
	await(t, "linked trace", func() error {
		res, err := c.do(request{method: "GET", target: jaegerOrigin + "/api/v3/traces/" + id})
		if err != nil {
			return err
		}
		if res.status != 200 {
			return fmt.Errorf("Jaeger trace: HTTP %d", res.status)
		}
		services, err := traceServices(res)
		if err != nil {
			return err
		}
		for _, name := range want {
			if !services[name] {
				return fmt.Errorf("trace has no span from %s", name)
			}
		}
		return nil
	})
}

func TestTracePropagation(t *testing.T) {
	t.Run("jwt_query_authz_and_processing", func(t *testing.T) {
		c := testClient(t)
		headers, id := traceHeaders(t)
		in := queryRequest("/prometheus/api/v1/query", "GET", "up", reader(tenants[0]))
		in.headers = headers
		status(t, c.call(t, in), 200)
		requireTrace(t, c, id, "auth-gateway-api", "rhobs-ext-authz", "obs-ext-proc", "prometheus")
	})
	t.Run("native_key_ingestion", func(t *testing.T) {
		c := testClient(t)
		headers, id := traceHeaders(t)
		headers.Set("Content-Type", "application/json")
		body := map[string]any{"streams": []any{map[string]any{
			"stream": map[string]string{"service_name": "conformance-tracing", "tenant": "tenant-a", "namespace": "demo"},
			"values": [][]string{{fmt.Sprint(time.Now().UnixNano()), "conformance trace"}},
		}}}
		status(t, c.call(t, request{method: "POST", target: apiOrigin + "/loki/api/v1/push", auth: writer(tenants[0], "logs"), headers: headers, body: jsonBody(t, body)}), 204)
		requireTrace(t, c, id, "auth-gateway-api", "loki-all")
	})
	t.Run("oidc_query_authz_and_processing", func(t *testing.T) {
		c := testClient(t)
		origin := uiOrigin("tenant-a", "alertmanager")
		c.login(t, origin, "alice")
		headers, id := traceHeaders(t)
		status(t, c.call(t, request{method: "GET", target: origin + "/api/v2/alerts", headers: headers}), 200)
		requireTrace(t, c, id, "auth-gateway-ui", "rhobs-ext-authz", "obs-ext-proc", "alertmanager")
	})
}
