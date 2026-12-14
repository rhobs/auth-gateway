//go:build conformance

package conformance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	promv1 "github.com/prometheus/client_golang/api/prometheus/v1"
	"github.com/prometheus/common/model"
)

type queryResult struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string   `json:"metric"`
			Stream map[string]string   `json:"stream"`
			Value  []json.RawMessage   `json:"value"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func queryRequest(path, method, query string, auth credentials) request {
	values := url.Values{"query": {query}}
	if strings.HasSuffix(path, "query_range") {
		values.Set("start", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano))
		values.Set("end", time.Now().UTC().Format(time.RFC3339Nano))
		values.Set("step", "1")
	}
	in := request{method: method, target: apiOrigin + path, auth: auth}
	if method == "POST" {
		in.headers = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
		in.body = []byte(values.Encode())
	} else {
		in.target += "?" + values.Encode()
	}
	return in
}

func scopedQuery(res response, tenant string) error {
	var result queryResult
	if res.status != 200 || json.Unmarshal(res.body, &result) != nil || result.Status != "success" {
		return fmt.Errorf("query failed (HTTP %d)", res.status)
	}
	if len(result.Data.Result) == 0 {
		return fmt.Errorf("query returned no data")
	}
	for _, series := range result.Data.Result {
		labels := series.Metric
		if result.Data.ResultType == "streams" {
			labels = series.Stream
		}
		if labels["tenant"] != tenant {
			return fmt.Errorf("query returned a stream outside %s", tenant)
		}
		if len(series.Value) == 0 && len(series.Values) == 0 {
			return fmt.Errorf("query returned no samples")
		}
	}
	return nil
}

func TestPrometheusProcessing(t *testing.T) {
	for _, tenant := range tenants {
		t.Run(tenant.name, func(t *testing.T) {
			c := testClient(t)
			api := c.prometheus(t, reader(tenant))
			await(t, "fresh remote-written samples", func() error {
				query := fmt.Sprintf(`count by (tenant) (timestamp(up) >= %d)`, suite.started.Unix())
				value, _, _, err := api.Query(t.Context(), query, time.Now())
				if err != nil {
					return fmt.Errorf("official Prometheus query failed (%T)", err)
				}
				return scopedSamples(value, tenant.name)
			})
			for _, rangeQuery := range []bool{false, true} {
				for _, selector := range []string{`up`, `up{tenant="` + tenant.other + `"}`, `up{tenant=~".*"} or up{tenant="` + tenant.other + `"}`, `sum by (tenant) (up)`} {
					t.Run("official_client/range="+strconv.FormatBool(rangeQuery)+"/"+selector, func(t *testing.T) {
						var value model.Value
						var err error
						if rangeQuery {
							value, _, _, err = api.QueryRange(t.Context(), selector, promv1.Range{Start: time.Now().Add(-time.Minute), End: time.Now(), Step: time.Second})
						} else {
							value, _, _, err = api.Query(t.Context(), selector, time.Now())
						}
						apiOK(t, err)
						if err := scopedSamples(value, tenant.name); err != nil {
							t.Fatal(err)
						}
					})
				}
			}
			for _, path := range []string{"/prometheus/api/v1/query", "/prometheus/api/v1/query_range"} {
				for _, method := range []string{"GET", "POST"} {
					t.Run("transport/"+method+path, func(t *testing.T) {
						res := c.call(t, queryRequest(path, method, `up{tenant="`+tenant.other+`"}`, reader(tenant)))
						if err := scopedQuery(res, tenant.name); err != nil {
							t.Fatal(err)
						}
					})
				}
			}
			t.Run("aggregate_cannot_count_foreign_samples", func(t *testing.T) {
				value, _, _, err := api.Query(t.Context(), "count(up)", time.Now())
				apiOK(t, err)
				vector, ok := value.(model.Vector)
				if !ok || len(vector) != 1 || vector[0].Value != 1 {
					t.Fatal("aggregate includes more than the tenant's one scrape target")
				}
			})
		})
	}
}

func pushLogs(t *testing.T, c *client, tenant tenant, runID, transport string) {
	t.Helper()
	var body any
	path := "/loki/api/v1/push"
	if transport == "otlp" {
		path = "/loki/otlp/v1/logs"
		body = map[string]any{"resourceLogs": []any{map[string]any{
			"resource": map[string]any{"attributes": []any{
				map[string]any{"key": "service.name", "value": map[string]string{"stringValue": runID}},
				map[string]any{"key": "tenant", "value": map[string]string{"stringValue": tenant.name}},
				map[string]any{"key": "namespace", "value": map[string]string{"stringValue": "demo"}},
			}},
			"scopeLogs": []any{map[string]any{"logRecords": []any{map[string]any{
				"timeUnixNano": fmt.Sprint(time.Now().UnixNano()),
				"body":         map[string]string{"stringValue": runID + " " + tenant.name},
			}}}},
		}}}
	} else {
		body = map[string]any{"streams": []any{map[string]any{
			"stream": map[string]string{"service_name": runID, "tenant": tenant.name, "namespace": "demo"},
			"values": [][]string{{fmt.Sprint(time.Now().UnixNano()), runID + " " + tenant.name}},
		}}}
	}
	res := c.call(t, request{method: "POST", target: apiOrigin + path, auth: writer(tenant, "logs"), headers: jsonHeaders(), body: jsonBody(t, body)})
	status(t, res, 204)
}

func TestLokiProcessing(t *testing.T) {
	for _, transport := range []string{"push", "otlp"} {
		t.Run(transport, func(t *testing.T) {
			c := testClient(t)
			runID := unique(t)
			for _, tenant := range tenants {
				pushLogs(t, c, tenant, runID, transport)
			}
			for _, tenant := range tenants {
				t.Run(tenant.name, func(t *testing.T) {
					selector := fmt.Sprintf(`{service_name=%q}`, runID)
					await(t, "ingested logs", func() error {
						res, err := c.do(queryRequest("/loki/api/v1/query_range", "GET", selector, reader(tenant)))
						if err != nil {
							return err
						}
						return scopedQuery(res, tenant.name)
					})
					for _, method := range []string{"GET", "POST"} {
						for _, path := range []string{"/loki/api/v1/query", "/loki/api/v1/query_range"} {
							for _, forged := range []bool{false, true} {
								t.Run(path+"/"+method+"/forged="+strconv.FormatBool(forged), func(t *testing.T) {
									query := selector
									if forged {
										query = fmt.Sprintf(`{service_name=%q,tenant=%q}`, runID, tenant.other)
									}
									if strings.HasSuffix(path, "/query") {
										query = "sum by (tenant) (count_over_time(" + query + "[5m]))"
									}
									res := c.call(t, queryRequest(path, method, query, reader(tenant)))
									if err := scopedQuery(res, tenant.name); err != nil {
										t.Fatal(err)
									}
								})
							}
						}
					}
				})
			}
		})
	}
}

func TestQueryValidation(t *testing.T) {
	for _, path := range []string{"/prometheus/api/v1/query", "/loki/api/v1/query_range"} {
		t.Run(path, func(t *testing.T) {
			for _, scenario := range []string{"missing_query", "duplicate_query", "malformed_query", "json_body", "compressed_body", "oversized_body"} {
				t.Run(scenario, func(t *testing.T) {
					in := queryRequest(path, "POST", "up", reader(tenants[0]))
					want := 400
					switch scenario {
					case "missing_query":
						in.body = []byte("timeout=1s")
					case "duplicate_query":
						in.body = []byte("query=up&query=up")
					case "malformed_query":
						in.body = []byte("query=%7B")
					case "json_body":
						in.headers = jsonHeaders()
						in.body = []byte(`{"query":"up"}`)
						want = 415
					case "compressed_body":
						in.headers.Set("Content-Encoding", "gzip")
						want = 415
					case "oversized_body":
						in.body = []byte("query=up&padding=" + strings.Repeat("x", 1<<20))
						want = 413
					}
					status(t, testClient(t).call(t, in), want)
				})
			}
		})
	}
}

func TestConcurrentTenantIsolation(t *testing.T) {
	c := testClient(t)
	runID := unique(t)
	for _, tenant := range tenants {
		pushLogs(t, c, tenant, runID, "push")
	}
	for _, tenant := range tenants {
		for i := range 8 {
			t.Run(tenant.name+"/"+strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				c := testClient(t)
				value, _, _, err := c.prometheus(t, reader(tenant)).Query(t.Context(), `up{tenant="`+tenant.other+`"}`, time.Now())
				apiOK(t, err)
				if err := scopedSamples(value, tenant.name); err != nil {
					t.Fatal(err)
				}
				query := fmt.Sprintf(`{service_name=%q,tenant=%q}`, runID, tenant.other)
				res := c.call(t, queryRequest("/loki/api/v1/query_range", "GET", query, reader(tenant)))
				if err := scopedQuery(res, tenant.name); err != nil {
					t.Fatal(err)
				}
				auth := reader(tenant)
				auth.tenant = tenant.other
				status(t, c.call(t, request{method: "GET", target: apiOrigin + "/prometheus/api/v1/query?query=up", auth: auth}), 403)
			})
		}
	}
}
