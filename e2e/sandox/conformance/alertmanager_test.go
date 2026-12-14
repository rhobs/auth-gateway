//go:build conformance

package conformance

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	amalert "github.com/prometheus/alertmanager/api/v2/client/alert"
	"github.com/prometheus/alertmanager/api/v2/client/alertgroup"
	amsilence "github.com/prometheus/alertmanager/api/v2/client/silence"
	"github.com/prometheus/alertmanager/api/v2/models"
)

func alertBody(name string, expired bool) models.PostableAlerts {
	endsAt := time.Now().Add(10 * time.Minute)
	if expired {
		endsAt = time.Now().Add(-time.Second)
	}
	return models.PostableAlerts{&models.PostableAlert{
		Alert:    models.Alert{Labels: models.LabelSet{"alertname": name, "fixture": "conformance", "tenant": "forged", "namespace": "forged"}},
		StartsAt: strfmt.DateTime(time.Now().Add(-time.Minute).UTC()), EndsAt: strfmt.DateTime(endsAt.UTC()),
	}}
}

func seedAlert(t *testing.T, c *client, tenant tenant, name string) {
	t.Helper()
	api := c.alertmanager(t, writer(tenant, "alerts"))
	_, err := api.Alert.PostAlerts(amalert.NewPostAlertsParamsWithContext(t.Context()).WithAlerts(alertBody(name, false)))
	apiOK(t, err)
	t.Cleanup(func() {
		_, err := api.Alert.PostAlerts(amalert.NewPostAlertsParams().WithAlerts(alertBody(name, true)))
		if err != nil {
			t.Error("could not expire test alert")
		}
	})
}

func alertFilters(name, foreign string) []string {
	filters := []string{`alertname="` + name + `"`}
	if foreign != "" {
		filters = append(filters, `tenant="`+foreign+`"`, `namespace=~".*"`)
	}
	return filters
}

func TestAlertProcessing(t *testing.T) {
	c := testClient(t)
	name := unique(t)
	for _, tenant := range tenants {
		seedAlert(t, c, tenant, name)
	}
	for _, tenant := range tenants {
		t.Run(tenant.name, func(t *testing.T) {
			api := c.alertmanager(t, reader(tenant))
			for _, forged := range []string{"", tenant.other} {
				t.Run("filter="+forged, func(t *testing.T) {
					await(t, "scoped alerts", func() error {
						result, err := api.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()).WithFilter(alertFilters(name, forged)))
						if err != nil {
							return fmt.Errorf("official Alertmanager read failed (%T)", err)
						}
						if len(result.Payload) != 1 {
							return fmt.Errorf("got %d alerts, want one tenant's alert", len(result.Payload))
						}
						labels := result.Payload[0].Labels
						if labels["tenant"] != tenant.name || labels["namespace"] != "demo" || labels["fixture"] != "conformance" {
							return fmt.Errorf("protected labels were not replaced or unrelated labels changed")
						}
						return nil
					})
				})
			}
			t.Run("groups", func(t *testing.T) {
				result, err := api.Alertgroup.GetAlertGroups(alertgroup.NewGetAlertGroupsParamsWithContext(t.Context()).WithFilter(alertFilters(name, tenant.other)))
				apiOK(t, err)
				count := 0
				for _, group := range result.Payload {
					for _, alert := range group.Alerts {
						count++
						if alert.Labels["tenant"] != tenant.name || alert.Labels["namespace"] != "demo" {
							t.Fatal("alert group contains foreign labels")
						}
					}
				}
				if count != 1 {
					t.Fatalf("group returned %d alerts, want 1", count)
				}
			})
		})
	}
}

func silenceBody(name string) *models.PostableSilence {
	return &models.PostableSilence{Silence: models.Silence{
		Matchers: models.Matchers{
			{Name: new("alertname"), Value: new(name), IsRegex: new(false), IsEqual: new(true)},
			{Name: new("tenant"), Value: new("forged"), IsRegex: new(false), IsEqual: new(true)},
			{Name: new("tenant"), Value: new(".*"), IsRegex: new(true), IsEqual: new(false)},
			{Name: new("namespace"), Value: new("forged"), IsRegex: new(false), IsEqual: new(true)},
		},
		StartsAt: new(strfmt.DateTime(time.Now().Add(-time.Minute).UTC())), EndsAt: new(strfmt.DateTime(time.Now().Add(10 * time.Minute).UTC())),
		CreatedBy: new("sandbox-conformance"), Comment: new(name),
	}}
}

func seedSilence(t *testing.T, c *client, tenant tenant, name string) *models.PostableSilence {
	t.Helper()
	api := c.alertmanager(t, writer(tenant, "alerts"))
	body := silenceBody(name)
	result, err := api.Silence.PostSilences(amsilence.NewPostSilencesParamsWithContext(t.Context()).WithSilence(body))
	apiOK(t, err)
	if result.Payload == nil || result.Payload.SilenceID == "" {
		t.Fatal("silence response omitted ID")
	}
	body.ID = result.Payload.SilenceID
	t.Cleanup(func() {
		_, _ = api.Silence.DeleteSilence(amsilence.NewDeleteSilenceParams().WithSilenceID(strfmt.UUID(body.ID)))
	})
	return body
}

func requireSilenceScope(t *testing.T, value *models.GettableSilence, tenant, name string) {
	t.Helper()
	counts := make(map[string]int)
	for _, matcher := range value.Matchers {
		if matcher.Name == nil || matcher.Value == nil || matcher.IsRegex == nil || matcher.IsEqual == nil {
			t.Fatal("silence matcher is incomplete")
		}
		counts[*matcher.Name]++
		want := ""
		switch *matcher.Name {
		case "tenant":
			want = tenant
		case "namespace":
			want = "demo"
		case "alertname":
			want = name
		}
		if want != "" && (*matcher.Value != want || *matcher.IsRegex || !*matcher.IsEqual) {
			t.Fatalf("silence matcher %s is not the required positive equality", *matcher.Name)
		}
	}
	for _, name := range []string{"tenant", "namespace", "alertname"} {
		if counts[name] != 1 {
			t.Fatalf("silence has %d %s matchers, want one", counts[name], name)
		}
	}
}

func TestSilenceProcessing(t *testing.T) {
	for _, tenant := range tenants {
		t.Run(tenant.name, func(t *testing.T) {
			c := testClient(t)
			name := unique(t)
			value := seedSilence(t, c, tenant, name)
			readAPI := c.alertmanager(t, reader(tenant))
			writeAPI := c.alertmanager(t, writer(tenant, "alerts"))
			get := func(t *testing.T) *models.GettableSilence {
				t.Helper()
				result, err := readAPI.Silence.GetSilence(amsilence.NewGetSilenceParamsWithContext(t.Context()).WithSilenceID(strfmt.UUID(value.ID)))
				apiOK(t, err)
				return result.Payload
			}
			t.Run("read_and_matchers", func(t *testing.T) { requireSilenceScope(t, get(t), tenant.name, name) })
			t.Run("list_with_forged_filters", func(t *testing.T) {
				result, err := readAPI.Silence.GetSilences(amsilence.NewGetSilencesParamsWithContext(t.Context()).WithFilter(alertFilters(name, tenant.other)))
				apiOK(t, err)
				if len(result.Payload) != 1 || result.Payload[0].ID == nil || *result.Payload[0].ID != value.ID {
					t.Fatal("silence list did not retain only the owned test silence")
				}
				requireSilenceScope(t, result.Payload[0], tenant.name, name)
			})
			other := tenants[0]
			if other.name == tenant.name {
				other = tenants[1]
			}
			for _, operation := range []string{"read", "update", "delete"} {
				t.Run("foreign_"+operation, func(t *testing.T) {
					var err error
					switch operation {
					case "read":
						api := c.alertmanager(t, reader(other))
						_, err = api.Silence.GetSilence(amsilence.NewGetSilenceParamsWithContext(t.Context()).WithSilenceID(strfmt.UUID(value.ID)))
					case "delete":
						api := c.alertmanager(t, writer(other, "alerts"))
						_, err = api.Silence.DeleteSilence(amsilence.NewDeleteSilenceParamsWithContext(t.Context()).WithSilenceID(strfmt.UUID(value.ID)))
					case "update":
						api := c.alertmanager(t, writer(other, "alerts"))
						forged := *value
						forged.Comment = new("takeover")
						_, err = api.Silence.PostSilences(amsilence.NewPostSilencesParamsWithContext(t.Context()).WithSilence(&forged))
					}
					apiStatus(t, err, 404)
					current := get(t)
					if current.Comment == nil || *current.Comment != name || current.Status == nil || current.Status.State == nil || *current.Status.State != "active" {
						t.Fatal("foreign operation modified the silence")
					}
					requireSilenceScope(t, current, tenant.name, name)
				})
			}
			t.Run("owned_update", func(t *testing.T) {
				value.Silence = get(t).Silence
				value.Comment = new("updated-" + name)
				_, err := writeAPI.Silence.PostSilences(amsilence.NewPostSilencesParamsWithContext(t.Context()).WithSilence(value))
				apiOK(t, err)
				current := get(t)
				if current.ID == nil || *current.ID != value.ID || current.Comment == nil || *current.Comment != *value.Comment {
					t.Fatal("owned update did not preserve ID and apply the comment")
				}
				requireSilenceScope(t, current, tenant.name, name)
			})
			t.Run("owned_expiration", func(t *testing.T) {
				_, err := writeAPI.Silence.DeleteSilence(amsilence.NewDeleteSilenceParamsWithContext(t.Context()).WithSilenceID(strfmt.UUID(value.ID)))
				apiOK(t, err)
				current := get(t)
				if current.Status == nil || current.Status.State == nil || *current.Status.State != "expired" {
					t.Fatal("owned silence was not expired")
				}
			})
		})
	}
}

func TestAlertmanagerValidation(t *testing.T) {
	for _, path := range []string{"/alertmanager/api/v2/alerts", "/alertmanager/api/v2/silences"} {
		t.Run(path, func(t *testing.T) {
			for _, scenario := range []string{"invalid_json", "missing_body", "wrong_content_type", "compressed", "oversized"} {
				t.Run(scenario, func(t *testing.T) {
					in := request{method: "POST", target: apiOrigin + path, auth: writer(tenants[0], "alerts"), headers: jsonHeaders(), body: []byte("{")}
					want := 400
					switch scenario {
					case "missing_body":
						in.body = nil
					case "wrong_content_type":
						in.headers.Set("Content-Type", "text/plain")
						want = 415
					case "compressed":
						in.headers.Set("Content-Encoding", "gzip")
						want = 415
					case "oversized":
						in.body = []byte(strings.Repeat("x", (1<<20)+1))
						want = 413
					}
					status(t, testClient(t).call(t, in), want)
				})
			}
		})
	}
	for _, method := range []string{"GET", "DELETE"} {
		t.Run("missing_silence/"+method, func(t *testing.T) {
			c := testClient(t)
			if method == "GET" {
				api := c.alertmanager(t, reader(tenants[0]))
				_, err := api.Silence.GetSilence(amsilence.NewGetSilenceParamsWithContext(t.Context()).WithSilenceID(strfmt.UUID("00000000-0000-0000-0000-000000000000")))
				apiStatus(t, err, 404)
			} else {
				api := c.alertmanager(t, writer(tenants[0], "alerts"))
				_, err := api.Silence.DeleteSilence(amsilence.NewDeleteSilenceParamsWithContext(t.Context()).WithSilenceID(strfmt.UUID("00000000-0000-0000-0000-000000000000")))
				apiStatus(t, err, 404)
			}
		})
	}
}
