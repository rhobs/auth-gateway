//go:build conformance

package conformance

import (
	"context"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/prometheus/alertmanager/api/v2/models"
)

// Simulate Ruler delivery inside Compose without publishing Alertmanager's port.
// The pinned Alertmanager image includes BusyBox wget.
func seedSharedAlerts(t *testing.T, name string) {
	t.Helper()
	now := time.Now().UTC()
	post := func(end time.Time) {
		t.Helper()
		var alerts models.PostableAlerts
		for _, tenant := range []string{"tenant-a", "tenant-b", "tenant-c", "tenant-d"} {
			alerts = append(alerts, &models.PostableAlert{
				Alert:    models.Alert{Labels: models.LabelSet{"alertname": name, "tenant_id": tenant}},
				StartsAt: strfmt.DateTime(now.Add(-time.Minute)), EndsAt: strfmt.DateTime(end),
			})
		}
		// Cleanup runs after the test context has been canceled.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "compose", "exec", "-T", "alertmanager",
			"wget", "-qO-", "--header", "Content-Type: application/json", "--post-data", string(jsonBody(t, alerts)),
			"http://alertmanager:9093/api/v2/alerts")
		cmd.Dir = ".."
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("internal alert delivery: %v: %s", err, output)
		}
	}
	post(now.Add(10 * time.Minute))
	t.Cleanup(func() { post(time.Now().UTC().Add(-time.Second)) })
}

func alertFilters(name string) []string {
	return []string{`alertname="` + name + `"`}
}

func sharedSilence(name, tenant string) *models.PostableSilence {
	now := time.Now().UTC()
	body := &models.PostableSilence{Silence: models.Silence{
		Matchers: models.Matchers{{Name: new("alertname"), Value: new(name), IsEqual: new(true), IsRegex: new(false)}},
		StartsAt: new(strfmt.DateTime(now.Add(-time.Minute))), EndsAt: new(strfmt.DateTime(now.Add(10 * time.Minute))),
		CreatedBy: new("sandbox-conformance"), Comment: new(name),
	}}
	if tenant != "" {
		body.Matchers = append(body.Matchers, &models.Matcher{Name: new("tenant_id"), Value: new(tenant), IsEqual: new(true), IsRegex: new(false)})
	}
	return body
}

func TestAlertmanagerTenancyValidation(t *testing.T) {
	c := testClient(t)
	c.login(t, alertsOrigin, "bob")
	c.noRedirects()
	for _, scenario := range []string{"invalid_json", "missing_body", "wrong_content_type", "compressed", "oversized"} {
		t.Run(scenario, func(t *testing.T) {
			in := request{method: "POST", target: alertsOrigin + "/api/v2/silences", headers: jsonHeaders(), body: []byte("{")}
			in.headers.Set("Origin", alertsOrigin)
			want := http.StatusBadRequest
			switch scenario {
			case "missing_body":
				in.body = nil
			case "wrong_content_type":
				in.headers.Set("Content-Type", "text/plain")
				want = http.StatusUnsupportedMediaType
			case "compressed":
				in.headers.Set("Content-Encoding", "gzip")
				want = http.StatusUnsupportedMediaType
			case "oversized":
				in.body = []byte(strings.Repeat("x", (1<<20)+1))
				want = http.StatusRequestEntityTooLarge
			}
			status(t, c.call(t, in), want)
		})
	}
	for _, method := range []string{"GET", "DELETE"} {
		t.Run("missing_silence/"+method, func(t *testing.T) {
			in := request{method: method, target: alertsOrigin + "/api/v2/silence/00000000-0000-0000-0000-000000000000", headers: http.Header{"Origin": {alertsOrigin}}}
			status(t, c.call(t, in), http.StatusNotFound)
		})
	}
}
