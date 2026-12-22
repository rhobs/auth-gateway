//go:build conformance

package conformance

import (
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/go-openapi/strfmt"
	amclient "github.com/prometheus/alertmanager/api/v2/client"
	amalert "github.com/prometheus/alertmanager/api/v2/client/alert"
	"github.com/prometheus/alertmanager/api/v2/client/alertgroup"
	amsilence "github.com/prometheus/alertmanager/api/v2/client/silence"
	"github.com/prometheus/alertmanager/api/v2/models"
)

func browserAPI(t *testing.T, user string) *amclient.AlertmanagerAPI {
	t.Helper()
	c := testClient(t)
	c.login(t, alertsOrigin, user)
	c.noRedirects()
	return c.alertmanager(t)
}

func TestAlertmanagerTenancyAuthorization(t *testing.T) {
	c := testClient(t)
	c.noRedirects()
	status(t, c.call(t, request{method: "GET", target: alertsOrigin + "/"}), http.StatusFound)
	for _, user := range []string{"unassigned", "unrelated"} {
		t.Run(user, func(t *testing.T) { requireLoginDenied(t, alertsOrigin, user) })
	}
	for _, tc := range []struct {
		user string
		want int
	}{
		{"alice", 403}, {"bob", 403}, {"carmen", 403}, {"daniel", 200}, {"elena", 403},
	} {
		t.Run(tc.user, func(t *testing.T) {
			c := testClient(t)
			c.login(t, alertsOrigin, tc.user)
			c.noRedirects()
			for _, endpoint := range []string{"status", "receivers"} {
				t.Run(endpoint, func(t *testing.T) {
					status(t, c.call(t, request{method: "GET", target: alertsOrigin + "/api/v2/" + endpoint}), tc.want)
				})
			}
			headers := jsonHeaders()
			headers.Set("Origin", alertsOrigin)
			status(t, c.call(t, request{method: "POST", target: alertsOrigin + "/api/v2/alerts", headers: headers, body: []byte("[]")}), http.StatusMethodNotAllowed)
		})
	}
}

func createSharedSilence(t *testing.T, api, admin *amclient.AlertmanagerAPI, body *models.PostableSilence) strfmt.UUID {
	t.Helper()
	created, err := api.Silence.PostSilences(amsilence.NewPostSilencesParamsWithContext(t.Context()).WithSilence(body))
	apiOK(t, err)
	if created.Payload == nil || created.Payload.SilenceID == "" {
		t.Fatal("no silence ID returned")
	}
	id := strfmt.UUID(created.Payload.SilenceID)
	t.Cleanup(func() {
		_, _ = admin.Silence.DeleteSilence(amsilence.NewDeleteSilenceParams().WithSilenceID(id))
	})
	return id
}

func getSharedSilence(t *testing.T, api *amclient.AlertmanagerAPI, id strfmt.UUID) *models.GettableSilence {
	t.Helper()
	res, err := api.Silence.GetSilence(amsilence.NewGetSilenceParamsWithContext(t.Context()).WithSilenceID(id))
	apiOK(t, err)
	return res.Payload
}

func checkAlertTenants(alerts []*models.GettableAlert, name string, want []string) error {
	var got []string
	for _, a := range alerts {
		if a.Labels["alertname"] != name {
			return fmt.Errorf("lost alertname filter")
		}
		got = append(got, a.Labels["tenant_id"])
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		return fmt.Errorf("tenant IDs %v, want %v", got, want)
	}
	return nil
}

func TestAlertmanagerTenancyReads(t *testing.T) {
	admin := browserAPI(t, "daniel")
	name := unique(t)
	seedSharedAlerts(t, name)
	seedSharedAlerts(t, unique(t)) // Must not match the user's alertname filter.
	ids := map[string]strfmt.UUID{
		"tenant-a": createSharedSilence(t, browserAPI(t, "carmen"), admin, sharedSilence(name, "")),
		"tenant-b": createSharedSilence(t, browserAPI(t, "bob"), admin, sharedSilence(name, "")),
		"tenant-c": createSharedSilence(t, admin, admin, sharedSilence(name, "tenant-c")),
		"tenant-d": createSharedSilence(t, admin, admin, sharedSilence(name, "tenant-d")),
	}
	for _, tc := range []struct {
		user string
		want []string
	}{
		{"alice", []string{"tenant-a"}},
		{"bob", []string{"tenant-b"}},
		{"carmen", []string{"tenant-a", "tenant-b"}},
		{"daniel", []string{"tenant-a", "tenant-b", "tenant-c", "tenant-d"}},
		{"elena", []string{"tenant-a", "tenant-b"}},
	} {
		t.Run(tc.user, func(t *testing.T) {
			api := browserAPI(t, tc.user)
			filters := alertFilters(name)
			await(t, "scoped alerts and groups", func() error {
				alerts, err := api.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()).WithFilter(filters))
				apiOK(t, err)
				if err := checkAlertTenants(alerts.Payload, name, tc.want); err != nil {
					return err
				}
				for _, alert := range alerts.Payload {
					tenant := alert.Labels["tenant_id"]
					if alert.Status == nil || !slices.Equal(alert.Status.SilencedBy, []string{string(ids[tenant])}) {
						return fmt.Errorf("alert for %s must be silenced only by its own silence", tenant)
					}
				}
				groups, err := api.Alertgroup.GetAlertGroups(alertgroup.NewGetAlertGroupsParamsWithContext(t.Context()).WithFilter(filters))
				apiOK(t, err)
				var grouped []*models.GettableAlert
				for _, group := range groups.Payload {
					grouped = append(grouped, group.Alerts...)
				}
				return checkAlertTenants(grouped, name, tc.want)
			})
			listed, err := api.Silence.GetSilences(amsilence.NewGetSilencesParamsWithContext(t.Context()).WithFilter(filters))
			apiOK(t, err)
			var got, want []string
			for _, s := range listed.Payload {
				got = append(got, *s.ID)
			}
			for tenant, id := range ids {
				_, err := api.Silence.GetSilence(amsilence.NewGetSilenceParamsWithContext(t.Context()).WithSilenceID(id))
				if slices.Contains(tc.want, tenant) {
					apiOK(t, err)
					want = append(want, string(id))
				} else {
					apiStatus(t, err, http.StatusNotFound)
				}
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("listed silence IDs %v, want %v", got, want)
			}
		})
	}
}

func TestAlertmanagerTenancyDualWriter(t *testing.T) {
	admin := browserAPI(t, "daniel")
	writer := browserAPI(t, "elena")
	name := unique(t)
	seedSharedAlerts(t, name)
	id := createSharedSilence(t, writer, admin, sharedSilence(name, ""))
	await(t, "dual-tenant silence", func() error {
		alerts, err := admin.Alert.GetAlerts(amalert.NewGetAlertsParamsWithContext(t.Context()).WithFilter(alertFilters(name)))
		apiOK(t, err)
		if err := checkAlertTenants(alerts.Payload, name, []string{"tenant-a", "tenant-b", "tenant-c", "tenant-d"}); err != nil {
			return err
		}
		for _, alert := range alerts.Payload {
			tenant := alert.Labels["tenant_id"]
			want := tenant == "tenant-a" || tenant == "tenant-b"
			if alert.Status == nil || slices.Contains(alert.Status.SilencedBy, string(id)) != want {
				return fmt.Errorf("tenant %s: want silenced=%t", tenant, want)
			}
		}
		return nil
	})
}

func TestAlertmanagerTenancyMutations(t *testing.T) {
	admin := browserAPI(t, "daniel")
	for _, tc := range []struct {
		user, tenant string
		want         int
	}{
		{"alice", "tenant-a", 403},
		{"bob", "tenant-b", 200}, {"bob", "tenant-a", 404},
		{"carmen", "tenant-a", 200}, {"carmen", "tenant-b", 404}, {"carmen", "tenant-c", 404},
		{"daniel", "tenant-a", 200}, {"daniel", "tenant-b", 200},
		{"daniel", "tenant-c", 200}, {"daniel", "tenant-d", 200},
		{"elena", "tenant-a", 200}, {"elena", "tenant-b", 200}, {"elena", "tenant-c", 404},
	} {
		t.Run(tc.user+"/"+tc.tenant, func(t *testing.T) {
			api := browserAPI(t, tc.user)
			name := unique(t)
			if tc.want == 403 {
				_, err := api.Silence.PostSilences(amsilence.NewPostSilencesParamsWithContext(t.Context()).WithSilence(sharedSilence(name, tc.tenant)))
				apiStatus(t, err, 403)
			}
			creator, target := api, tc.tenant
			if tc.want != 200 {
				creator = admin
			} else if tc.user == "bob" || tc.user == "carmen" {
				target = "tenant-d" // The gateway must replace this with the sole writable tenant.
			}
			id := createSharedSilence(t, creator, admin, sharedSilence(name, target))
			current := getSharedSilence(t, admin, id)
			if !slices.ContainsFunc(current.Matchers, func(m *models.Matcher) bool {
				return *m.Name == "tenant_id" && *m.Value == tc.tenant && !*m.IsRegex && *m.IsEqual
			}) {
				t.Fatalf("missing enforced equality for %s", tc.tenant)
			}
			update := &models.PostableSilence{ID: string(id), Silence: current.Silence}
			update.Comment = new("updated")
			_, err := api.Silence.PostSilences(amsilence.NewPostSilencesParamsWithContext(t.Context()).WithSilence(update))
			if tc.want == 200 {
				apiOK(t, err)
			} else {
				apiStatus(t, err, tc.want)
			}
			_, err = api.Silence.DeleteSilence(amsilence.NewDeleteSilenceParamsWithContext(t.Context()).WithSilenceID(id))
			wantComment, wantState := name, "active"
			if tc.want == 200 {
				apiOK(t, err)
				wantComment, wantState = "updated", "expired"
			} else {
				apiStatus(t, err, tc.want)
			}
			final := getSharedSilence(t, admin, id)
			if *final.Comment != wantComment || *final.Status.State != wantState {
				t.Fatalf("silence comment/state = %q/%q, want %q/%q", *final.Comment, *final.Status.State, wantComment, wantState)
			}
		})
	}
}
