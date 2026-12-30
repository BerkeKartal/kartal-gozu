package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/dashboard"
	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/slo"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

func TestSLOs(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now()
	db, err := tsdb.OpenAt(t.TempDir(), now.Add(-7*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for m := 0; m <= 7*60; m++ {
		var samples []tsdb.Sample
		for code, v := range map[string]float64{"200": 90, "500": 10} {
			samples = append(samples, tsdb.Sample{Type: "counter", Value: v * float64(m), Labels: tsdb.FromMap("traefik_service_requests_total",
				map[string]string{"cluster": "prod", "pod": "t", "service": "shop@docker", "code": code})})
		}
		if err := db.Append(now.Add(time.Duration(m-7*60)*time.Minute), samples); err != nil {
			t.Fatal(err)
		}
	}
	keeper := settings.NewKeeper(ctx, settings.Memory{}, log)
	alerts := alert.NewManager(time.Minute, log)
	slos := slo.New(keeper, datasource.NewManager(keeper), db, alerts, log)
	boards := dashboard.New(keeper)
	oneCluster, _ := auth.ParseGrant("admin@prod/*")
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users: map[string]auth.User{
			teamTok:   auth.NewUser("takim", []auth.Grant{oneCluster}),
			viewerTok: {Name: "ekip", Role: auth.Viewer},
		},
		AdminToken: adminTok, StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: 2 * time.Second,
		Alerts: alerts, SLOs: slos, Dashboards: boards,
	}, store.New("prod"), log)

	const body = `{"name": "Shop", "service": "shop@docker", "target": 99, "source": "prometheus"}`
	// As all metrics: only for the admins of every cluster.
	for _, tok := range []string{viewerTok, teamTok} {
		for _, r := range [][3]string{{"GET", "/api/v1/slos", ""}, {"POST", "/api/v1/slos", body}, {"POST", "/api/v1/slos/try", body},
			{"POST", "/api/v1/slos/dashboard", ""}, {"PUT", "/api/v1/slos/x", body}, {"DELETE", "/api/v1/slos/x", ""}} {
			if rec := do(s, r[0], r[1], tok, r[2]); rec.Code != 403 {
				t.Errorf("%s: %s %s: %d", tok, r[0], r[1], rec.Code)
			}
		}
	}
	for _, bad := range []string{
		`{"name": "x", "service": "shop@docker", "target": 100, "source": "prometheus"}`,
		`{"name": "x", "service": "shop@docker", "target": 0, "source": "prometheus"}`,
		`{"name": "x", "service": "", "target": 99, "source": "prometheus"}`,
		`{"name": "x", "service": "a", "target": 99, "source": "graphite"}`,
		`{"name": "x", "service": "a", "target": 99, "source": "elastic_apm"}`,
		`{"name": "x", "service": "a", "target": "99", "source": "prometheus"}`,
		`{"name": "x", "service": "minio", "target": 99, "source": "minio"}`,
		`{"name": "x", "service": "storage/minio", "target": 99, "source": "minio", "dataSource": "x"}`,
	} {
		if rec := do(s, "POST", "/api/v1/slos", adminTok, bad); rec.Code != 400 {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}

	// Tried first: measured once, nothing saved.
	rec := do(s, "POST", "/api/v1/slos/try", adminTok, strings.Replace(body, "Shop", "", 1))
	var tried slo.Result
	json.Unmarshal(rec.Body.Bytes(), &tried)
	if rec.Code != 200 || tried.Error != "" || tried.SLI == nil || *tried.SLI < 0.89 || *tried.SLI > 0.91 || tried.Since == nil || len(slos.List()) != 0 {
		t.Fatalf("try: %d %s", rec.Code, rec.Body)
	}

	// The first one brings its dashboard along, once.
	rec = do(s, "POST", "/api/v1/slos?lang=tr", adminTok, body)
	var saved settings.SLO
	json.Unmarshal(rec.Body.Bytes(), &saved)
	if rec.Code != 201 || saved.ID == "" || saved.Window != 30 {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	if l := boards.List(); len(l) != 1 || l[0].Title != "SLO ve hata bütçesi" || l[0].Owner != "admin" {
		t.Fatalf("dashboards: %+v", l)
	}
	id := boards.List()[0].ID
	ask := func() string {
		t.Helper()
		rec := do(s, "POST", "/api/v1/slos/dashboard", adminTok, "")
		var got struct{ ID string }
		if json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != 200 {
			t.Fatalf("dashboard: %d %s", rec.Code, rec.Body)
		}
		return got.ID
	}
	if got := ask(); got != id || len(boards.List()) != 1 {
		t.Errorf("the dashboard was made again: %s", got)
	}

	slos.Round(ctx)
	var page struct {
		SLOs *struct {
			SLOs      []slo.Status
			Dashboard string
			Kept      bool
		}
		Active []alert.Alert
	}
	json.Unmarshal(do(s, "GET", "/api/v1/alerts", adminTok, "").Body.Bytes(), &page)
	if page.SLOs == nil || len(page.SLOs.SLOs) != 1 || page.SLOs.Dashboard != id || !page.SLOs.Kept || page.SLOs.SLOs[0].Firing != "warning" ||
		page.SLOs.SLOs[0].Last == nil || *page.SLOs.SLOs[0].Last.Remaining > -8 {
		t.Errorf("the alerts page: %+v", page.SLOs)
	}
	if len(page.Active) != 1 || page.Active[0].Kind != alert.SLOBurn || page.Active[0].Object != "Shop" {
		t.Errorf("alerts: %+v", page.Active)
	}
	// Others see the alert, as they see the log rules', and not the numbers.
	for _, tok := range []string{viewerTok, teamTok} {
		var raw map[string]json.RawMessage
		json.Unmarshal(do(s, "GET", "/api/v1/alerts", tok, "").Body.Bytes(), &raw)
		if _, there := raw["slos"]; there || !strings.Contains(string(raw["active"]), "SLOBurn") {
			t.Errorf("%s sees %s, alerts %s", tok, raw["slos"], raw["active"])
		}
	}

	// Who removed the dashboard does not get it back with the next SLO, only
	// by asking for it.
	if _, err := boards.Remove(ctx, id, func(settings.Dashboard) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if rec := do(s, "POST", "/api/v1/slos", adminTok, strings.Replace(body, "Shop", "Other", 1)); rec.Code != 201 || len(boards.List()) != 0 || slos.DashboardID() != "" {
		t.Errorf("a second SLO: %d, dashboards %+v", rec.Code, boards.List())
	}
	if got := ask(); got == id || got == "" || len(boards.List()) != 1 || boards.List()[0].Title != "SLOs and error budgets" {
		t.Errorf("asked for again: %s", got)
	}

	if rec := do(s, "PUT", "/api/v1/slos/"+saved.ID, adminTok, strings.Replace(body, "99", "50", 1)); rec.Code != 200 {
		t.Errorf("change: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "PUT", "/api/v1/slos/nothing", adminTok, body); rec.Code != 404 {
		t.Errorf("changing an unknown SLO: %d", rec.Code)
	}
	if rec := do(s, "DELETE", "/api/v1/slos/"+saved.ID, adminTok, ""); rec.Code != 200 {
		t.Errorf("remove: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "DELETE", "/api/v1/slos/"+saved.ID, adminTok, ""); rec.Code != 404 {
		t.Errorf("removed twice: %d", rec.Code)
	}

	// A server without SLOs says so, and one without a metric store has no
	// dashboard for them.
	conf := Config{AgentTokens: map[string]string{agentTok: "prod"}, AdminToken: adminTok, StaleAfter: time.Minute,
		MaxPollWait: time.Second, CommandTimeout: time.Second, Alerts: alert.NewManager(time.Minute, log)}
	bare := New(conf, store.New("prod"), log)
	if rec := do(bare, "GET", "/api/v1/slos", adminTok, ""); rec.Code != 404 {
		t.Errorf("SLOs on a server without them: %d", rec.Code)
	}
	if rec := do(bare, "GET", "/api/v1/alerts", adminTok, ""); strings.Contains(rec.Body.String(), `"slos"`) {
		t.Errorf("the alerts page of a server without SLOs: %s", rec.Body)
	}
	conf.SLOs, conf.Dashboards = slo.New(keeper, datasource.NewManager(keeper), nil, nil, log), boards
	if rec := do(New(conf, store.New("prod"), log), "GET", "/api/v1/slos", adminTok, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"kept":false`) {
		t.Errorf("without a metric store: %d %s", rec.Code, rec.Body)
	}
}
