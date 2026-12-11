package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/collect"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// The store is metrics: only the admins of every cluster and namespace see
// what it holds, choose what it collects, set how long it keeps data and
// delete it; a viewer of everything, or an operator of a namespace, not.
func TestStoreIsForAdmins(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, log)
	dir := t.TempDir()
	// A minute back may be yesterday's (UTC): the store opens on its day.
	db, err := tsdb.OpenAt(dir, time.Now().Add(-2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	grant, err := auth.ParseGrant("operator@prod/team-a")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users: map[string]auth.User{
			teamTok:   auth.NewUser("takim", []auth.Grant{grant}),
			viewerTok: {Name: "ekip", Role: auth.Viewer},
		},
		AdminToken: adminTok,
		StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: 2 * time.Second,
		Collect: collect.New(keeper, db, dir, log),
	}, store.New("prod"), log)

	now := time.Now()
	for _, ns := range []string{"team-a", "team-b"} {
		ls := tsdb.FromMap("http_requests_total", map[string]string{"cluster": "prod", "namespace": ns, "pod": "web-1"})
		if err := db.Append(now.Add(-time.Minute), []tsdb.Sample{{Labels: ls, Type: "counter", Value: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	series := func(tok string) (int, int) {
		rec := do(s, "GET", "/api/v1/store/metrics", tok, "")
		var out []tsdb.MetricInfo
		json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != 200 || len(out) == 0 {
			return rec.Code, 0
		}
		return rec.Code, out[0].Series
	}
	for _, tok := range []string{teamTok, viewerTok} {
		if code, _ := series(tok); code != 403 {
			t.Errorf("%s read the stored metrics: %d", tok, code)
		}
		for _, path := range []string{"/api/v1/store", "/api/v1/store/targets?cluster=prod"} {
			if rec := do(s, "GET", path, tok, ""); rec.Code != 403 {
				t.Errorf("%s %s: %d", tok, path, rec.Code)
			}
		}
	}
	if code, n := series(adminTok); code != 200 || n != 2 {
		t.Errorf("series the admin sees: %d %d, want 2", code, n)
	}

	body := `{"target": "Deployment/web", "port": "9100", "cluster": "elsewhere"}`
	for _, c := range []struct {
		tok, path string
		want      int
	}{
		{viewerTok, "/api/v1/clusters/prod/namespaces/team-a/collect", 403},
		{teamTok, "/api/v1/clusters/prod/namespaces/team-a/collect", 403},
		{adminTok, "/api/v1/clusters/nowhere/namespaces/team-a/collect", 404},
		{adminTok, "/api/v1/clusters/prod/namespaces/team-a/collect", 201},
		{adminTok, "/api/v1/clusters/prod/namespaces/team-a/collect", 400}, // the same pages again
		{adminTok, "/api/v1/clusters/prod/namespaces/team-b/collect", 201},
	} {
		if rec := do(s, "POST", c.path, c.tok, body); rec.Code != c.want {
			t.Errorf("%s %s: %d %s", c.tok, c.path, rec.Code, rec.Body)
		}
	}
	var all []collect.Status
	json.Unmarshal(do(s, "GET", "/api/v1/store/targets?cluster=prod", adminTok, "").Body.Bytes(), &all)
	if len(all) != 2 || all[0].Namespace != "team-a" || all[0].Path != "/metrics" {
		t.Fatalf("targets: %+v", all)
	}
	a, b := all[0], all[1]
	if rec := do(s, "DELETE", "/api/v1/clusters/prod/namespaces/team-a/collect/"+a.ID, teamTok, ""); rec.Code != 403 {
		t.Errorf("an operator removed a target: %d", rec.Code)
	}
	// A target is reached through its own namespace's path only.
	if rec := do(s, "DELETE", "/api/v1/clusters/prod/namespaces/team-a/collect/"+b.ID, adminTok, ""); rec.Code != 404 {
		t.Errorf("removed team-b's target through team-a: %d", rec.Code)
	}
	if rec := do(s, "PUT", "/api/v1/clusters/prod/namespaces/team-a/collect/"+a.ID, adminTok, `{"target": "Deployment/web", "port": "8080"}`); rec.Code != 200 {
		t.Errorf("change: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "DELETE", "/api/v1/clusters/prod/namespaces/team-a/collect/"+a.ID, adminTok, ""); rec.Code != 200 {
		t.Errorf("remove: %d %s", rec.Code, rec.Body)
	}

	for _, c := range []struct {
		tok, method, path, body string
		want                    int
	}{
		{teamTok, "PUT", "/api/v1/store/config", `{"interval": 60}`, 403},
		{adminTok, "PUT", "/api/v1/store/config", `{"interval": 1}`, 400},
		{adminTok, "PUT", "/api/v1/store/config", `{"interval": 60, "retentionDays": 30}`, 200},
		{teamTok, "POST", "/api/v1/store/delete", `{"from": 0, "to": 1}`, 403},
		{adminTok, "POST", "/api/v1/store/delete", `{"from": 5, "to": 1}`, 400},
		{adminTok, "POST", "/api/v1/store/delete", `{"from": 5}`, 400},
		{adminTok, "POST", "/api/v1/store/delete", fmt.Sprintf(`{"from": 0, "to": %d}`, now.UnixMilli()), 200},
	} {
		if rec := do(s, c.method, c.path, c.tok, c.body); rec.Code != c.want {
			t.Errorf("%s %s %s: %d %s", c.tok, c.method, c.body, rec.Code, rec.Body)
		}
	}
	if _, n := series(adminTok); n != 0 {
		t.Errorf("%d series left after deleting everything", n)
	}
	var stats collect.Stats
	json.Unmarshal(do(s, "GET", "/api/v1/store", adminTok, "").Body.Bytes(), &stats)
	if stats.Interval != 60 || stats.RetentionDays != 30 || stats.Targets != 1 || stats.Dir != dir {
		t.Errorf("stats %+v", stats)
	}
}

func TestStoreOffWithoutDirectory(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := New(Config{AgentTokens: map[string]string{agentTok: "prod"}, AdminToken: adminTok, StaleAfter: time.Minute,
		MaxPollWait: time.Second, CommandTimeout: time.Second}, store.New("prod"), log)
	if rec := do(s, "GET", "/api/v1/store", adminTok, ""); rec.Code != 404 {
		t.Errorf("store without a directory: %d", rec.Code)
	}
}

// Queries are for the admins of everything, and see all series.
func TestStoreQueries(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, log)
	dir := t.TempDir()
	// A minute back may be yesterday's (UTC): the store opens on its day.
	db, err := tsdb.OpenAt(dir, time.Now().Add(-2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	grant, err := auth.ParseGrant("viewer@prod/team-a")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users:       map[string]auth.User{teamTok: auth.NewUser("takim", []auth.Grant{grant})},
		AdminToken:  adminTok,
		StaleAfter:  time.Minute, MaxPollWait: time.Second, CommandTimeout: 2 * time.Second,
		Collect: collect.New(keeper, db, dir, log),
	}, store.New("prod"), log)
	now := time.Now().Truncate(time.Second)
	for _, ns := range []string{"team-a", "team-b"} {
		ls := tsdb.FromMap("mem", map[string]string{"cluster": "prod", "namespace": ns, "pod": "web-1"})
		if err := db.Append(now.Add(-time.Minute), []tsdb.Sample{{Labels: ls, Type: "gauge", Value: 100}}); err != nil {
			t.Fatal(err)
		}
	}
	query := fmt.Sprintf("/api/v1/store/query?query=sum(mem)&time=%d", now.UnixMilli())
	rangeQuery := fmt.Sprintf("/api/v1/store/query_range?query=mem&start=%d&end=%d&step=15000", now.Add(-5*time.Minute).UnixMilli(), now.UnixMilli())
	for _, path := range []string{query, rangeQuery, "/api/v1/store/labels", "/api/v1/store/labels/namespace/values?match=mem"} {
		if rec := do(s, "GET", path, teamTok, ""); rec.Code != 403 {
			t.Errorf("the team's %s: %d", path, rec.Code)
		}
	}
	rec := do(s, "GET", query, adminTok, "")
	var res struct {
		Series []struct{ Values []float64 }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != 200 || len(res.Series) != 1 || res.Series[0].Values[0] != 200 {
		t.Fatalf("sum(mem): %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := do(s, "GET", rangeQuery, adminTok, ""); rec.Code != 200 {
		t.Errorf("range query: %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{"/api/v1/store/query?query=sum(", "/api/v1/store/query", "/api/v1/store/query_range?query=mem&step=x",
		"/api/v1/store/query_range?query=mem&start=0&end=9223372036854775807&step=1"} {
		if rec := do(s, "GET", bad, adminTok, ""); rec.Code != 400 {
			t.Errorf("%s: %d", bad, rec.Code)
		}
	}
	var values []string
	json.Unmarshal(do(s, "GET", "/api/v1/store/labels/namespace/values?match=mem", adminTok, "").Body.Bytes(), &values)
	if strings.Join(values, ",") != "team-a,team-b" {
		t.Errorf("namespaces: %v", values)
	}
	var names []string
	json.Unmarshal(do(s, "GET", "/api/v1/store/labels", adminTok, "").Body.Bytes(), &names)
	if strings.Join(names, ",") != "cluster,namespace,pod" {
		t.Errorf("label names: %v", names)
	}
}
