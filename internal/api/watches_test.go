package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/appmetrics"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// The watches and a pod's own metrics are metrics: for the admins of every
// cluster and namespace only, not for a viewer of everything nor for an
// operator of a namespace.
func TestWatchesAreForAdmins(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, log)
	watches := appmetrics.New(keeper, nil, log)
	grant, err := auth.ParseGrant("operator@prod/team-a")
	if err != nil {
		t.Fatal(err)
	}
	st := store.New("prod")
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users: map[string]auth.User{
			teamTok:   auth.NewUser("takim", []auth.Grant{grant}),
			viewerTok: {Name: "ekip", Role: auth.Viewer},
		},
		AdminToken: adminTok,
		StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: 2 * time.Second,
		Watches: watches,
	}, st, log)
	st.PutSnapshot("prod", &protocol.Snapshot{Pods: []protocol.Pod{
		{Namespace: "team-a", Name: "web-1", Phase: "Running", Owner: "Deployment/web"},
	}}, time.Now())

	body := `{"target": "Deployment/web", "port": "9100", "metric": "http_requests_total", "rate": true, "cluster": "elsewhere"}`
	for _, c := range []struct {
		tok, path string
		want      int
	}{
		{viewerTok, "/api/v1/clusters/prod/namespaces/team-a/watches", 403},
		{teamTok, "/api/v1/clusters/prod/namespaces/team-a/watches", 403},
		{teamTok, "/api/v1/clusters/nowhere/namespaces/team-a/watches", 403},
		{adminTok, "/api/v1/clusters/nowhere/namespaces/team-a/watches", 404},
		{adminTok, "/api/v1/clusters/prod/namespaces/team-a/watches", 201},
		{adminTok, "/api/v1/clusters/prod/namespaces/team-b/watches", 201},
	} {
		if rec := do(s, "POST", c.path, c.tok, body); rec.Code != c.want {
			t.Errorf("%s %s: %d %s", c.tok, c.path, rec.Code, rec.Body)
		}
	}
	for _, tok := range []string{teamTok, viewerTok} {
		for _, path := range []string{"/api/v1/clusters/prod/watches", "/api/v1/clusters/prod/metric-sources"} {
			if rec := do(s, "GET", path, tok, ""); rec.Code != 403 {
				t.Errorf("%s %s: %d", tok, path, rec.Code)
			}
		}
	}
	var out struct{ Watches []appmetrics.Status }
	json.Unmarshal(do(s, "GET", "/api/v1/clusters/prod/watches", adminTok, "").Body.Bytes(), &out)
	var a, b appmetrics.Status
	for _, w := range out.Watches {
		switch w.Namespace {
		case "team-a":
			a = w
		case "team-b":
			b = w
		}
	}
	if len(out.Watches) != 2 || a.ID == "" || b.ID == "" || a.Cluster != "prod" {
		t.Fatalf("list: %+v", out.Watches)
	}
	change := `{"name": "Requests", "target": "Deployment/web", "port": "9100", "metric": "http_requests_total", "rate": true}`
	if rec := do(s, "PUT", "/api/v1/clusters/prod/namespaces/team-a/watches/"+a.ID, teamTok, change); rec.Code != 403 {
		t.Errorf("an operator changed a watch: %d", rec.Code)
	}
	// A watch is reached through its own namespace's path only.
	if rec := do(s, "DELETE", "/api/v1/clusters/prod/namespaces/team-a/watches/"+b.ID, adminTok, ""); rec.Code != 404 {
		t.Errorf("deleted team-b's watch through team-a: %d", rec.Code)
	}
	if rec := do(s, "PUT", "/api/v1/clusters/prod/namespaces/team-a/watches/"+a.ID, adminTok, change); rec.Code != 200 {
		t.Errorf("change: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "DELETE", "/api/v1/clusters/prod/namespaces/team-a/watches/"+a.ID, adminTok, ""); rec.Code != 200 {
		t.Errorf("remove: %d %s", rec.Code, rec.Body)
	}
	var audit []AuditEntry
	json.Unmarshal(do(s, "GET", "/api/v1/audit", adminTok, "").Body.Bytes(), &audit)
	var actions []string
	for _, e := range audit {
		actions = append(actions, e.Action+" "+e.Namespace)
	}
	if got := strings.Join(actions, ","); got != "remove-watch team-a,change-watch team-a,add-watch team-b,add-watch team-a" {
		t.Errorf("audit: %s", got)
	}

	// A pod's page is read through its agent, for the admins of everything.
	if rec := do(s, "GET", "/api/v1/clusters/prod/namespaces/team-a/pods/web-1/scrape?port=9100&path=/metrics", viewerTok, ""); rec.Code != 403 {
		t.Errorf("a viewer read a pod's metrics: %d", rec.Code)
	}
	go func() {
		cmds, _ := st.TakeCommands(context.Background(), "prod", time.Second)
		for _, c := range cmds {
			if c.Type == protocol.CommandScrape && c.Port == "9100" && c.Name == "web-1" {
				st.Deliver("prod", protocol.Result{CommandID: c.ID, OK: true, Output: `{"families":[]}`})
			}
		}
	}()
	if rec := do(s, "GET", "/api/v1/clusters/prod/namespaces/team-a/pods/web-1/scrape?port=9100&path=/metrics", adminTok, ""); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), "families") {
		t.Errorf("scrape: %d %s", rec.Code, rec.Body)
	}
}
