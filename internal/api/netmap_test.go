package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/netmap"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

func TestNetworkMap(t *testing.T) {
	viewer, _ := auth.ParseGrant("viewer@prod/team-a")
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users:       map[string]auth.User{teamTok: auth.NewUser("takim", []auth.Grant{viewer})},
		AdminToken:  adminTok,
		StaleAfter:  time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
	}, store.New("prod"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	route := func(ns string) protocol.Route {
		return protocol.Route{Kind: protocol.KindIngressRoute, Namespace: ns, Name: "web", EntryPoints: []string{"websecure"},
			Rules: []protocol.RouteRule{{Match: "Host(`" + ns + ".example.org`)", Services: []protocol.RouteService{{Name: "web", Port: "80"}}}}}
	}
	snap := protocol.Snapshot{
		EndpointsKnown: true,
		Workloads: []protocol.Workload{{Kind: "Deployment", Namespace: "edge", Name: "traefik",
			Traefik: &protocol.Traefik{CRD: true, EntryPoints: []protocol.EntryPoint{{Name: "websecure", Port: 8443}}}}},
		Services: []protocol.Service{
			{Namespace: "team-a", Name: "web", Ports: []protocol.ServicePort{{Port: 80}}, Selector: map[string]string{"app": "web"}},
			{Namespace: "team-b", Name: "web", Ports: []protocol.ServicePort{{Port: 80}}, Selector: map[string]string{"app": "web"}},
		},
		Routes: []protocol.Route{route("team-a"), route("team-b")},
	}
	b, _ := json.Marshal(snap)
	if rec := do(s, "POST", "/agent/v1/report", agentTok, string(b)); rec.Code != 204 {
		t.Fatalf("report: %d", rec.Code)
	}
	get := func(path, token string) (netmap.Map, []string) {
		t.Helper()
		rec := do(s, "GET", path, token, "")
		var m netmap.Map
		if err := json.Unmarshal(rec.Body.Bytes(), &m); rec.Code != 200 || err != nil {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		var ids []string
		for _, b := range m.Boxes {
			ids = append(ids, b.ID)
		}
		return m, ids
	}
	m, ids := get("/api/v1/clusters/prod/network-map", adminTok)
	if !m.TraefikKnown || !slices.Contains(ids, "entry:edge/traefik:websecure") || !slices.Contains(ids, "route:team-b/IngressRoute/web") {
		t.Errorf("admin: %v", ids)
	}
	_, ids = get("/api/v1/clusters/prod/network-map?namespace=team-a", adminTok)
	if slices.ContainsFunc(ids, func(id string) bool { return strings.Contains(id, "team-b") }) {
		t.Errorf("one namespace: %v", ids)
	}
	// A viewer of team-a sees neither team-b nor the Traefik in edge, and
	// is not told that no Traefik serves the route.
	m, ids = get("/api/v1/clusters/prod/network-map", teamTok)
	if m.TraefikKnown || slices.ContainsFunc(ids, func(id string) bool { return strings.Contains(id, "team-b") || strings.Contains(id, "edge") }) {
		t.Errorf("team: %v", ids)
	}
	for _, b := range m.Boxes {
		if len(b.Problems) > 0 && b.Column == netmap.ColRoute {
			t.Errorf("%s: %+v", b.ID, b.Problems)
		}
	}
}
