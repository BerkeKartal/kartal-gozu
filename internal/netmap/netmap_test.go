package netmap

import (
	"slices"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// shop is a cluster with a Traefik in front of a shop: its web pages, an
// API without pods, a route left behind by a rename, a database over TCP
// and one outside the cluster.
func shop() *protocol.Snapshot {
	web := func(n int, ready bool) protocol.Pod {
		r := 1
		if !ready {
			r = 0
		}
		return protocol.Pod{Namespace: "shop", Name: "web-1-" + string(rune('a'+n)), Phase: "Running", Node: "n" + string(rune('1'+n)),
			Ready: r, Total: 1, Owner: "Deployment/web"}
	}
	return &protocol.Snapshot{
		EndpointsKnown: true,
		Workloads: []protocol.Workload{
			{Kind: "Deployment", Namespace: "edge", Name: "traefik", Traefik: &protocol.Traefik{CRD: true, Ingress: true, EntryPoints: []protocol.EntryPoint{
				{Name: "web", Port: 8000, Protocol: "tcp"}, {Name: "websecure", Port: 8443, Protocol: "tcp", Default: true},
				{Name: "pg", Port: 5432, Protocol: "tcp", HostPort: 5432},
			}}},
			{Kind: "Deployment", Namespace: "edge", Name: "internal", Traefik: &protocol.Traefik{CRD: true, CRDNamespaces: []string{"ops"},
				EntryPoints: []protocol.EntryPoint{{Name: "internal", Port: 9443, Protocol: "tcp"}}}},
			{Kind: "Deployment", Namespace: "shop", Name: "web"},
		},
		Pods: []protocol.Pod{
			{Namespace: "edge", Name: "traefik-1", Phase: "Running", Node: "n1", Ready: 1, Total: 1, Owner: "Deployment/traefik"},
			web(0, true), web(1, true), web(2, false),
			{Namespace: "shop", Name: "db-0", Phase: "Running", Node: "n2", Ready: 1, Total: 1, Owner: "StatefulSet/db"},
		},
		Services: []protocol.Service{
			{Namespace: "edge", Name: "traefik", Type: "LoadBalancer", ExternalIPs: []string{"203.0.113.10"},
				Ports:     []protocol.ServicePort{{Name: "websecure", Port: 443, TargetPort: "websecure", NodePort: 30443, Protocol: "TCP", EndpointPort: 8443}},
				Endpoints: []protocol.Endpoint{{Pod: "traefik-1", IP: "10.1.0.1", Ready: true}}},
			{Namespace: "shop", Name: "web", Selector: map[string]string{"app": "web"}, ClusterIP: "10.96.0.1",
				Ports:     []protocol.ServicePort{{Name: "http", Port: 80, TargetPort: "http", Protocol: "TCP", EndpointPort: 8080}},
				Endpoints: []protocol.Endpoint{{Pod: "web-1-a", Ready: true}, {Pod: "web-1-b", Ready: true}, {Pod: "web-1-c", Ready: false}}},
			{Namespace: "shop", Name: "api", Selector: map[string]string{"app": "api"}, ClusterIP: "10.96.0.2",
				Ports: []protocol.ServicePort{{Port: 80, Protocol: "TCP"}}},
			{Namespace: "shop", Name: "db", Selector: map[string]string{"app": "db"}, ClusterIP: "10.96.0.3",
				Ports:     []protocol.ServicePort{{Name: "postgres", Port: 5432, Protocol: "TCP", EndpointPort: 5432}},
				Endpoints: []protocol.Endpoint{{Pod: "db-0", Ready: true}}},
			{Namespace: "shop", Name: "oracle", Type: "ExternalName", ExternalName: "oracle.example.org",
				Ports: []protocol.ServicePort{{Port: 1521, Protocol: "TCP"}}},
			{Namespace: "shop", Name: "mssql", ClusterIP: "10.96.0.5", Ports: []protocol.ServicePort{{Port: 1433, Protocol: "TCP", EndpointPort: 1433}},
				Endpoints: []protocol.Endpoint{{IP: "10.20.0.15", Ready: true}}},
			{Namespace: "shop", Name: "idle", Selector: map[string]string{"app": "idle"}, ClusterIP: "10.96.0.6",
				Ports: []protocol.ServicePort{{Port: 80, Protocol: "TCP"}}},
		},
		Routes: []protocol.Route{
			{Kind: protocol.KindIngressRoute, Namespace: "shop", Name: "web", EntryPoints: []string{"websecure"}, TLS: true, CertResolver: "le",
				Rules: []protocol.RouteRule{
					{Match: "Host(`shop.example.org`)", Middlewares: []string{"compress"}, Services: []protocol.RouteService{{Name: "web", Port: "80"}}},
					{Match: "Host(`shop.example.org`) && PathPrefix(`/api`)", Services: []protocol.RouteService{{Name: "api", Port: "80"}}},
					{Match: "Host(`old.example.org`)", Services: []protocol.RouteService{{Name: "web-v1", Port: "80"}}},
					{Match: "Host(`x.example.org`)", Services: []protocol.RouteService{{Name: "web", Port: "8080"}}},
				}},
			{Kind: protocol.KindIngressRouteTCP, Namespace: "shop", Name: "db", EntryPoints: []string{"pg"},
				Rules: []protocol.RouteRule{{Match: "HostSNI(`*`)", Services: []protocol.RouteService{{Name: "db", Port: "5432"}}}}},
			// Only the internal Traefik has the entry point, and it reads
			// routes from ops alone.
			{Kind: protocol.KindIngressRoute, Namespace: "shop", Name: "admin", EntryPoints: []string{"internal", "nosuch"},
				Rules: []protocol.RouteRule{{Match: "Host(`admin.example.org`)", Services: []protocol.RouteService{{Name: "web", Port: "http"}}}}},
			// Names no entry point: it listens on the default ones.
			{Namespace: "shop", Name: "plain", Rules: []protocol.RouteRule{{Match: "Host(`plain.example.org`)", Services: []protocol.RouteService{{Name: "web"}}}}},
		},
		Ingresses: []protocol.Ingress{
			{Namespace: "shop", Name: "legacy", Class: "nginx", Rules: []protocol.IngressRule{{Host: "legacy.example.org", Path: "/", Backend: "web:http"}}},
		},
	}
}

func box(t *testing.T, m *Map, id string) *Box {
	t.Helper()
	for _, b := range m.Boxes {
		if b.ID == id {
			return b
		}
	}
	t.Fatalf("no box %s; have %v", id, ids(m))
	return nil
}

func ids(m *Map) []string {
	var out []string
	for _, b := range m.Boxes {
		out = append(out, b.ID)
	}
	return out
}

func link(m *Map, from, to string) (Link, bool) {
	for _, l := range m.Links {
		if l.From == from && l.To == to {
			return l, true
		}
	}
	return Link{}, false
}

func codes(ps []Problem) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Severity+":"+p.Code+"("+strings.Join(p.Args, ",")+")")
	}
	return out
}

func TestRoutesToPods(t *testing.T) {
	m := Build(shop(), "", true)
	if !m.EndpointsKnown || !m.TraefikKnown {
		t.Fatalf("known: %+v", m)
	}
	route := box(t, m, "route:shop/IngressRoute/web")
	if len(route.Rows) != 4 || route.Rows[0].Tags[0] != "mw:compress" || route.Facts[0].Code != "certResolver" {
		t.Fatalf("route: %+v", route)
	}
	// In through websecure, which the LoadBalancer opens.
	entry := box(t, m, "entry:edge/traefik:websecure")
	if _, ok := link(m, entry.ID, route.ID); !ok {
		t.Errorf("no link from websecure: %v", m.Links)
	}
	if !slices.ContainsFunc(entry.Facts, func(f Fact) bool { return f.Code == "viaLoadBalancer" && f.Args[1] == "203.0.113.10:443" }) {
		t.Errorf("entry facts: %+v", entry.Facts)
	}
	// One of three web pods is not ready: traffic gets through, not all of it.
	if l, ok := link(m, route.Rows[0].ID, "svc:shop/web#0"); !ok || l.Status != Warn {
		t.Errorf("route to web: %+v %v", l, ok)
	}
	web := box(t, m, "svc:shop/web")
	if web.Rows[0].Text != "http 80/TCP → 8080" || !slices.Equal(codes(web.Problems), []string{"warn:someNotReady(2,3)"}) {
		t.Errorf("web: %+v", web)
	}
	wl := box(t, m, "wl:shop/Deployment/web")
	if l, _ := link(m, web.ID, wl.ID); l.Status != Warn || !slices.Equal(codes(wl.Problems), []string{"warn:podsNotReady(2,3)"}) {
		t.Errorf("web pods: %+v %+v", l, wl)
	}
	if wl.Facts[1].Code != "nodes" || wl.Facts[1].Args[0] != "n1, n2, n3" {
		t.Errorf("nodes: %+v", wl.Facts)
	}
}

func TestBrokenRoutes(t *testing.T) {
	m := Build(shop(), "", true)
	route := box(t, m, "route:shop/IngressRoute/web")
	// An API with no pods at all: nothing gets through.
	if l, _ := link(m, route.Rows[1].ID, "svc:shop/api#0"); l.Status != Bad {
		t.Errorf("route to api: %+v", l)
	}
	if got := codes(box(t, m, "svc:shop/api").Problems); !slices.Equal(got, []string{"bad:noEndpoints()"}) {
		t.Errorf("api: %v", got)
	}
	// A Service that is not there, and one without the port.
	if got := codes(route.Rows[2].Problems); !slices.Equal(got, []string{"bad:noService(web-v1)"}) {
		t.Errorf("old: %v", got)
	}
	if missing := box(t, m, "svc:shop/web-v1"); missing.Object || codes(missing.Problems)[0] != "bad:missing()" {
		t.Errorf("missing: %+v", missing)
	}
	if got := codes(route.Rows[3].Problems); !slices.Equal(got, []string{"bad:noPort(web,8080)"}) {
		t.Errorf("x: %v", got)
	}
	if l, _ := link(m, route.Rows[3].ID, "svc:shop/web"); l.Status != Bad {
		t.Errorf("wrong port links to the Service: %+v", l)
	}
	// Nothing sends traffic to idle: a warning only.
	if got := codes(box(t, m, "svc:shop/idle").Problems); !slices.Equal(got, []string{"warn:noEndpoints()"}) {
		t.Errorf("idle: %v", got)
	}
}

func TestEntryPoints(t *testing.T) {
	m := Build(shop(), "", true)
	admin := box(t, m, "route:shop/IngressRoute/admin")
	want := []string{"warn:notWatchedBy(internal,edge/internal,shop)", "warn:unknownEntryPoint(nosuch)"}
	if got := codes(admin.Problems); !slices.Equal(got, want) {
		t.Errorf("admin: %v", got)
	}
	// The default entry point only, of the right protocol.
	plain := box(t, m, "route:shop/IngressRoute/plain")
	var from []string
	for _, l := range m.Links {
		if l.To == plain.ID {
			from = append(from, l.From)
		}
	}
	if !slices.Equal(from, []string{"entry:edge/traefik:websecure"}) {
		t.Errorf("plain comes from %v", from)
	}
	// A TCP route on a hostPort.
	pg := box(t, m, "entry:edge/traefik:pg")
	if !slices.ContainsFunc(pg.Facts, func(f Fact) bool { return f.Code == "hostPort" && f.Args[0] == "5432" && f.Args[1] == "n1" }) {
		t.Errorf("pg: %+v", pg.Facts)
	}
	// On the nodes' network, every entry point is open on them.
	s := shop()
	s.Workloads[0].Traefik.HostNetwork = true
	web := box(t, Build(s, "", true), "entry:edge/traefik:websecure")
	if !slices.ContainsFunc(web.Facts, func(f Fact) bool { return f.Code == "hostNetwork" && f.Args[0] == "8443" && f.Args[1] == "n1" }) {
		t.Errorf("host network: %+v", web.Facts)
	}
	// nginx's Ingress comes in by its class.
	if _, ok := link(m, "class:nginx", "route:shop/Ingress/legacy"); !ok {
		t.Errorf("legacy: %v", m.Links)
	}
	// Whoever does not see the whole cluster may not see the Traefik that
	// serves the route: no blame then.
	if got := codes(box(t, Build(shop(), "", false), admin.ID).Problems); len(got) != 0 {
		t.Errorf("partial view: %v", got)
	}
}

func TestDatabases(t *testing.T) {
	m := Build(shop(), "", true)
	if tags := box(t, m, "svc:shop/db").Rows[0].Tags; !slices.Equal(tags, []string{"db:PostgreSQL"}) {
		t.Errorf("db: %v", tags)
	}
	if _, ok := link(m, "route:shop/IngressRouteTCP/db#0", "svc:shop/db#0"); !ok {
		t.Errorf("tcp route: %v", m.Links)
	}
	ext := box(t, m, "ext:shop/oracle")
	if ext.Name != "oracle.example.org" || ext.Facts[0].Args[0] != "Oracle" {
		t.Errorf("oracle: %+v", ext)
	}
	addr := box(t, m, "addr:shop/mssql")
	if addr.Name != "10.20.0.15" || len(addr.Facts) != 2 || addr.Facts[1].Args[0] != "SQL Server" {
		t.Errorf("mssql: %+v", addr)
	}
	if len(box(t, m, "svc:shop/mssql").Problems) != 0 {
		t.Error("addresses listed by hand are what backs it")
	}
}

func TestExposed(t *testing.T) {
	m := Build(shop(), "edge", true)
	lb := box(t, m, "expose:edge/traefik")
	if lb.Kind != "LoadBalancer" || len(lb.Rows) != 1 || lb.Rows[0].Text != "203.0.113.10:443, *:30443" {
		t.Fatalf("lb: %+v", lb)
	}
	if _, ok := link(m, lb.Rows[0].ID, "svc:edge/traefik#0"); !ok {
		t.Errorf("links: %v", m.Links)
	}
	// One namespace: nothing of the shop.
	for _, b := range m.Boxes {
		if b.Namespace == "shop" {
			t.Errorf("shop's box in edge's map: %s", b.ID)
		}
	}
}

func TestNamespaceKeepsWhatRoutesReach(t *testing.T) {
	s := shop()
	s.Routes = append(s.Routes, protocol.Route{Kind: protocol.KindIngressRoute, Namespace: "ops", Name: "panel", EntryPoints: []string{"internal"},
		Rules: []protocol.RouteRule{{Match: "Host(`panel`)", Services: []protocol.RouteService{{Namespace: "shop", Name: "web", Port: "80"}}}}})
	m := Build(s, "ops", true)
	if _, ok := link(m, "route:ops/IngressRoute/panel#0", "svc:shop/web#0"); !ok {
		t.Fatalf("cross-namespace: %v", m.Links)
	}
	box(t, m, "entry:edge/internal:internal")
	for _, b := range m.Boxes {
		if b.ID == "svc:shop/api" {
			t.Error("a Service no route of ops reaches")
		}
	}
	// Whoever sees ops only does not see shop's Service: not a missing one.
	s.Services = slices.DeleteFunc(s.Services, func(x protocol.Service) bool { return x.Namespace == "shop" })
	m = Build(s, "ops", false)
	if b := box(t, m, "svc:shop/web"); len(b.Problems) != 0 || b.Facts[0].Code != "hidden" || len(box(t, m, "route:ops/IngressRoute/panel").Rows[0].Problems) != 0 {
		t.Errorf("hidden: %+v", b)
	}
}

func TestEntryPointWithoutPort(t *testing.T) {
	// A Traefik whose entry point has no port that could be read: no
	// Service port matches it by a port of 0.
	s := shop()
	s.Workloads[0].Traefik.EntryPoints[1].Port = 0
	s.Services[0].Ports = append(s.Services[0].Ports, protocol.ServicePort{Name: "other", Port: 9000, Protocol: "TCP"})
	m := Build(s, "", true)
	for _, f := range box(t, m, "entry:edge/traefik:websecure").Facts {
		if f.Code == "viaLoadBalancer" && strings.Contains(f.Args[1], ":9000") {
			t.Errorf("matched by port 0: %+v", f)
		}
	}
}

func TestOlderAgents(t *testing.T) {
	// No endpoints, no Traefik's arguments, routes without their rules.
	s := &protocol.Snapshot{
		Services: []protocol.Service{{Namespace: "a", Name: "web", Selector: map[string]string{"app": "web"}, Ports: []protocol.ServicePort{{Port: 80}}}},
		Routes:   []protocol.Route{{Namespace: "a", Name: "web", Hosts: []string{"a.example.org", "b.example.org"}, EntryPoints: []string{"web"}, Services: []string{"web:80"}}},
	}
	m := Build(s, "", true)
	if m.EndpointsKnown || m.TraefikKnown {
		t.Fatal("nothing is known")
	}
	route := box(t, m, "route:a/IngressRoute/web")
	if route.Rows[0].Text != "Host(`a.example.org`) || Host(`b.example.org`)" {
		t.Errorf("rule: %+v", route.Rows)
	}
	if _, ok := link(m, route.Rows[0].ID, "svc:a/web#0"); !ok {
		t.Errorf("links: %v", m.Links)
	}
	if e := box(t, m, "entry::web"); e.Facts[0].Code != "addressUnknown" {
		t.Errorf("entry: %+v", e)
	}
	if p := box(t, m, "svc:a/web").Problems; len(p) != 0 {
		t.Errorf("without endpoints, nothing is wrong: %v", codes(p))
	}
}

// An Ingress with only a default backend routes all its traffic there; it
// is no Ingress without rules.
func TestIngressDefaultBackend(t *testing.T) {
	snap := shop()
	snap.Ingresses = append(snap.Ingresses, protocol.Ingress{Namespace: "shop", Name: "catch-all",
		Rules: []protocol.IngressRule{{Backend: "web:80", Default: true}}})
	m := Build(snap, "", true)
	in := box(t, m, "route:shop/Ingress/catch-all")
	if len(in.Problems) != 0 || len(in.Rows) != 1 || in.Rows[0].Text != "*" || !slices.Equal(in.Rows[0].Tags, []string{"default:"}) {
		t.Fatalf("ingress: %+v", in)
	}
	if _, ok := link(m, in.Rows[0].ID, "svc:shop/web#0"); !ok {
		t.Errorf("no link to web: %v", m.Links)
	}
}

// A route to a name outside the cluster names the port; the Service need
// not list any.
func TestExternalNameWithoutPorts(t *testing.T) {
	snap := &protocol.Snapshot{EndpointsKnown: true,
		Services: []protocol.Service{{Namespace: "shop", Name: "legacy", Type: "ExternalName", ExternalName: "legacy.example.org"}},
		Routes: []protocol.Route{{Namespace: "shop", Name: "legacy", Rules: []protocol.RouteRule{
			{Match: "PathPrefix(`/old`)", Services: []protocol.RouteService{{Name: "legacy", Port: "8443"}}},
			{Match: "PathPrefix(`/named`)", Services: []protocol.RouteService{{Name: "legacy", Port: "https"}}},
		}}}}
	m := Build(snap, "shop", true)
	r := box(t, m, "route:shop/IngressRoute/legacy")
	if got := codes(r.Rows[0].Problems); len(got) != 0 {
		t.Errorf("by its number: %v", got)
	}
	if l, ok := link(m, r.Rows[0].ID, "svc:shop/legacy"); !ok || l.Status != "" {
		t.Errorf("its link: %+v %v", l, ok)
	}
	if got := codes(r.Rows[1].Problems); !slices.Equal(got, []string{"bad:noPort(legacy,https)"}) {
		t.Errorf("by a name the Service does not have: %v", got)
	}
}

// A name server listens on one port over TCP and UDP: a route over UDP
// leads to its UDP port; and an entry point that HTTP/3 comes in by too is
// said to be reached once.
func TestOnePortOfTwoProtocols(t *testing.T) {
	snap := &protocol.Snapshot{
		EndpointsKnown: true,
		Workloads: []protocol.Workload{{Kind: "Deployment", Namespace: "edge", Name: "traefik", Traefik: &protocol.Traefik{CRD: true,
			EntryPoints: []protocol.EntryPoint{{Name: "websecure", Port: 8443, Protocol: "tcp"}, {Name: "dns", Port: 5353, Protocol: "udp"}}}}},
		Pods: []protocol.Pod{{Namespace: "edge", Name: "traefik-1", Phase: "Running", Node: "n1", Ready: 1, Total: 1, Owner: "Deployment/traefik"}},
		Services: []protocol.Service{
			{Namespace: "edge", Name: "traefik", Type: "LoadBalancer", ExternalIPs: []string{"203.0.113.10"},
				Ports: []protocol.ServicePort{{Name: "websecure", Port: 443, TargetPort: "websecure", Protocol: "TCP", EndpointPort: 8443},
					{Name: "http3", Port: 443, TargetPort: "websecure", Protocol: "UDP", EndpointPort: 8443}},
				Endpoints: []protocol.Endpoint{{Pod: "traefik-1", Ready: true}}},
			{Namespace: "ops", Name: "dns", Selector: map[string]string{"app": "dns"}, Ports: []protocol.ServicePort{{Name: "tcp", Port: 53, Protocol: "TCP"},
				{Name: "udp", Port: 53, Protocol: "UDP"}}, Endpoints: []protocol.Endpoint{{IP: "10.1.0.9", Ready: true}}},
		},
		Routes: []protocol.Route{
			{Kind: protocol.KindIngressRouteUDP, Namespace: "ops", Name: "dns", EntryPoints: []string{"dns"},
				Rules: []protocol.RouteRule{{Services: []protocol.RouteService{{Name: "dns", Port: "53"}}}}},
			{Kind: protocol.KindIngressRoute, Namespace: "ops", Name: "web", EntryPoints: []string{"websecure"},
				Rules: []protocol.RouteRule{{Match: "Host(`x`)", Services: []protocol.RouteService{{Name: "dns", Port: "tcp"}}}}},
		},
	}
	m := Build(snap, "", true)
	to := ""
	for _, l := range m.Links {
		if strings.HasPrefix(l.From, "route:ops/IngressRouteUDP/dns#") {
			to = l.To
		}
	}
	if to != "svc:ops/dns#1" {
		t.Errorf("the route over UDP leads to %q", to)
	}
	i := slices.IndexFunc(m.Boxes, func(b *Box) bool { return b.ID == "entry:edge/traefik:websecure" })
	if i < 0 {
		t.Fatal("no entry point")
	}
	n := 0
	for _, f := range m.Boxes[i].Facts {
		if f.Code == "viaLoadBalancer" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("reached %d ways: %+v", n, m.Boxes[i].Facts)
	}
}
