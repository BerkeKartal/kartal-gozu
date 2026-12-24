// Package netmap lays out how traffic reaches a cluster's pods, left to
// right: where it comes in (Traefik's entry points; NodePort and
// LoadBalancer Services), the routes that send it on (Ingresses, and
// Traefik's IngressRoutes for HTTP, TCP and UDP), the Services, and what is
// behind them: the pods of a workload, or addresses outside the cluster.
// Every step says what is wrong with it, such as a route to a Service that
// is not there or a Service without a ready pod.
package netmap

import (
	"cmp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// The columns of the map, from where traffic comes in to where it ends.
const (
	ColEntry = iota
	ColRoute
	ColService
	ColBackend
)

// Severities of problems and links: bad when nothing gets through, warn
// when not all of it does or something is likely amiss.
const (
	Bad  = "bad"
	Warn = "warn"
)

// Map is the boxes of the map and the links between them.
type Map struct {
	// EndpointsKnown says the agent reported what backs the Services;
	// without it, the map ends at them.
	EndpointsKnown bool `json:"endpointsKnown"`
	// TraefikKnown says a Traefik's entry points were found in its
	// arguments, so that routes are checked against them.
	TraefikKnown bool   `json:"traefikKnown"`
	Boxes        []*Box `json:"boxes"`
	Links        []Link `json:"links"`
}

// Box is one thing on the map: an entry point, a route, a Service, a
// workload, a pod or an address.
type Box struct {
	ID     string `json:"id"`
	Column int    `json:"column"`
	// Kind is the Kubernetes kind of an object (Ingress, IngressRoute,
	// Service, Deployment, Pod...), or EntryPoint, IngressClass,
	// ExternalName or Address for what is no object of its own.
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Object says the box is a Kubernetes object, which can be opened.
	Object   bool      `json:"object,omitempty"`
	Facts    []Fact    `json:"facts,omitempty"`
	Rows     []Row     `json:"rows,omitempty"`
	Problems []Problem `json:"problems,omitempty"`
}

// Row is a line of a box that links of its own start or end at: a rule of
// a route, a port of a Service, an address of a LoadBalancer.
type Row struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	// Tags are "mw:<middleware>", "db:<database>", "nodePort:<port>" and,
	// on an Ingress's default backend, "default:".
	Tags     []string  `json:"tags,omitempty"`
	Problems []Problem `json:"problems,omitempty"`
}

// Fact is something to say about a box: a code the UI puts in words, and
// its values.
type Fact struct {
	Code string   `json:"code"`
	Args []string `json:"args,omitempty"`
}

// Problem is what is wrong with a box or a row, in the same way.
type Problem struct {
	Code     string   `json:"code"`
	Args     []string `json:"args,omitempty"`
	Severity string   `json:"severity"`
}

// Link carries traffic from a box or a row to another.
type Link struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status,omitempty"`
}

// traefik is a Traefik the snapshot shows: its workload, what its
// arguments say and the nodes and pods it runs on.
type traefik struct {
	w     *protocol.Workload
	nodes []string
	pods  map[string]bool
}

func (t traefik) id() string { return t.w.Namespace + "/" + t.w.Name }

func (t traefik) entryPoint(name string) *protocol.EntryPoint {
	for i, ep := range t.w.Traefik.EntryPoints {
		if strings.EqualFold(ep.Name, name) {
			return &t.w.Traefik.EntryPoints[i]
		}
	}
	return nil
}

// defaults are the entry points a route that names none listens on.
func (t traefik) defaults(proto string) []*protocol.EntryPoint {
	var marked, all []*protocol.EntryPoint
	for i, ep := range t.w.Traefik.EntryPoints {
		if cmp.Or(ep.Protocol, "tcp") != proto {
			continue
		}
		all = append(all, &t.w.Traefik.EntryPoints[i])
		if ep.Default {
			marked = append(marked, &t.w.Traefik.EntryPoints[i])
		}
	}
	if len(marked) > 0 {
		return marked
	}
	return all
}

// serves tells whether the Traefik takes routes of a provider ("crd" or
// "ingress") from a namespace, and an Ingress of the class.
func (t traefik) serves(provider, ns, class string) bool {
	tr := t.w.Traefik
	if provider == "crd" {
		return tr.CRD && (len(tr.CRDNamespaces) == 0 || slices.Contains(tr.CRDNamespaces, ns))
	}
	return tr.Ingress && (len(tr.IngressNamespaces) == 0 || slices.Contains(tr.IngressNamespaces, ns)) && t.servesClass(class)
}

func (t traefik) servesClass(class string) bool {
	if c := t.w.Traefik.IngressClass; c != "" {
		return class == c
	}
	return traefikClass(class)
}

// traefikClass tells whether an Ingress of the class is Traefik's to
// serve, when Traefik names no class of its own.
func traefikClass(class string) bool {
	return class == "" || strings.Contains(strings.ToLower(class), "traefik")
}

type builder struct {
	snap     *protocol.Snapshot
	ns       string
	whole    bool
	m        *Map
	boxes    map[string]*Box
	links    map[string]int
	services map[string]*protocol.Service
	pods     map[string]*protocol.Pod
	traefiks []traefik
	// routed are the Services something sends traffic to.
	routed map[string]bool
	// serviceOf is the Service each Service box stands for.
	serviceOf map[string]*protocol.Service
	// addrs are the addresses of each Address box.
	addrs map[string][]string
	// owned are the pods of each workload (namespace/Kind/name) still there.
	owned map[string]*podCount
}

type podCount struct {
	ready, total int
	nodes        []string
}

// Build lays out the routes and Services of a namespace, or of all of them
// when ns is empty, and the entry points and Services elsewhere that they
// lead from and to. whole says the snapshot is the whole cluster's: only
// then is a route that no Traefik seems to serve a problem, rather than one
// whose Traefik the user may not see.
func Build(snap *protocol.Snapshot, ns string, whole bool) *Map {
	b := &builder{
		snap: snap, ns: ns, whole: whole,
		m:     &Map{EndpointsKnown: snap.EndpointsKnown, Boxes: []*Box{}, Links: []Link{}},
		boxes: map[string]*Box{}, links: map[string]int{},
		services: map[string]*protocol.Service{}, pods: map[string]*protocol.Pod{},
		routed: map[string]bool{}, serviceOf: map[string]*protocol.Service{}, addrs: map[string][]string{},
	}
	for i := range snap.Services {
		s := &snap.Services[i]
		b.services[s.Namespace+"/"+s.Name] = s
	}
	b.owned = map[string]*podCount{}
	for i := range snap.Pods {
		p := &snap.Pods[i]
		b.pods[p.Namespace+"/"+p.Name] = p
		if p.Owner == "" || !running(*p) || p.Terminating {
			continue
		}
		c := b.owned[p.Namespace+"/"+p.Owner]
		if c == nil {
			c = &podCount{}
			b.owned[p.Namespace+"/"+p.Owner] = c
		}
		c.total++
		if p.Ready == p.Total && p.Phase == "Running" {
			c.ready++
		}
		if p.Node != "" && !slices.Contains(c.nodes, p.Node) {
			c.nodes = append(c.nodes, p.Node)
		}
	}
	for i := range snap.Workloads {
		w := &snap.Workloads[i]
		if w.Traefik == nil || len(w.Traefik.EntryPoints) == 0 {
			continue
		}
		t := traefik{w: w, pods: map[string]bool{}}
		for _, p := range snap.Pods {
			if p.Namespace == w.Namespace && p.Owner == w.Kind+"/"+w.Name && running(p) {
				t.pods[p.Name] = true
				if p.Node != "" && !slices.Contains(t.nodes, p.Node) {
					t.nodes = append(t.nodes, p.Node)
				}
			}
		}
		sort.Strings(t.nodes)
		b.traefiks = append(b.traefiks, t)
	}
	b.m.TraefikKnown = len(b.traefiks) > 0

	for i := range snap.Routes {
		if r := &snap.Routes[i]; b.in(r.Namespace) {
			b.route(r)
		}
	}
	for i := range snap.Ingresses {
		if in := &snap.Ingresses[i]; b.in(in.Namespace) {
			b.ingress(in)
		}
	}
	for i := range snap.Services {
		if s := &snap.Services[i]; b.in(s.Namespace) {
			b.serviceBox(s.Namespace, s.Name)
		}
	}
	b.finish()

	sort.SliceStable(b.m.Boxes, func(i, j int) bool {
		x, y := b.m.Boxes[i], b.m.Boxes[j]
		if x.Column != y.Column {
			return x.Column < y.Column
		}
		if x.Namespace != y.Namespace {
			return x.Namespace < y.Namespace
		}
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		return x.Name < y.Name
	})
	return b.m
}

func (b *builder) in(ns string) bool { return b.ns == "" || ns == b.ns }

func (b *builder) add(bx *Box) *Box {
	if have := b.boxes[bx.ID]; have != nil {
		return have
	}
	b.boxes[bx.ID] = bx
	b.m.Boxes = append(b.m.Boxes, bx)
	return bx
}

func (b *builder) link(from, to, status string) {
	key := from + "\x00" + to
	if i, ok := b.links[key]; ok {
		if rank(status) > rank(b.m.Links[i].Status) {
			b.m.Links[i].Status = status
		}
		return
	}
	b.links[key] = len(b.m.Links)
	b.m.Links = append(b.m.Links, Link{From: from, To: to, Status: status})
}

func rank(status string) int {
	switch status {
	case Bad:
		return 2
	case Warn:
		return 1
	}
	return 0
}

func fact(code string, args ...string) Fact { return Fact{Code: code, Args: args} }

func problem(sev, code string, args ...string) Problem {
	return Problem{Code: code, Args: args, Severity: sev}
}

// ---------------------------------------------------------------- routes

func (b *builder) route(r *protocol.Route) {
	kind := cmp.Or(r.Kind, protocol.KindIngressRoute)
	bx := b.add(&Box{ID: "route:" + r.Namespace + "/" + kind + "/" + r.Name, Column: ColRoute, Kind: kind,
		Namespace: r.Namespace, Name: r.Name, Object: true})
	switch {
	case !r.TLS:
	case r.Passthrough:
		bx.Facts = append(bx.Facts, fact("passthrough"))
	case r.TLSSecret != "":
		bx.Facts = append(bx.Facts, fact("tlsSecret", r.TLSSecret))
	case r.CertResolver != "":
		bx.Facts = append(bx.Facts, fact("certResolver", r.CertResolver))
	default:
		bx.Facts = append(bx.Facts, fact("tlsDefault"))
	}
	rules := r.Rules
	if rules == nil {
		rules = legacyRules(r)
	}
	if len(rules) == 0 {
		bx.Problems = append(bx.Problems, problem(Warn, "noRules"))
	}
	proto := "tcp"
	if kind == protocol.KindIngressRouteUDP {
		proto = "udp"
	}
	for i, rule := range rules {
		row := Row{ID: bx.ID + "#" + strconv.Itoa(i), Text: rule.Match}
		if row.Text == "" && kind == protocol.KindIngressRouteUDP {
			row.Text = "UDP"
		}
		for _, mw := range rule.Middlewares {
			row.Tags = append(row.Tags, "mw:"+mw)
		}
		if len(rule.Services) == 0 {
			row.Problems = append(row.Problems, problem(Warn, "noTarget"))
		}
		for _, rs := range rule.Services {
			b.target(&row, r.Namespace, rs, proto)
		}
		bx.Rows = append(bx.Rows, row)
	}
	b.entries(bx, "crd", r.EntryPoints, proto, "")
}

// legacyRules makes up a route's rules from its hosts and Services, for an
// agent too old to report them one by one.
func legacyRules(r *protocol.Route) []protocol.RouteRule {
	if len(r.Hosts) == 0 && len(r.Services) == 0 {
		return nil
	}
	var hosts []string
	for _, h := range r.Hosts {
		hosts = append(hosts, "Host(`"+h+"`)")
	}
	rule := protocol.RouteRule{Match: strings.Join(hosts, " || ")}
	for _, s := range r.Services {
		name, port := splitBackend(s)
		rule.Services = append(rule.Services, protocol.RouteService{Name: name, Port: port})
	}
	return []protocol.RouteRule{rule}
}

func splitBackend(s string) (name, port string) {
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func (b *builder) ingress(in *protocol.Ingress) {
	bx := b.add(&Box{ID: "route:" + in.Namespace + "/Ingress/" + in.Name, Column: ColRoute, Kind: "Ingress",
		Namespace: in.Namespace, Name: in.Name, Object: true})
	if in.Class != "" {
		bx.Facts = append(bx.Facts, fact("class", in.Class))
	}
	if in.TLS {
		if len(in.TLSSecrets) > 0 {
			bx.Facts = append(bx.Facts, fact("tlsSecret", strings.Join(in.TLSSecrets, ", ")))
		} else {
			bx.Facts = append(bx.Facts, fact("tlsDefault"))
		}
	}
	if len(in.Rules) == 0 {
		bx.Problems = append(bx.Problems, problem(Warn, "noRules"))
	}
	for i, rule := range in.Rules {
		row := Row{ID: bx.ID + "#" + strconv.Itoa(i), Text: cmp.Or(rule.Host, "*") + rule.Path}
		if rule.Default {
			row.Tags = append(row.Tags, "default:")
		}
		if rule.Backend == "" {
			row.Problems = append(row.Problems, problem(Warn, "noTarget"))
		} else {
			name, port := splitBackend(rule.Backend)
			b.target(&row, in.Namespace, protocol.RouteService{Name: name, Port: port}, "tcp")
		}
		bx.Rows = append(bx.Rows, row)
	}
	b.entries(bx, "ingress", in.EntryPoints, "tcp", in.Class)
}

// target links a rule to the Service, and the port of it, that it sends
// traffic of a protocol to.
func (b *builder) target(row *Row, from string, rs protocol.RouteService, proto string) {
	ns := cmp.Or(rs.Namespace, from)
	if rs.Kind != "" && rs.Kind != "Service" {
		// One of Traefik's own services, which weighs or mirrors others.
		tb := b.add(&Box{ID: "tsvc:" + ns + "/" + rs.Name, Column: ColService, Kind: rs.Kind, Namespace: ns, Name: rs.Name})
		b.link(row.ID, tb.ID, "")
		return
	}
	if ns != from && !b.whole && b.services[ns+"/"+rs.Name] == nil {
		// A Service of a namespace the user may not see: it may well be
		// there.
		sb := b.add(&Box{ID: "svc:" + ns + "/" + rs.Name, Column: ColService, Kind: "Service", Namespace: ns, Name: rs.Name, Facts: []Fact{fact("hidden")}})
		b.link(row.ID, sb.ID, "")
		return
	}
	sb := b.serviceBox(ns, rs.Name)
	b.routed[sb.ID] = true
	s := b.serviceOf[sb.ID]
	if s == nil {
		row.Problems = append(row.Problems, problem(Bad, "noService", rs.Name))
		b.link(row.ID, sb.ID, Bad)
		return
	}
	i := portIndex(s, rs.Port, proto)
	if i < 0 && s.ExternalName != "" && number(rs.Port) {
		// A name outside is reached on the port the route names: such a
		// Service need not list any.
		b.link(row.ID, sb.ID, "")
		return
	}
	if i < 0 {
		row.Problems = append(row.Problems, problem(Bad, "noPort", rs.Name, rs.Port))
		b.link(row.ID, sb.ID, Bad)
		return
	}
	b.link(row.ID, sb.Rows[i].ID, "")
}

// number tells whether a port is written as one, not by its name.
func number(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

// portIndex finds the port of a Service that a route names, by number or
// by name; a route may leave it out when the Service has only one. Of two
// ports of one number, DNS's over TCP and UDP, it is that of the route's
// protocol.
func portIndex(s *protocol.Service, port, proto string) int {
	if port == "" {
		if len(s.Ports) == 1 {
			return 0
		}
		return -1
	}
	found := -1
	for i, p := range s.Ports {
		if strconv.Itoa(int(p.Port)) == port || (p.Name != "" && p.Name == port) {
			if strings.EqualFold(cmp.Or(p.Protocol, "TCP"), proto) {
				return i
			}
			if found < 0 {
				found = i
			}
		}
	}
	return found
}

// ---------------------------------------------------------------- entries

// entries links a route to where its traffic comes in: the entry points of
// the Traefiks that serve it, of those it names or, when it names none,
// their default ones.
func (b *builder) entries(bx *Box, provider string, names []string, proto, class string) {
	if provider == "ingress" && !slices.ContainsFunc(b.traefiks, func(t traefik) bool { return t.servesClass(class) }) {
		// Another controller's Ingress, such as nginx's, or one of a
		// Traefik whose arguments are not known: by its class.
		e := b.add(&Box{ID: "class:" + class, Column: ColEntry, Kind: "IngressClass", Name: class})
		b.link(e.ID, bx.ID, "")
		return
	}
	if len(b.traefiks) == 0 {
		// No Traefik's arguments known: its entry points by name only.
		if len(names) == 0 {
			e := b.add(&Box{ID: "entry::*", Column: ColEntry, Kind: "EntryPoint", Name: "*", Facts: []Fact{fact("allEntryPoints")}})
			b.link(e.ID, bx.ID, "")
		}
		for _, n := range names {
			e := b.add(&Box{ID: "entry::" + n, Column: ColEntry, Kind: "EntryPoint", Name: n, Facts: []Fact{fact("addressUnknown")}})
			b.link(e.ID, bx.ID, "")
		}
		return
	}
	var serving, others []traefik
	for _, t := range b.traefiks {
		if t.serves(provider, bx.Namespace, class) {
			serving = append(serving, t)
		} else {
			others = append(others, t)
		}
	}
	if len(serving) == 0 {
		if b.whole {
			bx.Problems = append(bx.Problems, problem(Warn, "notWatched", bx.Namespace))
		}
		return
	}
	if len(names) == 0 {
		for _, t := range serving {
			for _, ep := range t.defaults(proto) {
				b.link(b.entryBox(t, ep).ID, bx.ID, "")
			}
		}
		return
	}
	for _, n := range names {
		found := false
		for _, t := range serving {
			if ep := t.entryPoint(n); ep != nil {
				found = true
				b.link(b.entryBox(t, ep).ID, bx.ID, "")
			}
		}
		if found || !b.whole {
			continue
		}
		// Named by a Traefik that does not take routes from here? Either
		// way it rests on Traefik's arguments: one set up from a file may
		// have the entry point.
		i := slices.IndexFunc(others, func(t traefik) bool { return t.entryPoint(n) != nil })
		if i >= 0 {
			bx.Problems = append(bx.Problems, problem(Warn, "notWatchedBy", n, others[i].id(), bx.Namespace))
		} else {
			bx.Problems = append(bx.Problems, problem(Warn, "unknownEntryPoint", n))
		}
	}
}

// entryBox is an entry point of a Traefik: its port, and how it is reached
// from outside, by a hostPort or a Service of the Traefik.
func (b *builder) entryBox(t traefik, ep *protocol.EntryPoint) *Box {
	id := "entry:" + t.id() + ":" + ep.Name
	if bx := b.boxes[id]; bx != nil {
		return bx
	}
	bx := &Box{ID: id, Column: ColEntry, Kind: "EntryPoint", Namespace: t.w.Namespace, Name: ep.Name}
	if ep.Port > 0 {
		bx.Facts = append(bx.Facts, fact("address", strconv.Itoa(int(ep.Port))+"/"+cmp.Or(ep.Protocol, "tcp")))
	} else {
		bx.Facts = append(bx.Facts, fact("addressUnknown"))
	}
	bx.Facts = append(bx.Facts, fact("traefik", t.id()))
	switch {
	case t.w.Traefik.HostNetwork && ep.Port > 0:
		bx.Facts = append(bx.Facts, fact("hostNetwork", strconv.Itoa(int(ep.Port)), strings.Join(t.nodes, ", ")))
	case ep.HostPort > 0:
		bx.Facts = append(bx.Facts, fact("hostPort", strconv.Itoa(int(ep.HostPort)), strings.Join(t.nodes, ", ")))
	}
	for _, s := range b.snap.Services {
		if s.Namespace != t.w.Namespace || !slices.ContainsFunc(s.Endpoints, func(e protocol.Endpoint) bool { return t.pods[e.Pod] }) {
			continue
		}
		for _, p := range s.Ports {
			// HTTP/3 comes in over UDP at the same port: said once.
			if !strings.EqualFold(cmp.Or(p.Protocol, "TCP"), cmp.Or(ep.Protocol, "tcp")) {
				continue
			}
			if !((ep.Port > 0 && (p.EndpointPort == ep.Port || p.TargetPort == strconv.Itoa(int(ep.Port)))) || p.TargetPort == ep.Name) {
				continue
			}
			port := strconv.Itoa(int(p.Port))
			switch {
			case s.Type == "LoadBalancer" && len(s.ExternalIPs) > 0:
				var at []string
				for _, a := range s.ExternalIPs {
					at = append(at, a+":"+port)
				}
				bx.Facts = append(bx.Facts, fact("viaLoadBalancer", s.Name, strings.Join(at, ", ")))
			case p.NodePort > 0:
				bx.Facts = append(bx.Facts, fact("viaNodePort", s.Name, strconv.Itoa(int(p.NodePort))))
			default:
				bx.Facts = append(bx.Facts, fact("viaService", s.Name, port))
			}
		}
	}
	tr := t.w.Traefik
	if len(tr.CRDNamespaces) > 0 {
		bx.Facts = append(bx.Facts, fact("watches", strings.Join(tr.CRDNamespaces, ", ")))
	}
	return b.add(bx)
}

// ---------------------------------------------------------------- services

// serviceBox is a Service and its ports; one the snapshot lacks is a box
// that says so.
func (b *builder) serviceBox(ns, name string) *Box {
	id := "svc:" + ns + "/" + name
	if bx := b.boxes[id]; bx != nil {
		return bx
	}
	s := b.services[ns+"/"+name]
	bx := b.add(&Box{ID: id, Column: ColService, Kind: "Service", Namespace: ns, Name: name, Object: s != nil})
	if s == nil {
		bx.Problems = append(bx.Problems, problem(Bad, "missing"))
		return bx
	}
	b.serviceOf[id] = s
	if s.Type != "" && s.Type != "ClusterIP" {
		bx.Facts = append(bx.Facts, fact("type", s.Type))
	}
	switch {
	case s.ExternalName != "":
		bx.Facts = append(bx.Facts, fact("externalName", s.ExternalName))
	case s.ClusterIP == "None":
		bx.Facts = append(bx.Facts, fact("headless"))
	case s.ClusterIP != "":
		bx.Facts = append(bx.Facts, fact("clusterIP", s.ClusterIP))
	}
	if len(s.Selector) == 0 && s.ExternalName == "" {
		bx.Facts = append(bx.Facts, fact("noSelector"))
	}
	for i, p := range s.Ports {
		row := Row{ID: id + "#" + strconv.Itoa(i), Text: portText(p)}
		if p.NodePort > 0 {
			row.Tags = append(row.Tags, "nodePort:"+strconv.Itoa(int(p.NodePort)))
		}
		if db := database(p.Name, p.Port, p.EndpointPort); db != "" {
			row.Tags = append(row.Tags, "db:"+db)
		}
		bx.Rows = append(bx.Rows, row)
	}
	if s.Type == "NodePort" || s.Type == "LoadBalancer" {
		b.exposed(s, bx)
	}
	return bx
}

func portText(p protocol.ServicePort) string {
	s := strconv.Itoa(int(p.Port)) + "/" + cmp.Or(p.Protocol, "TCP")
	if p.Name != "" {
		s = p.Name + " " + s
	}
	switch {
	case p.EndpointPort > 0 && p.EndpointPort != p.Port:
		s += " → " + strconv.Itoa(int(p.EndpointPort))
	case p.EndpointPort == 0 && p.TargetPort != "" && p.TargetPort != strconv.Itoa(int(p.Port)):
		s += " → " + p.TargetPort
	}
	return s
}

// exposed is where a NodePort or LoadBalancer Service is reached from
// outside the cluster, past any route: each of its ports on every node, or
// at the LoadBalancer's addresses.
func (b *builder) exposed(s *protocol.Service, sb *Box) {
	bx := b.add(&Box{ID: "expose:" + s.Namespace + "/" + s.Name, Column: ColEntry, Kind: s.Type, Namespace: s.Namespace, Name: s.Name})
	b.routed[sb.ID] = true
	if s.Type == "LoadBalancer" && len(s.ExternalIPs) == 0 {
		bx.Problems = append(bx.Problems, problem(Warn, "lbPending"))
	}
	for i, p := range s.Ports {
		row := Row{ID: bx.ID + "#" + strconv.Itoa(i)}
		var at []string
		if s.Type == "LoadBalancer" {
			for _, a := range s.ExternalIPs {
				at = append(at, a+":"+strconv.Itoa(int(p.Port)))
			}
		}
		if p.NodePort > 0 {
			at = append(at, "*:"+strconv.Itoa(int(p.NodePort)))
		}
		if len(at) == 0 {
			continue
		}
		row.Text = strings.Join(at, ", ")
		bx.Rows = append(bx.Rows, row)
		b.link(row.ID, sb.Rows[i].ID, "")
	}
}

// dbPorts are the ports databases and the like listen on by default.
var dbPorts = map[int32]string{
	5432: "PostgreSQL", 3306: "MySQL", 1521: "Oracle", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis",
	9200: "Elasticsearch", 5672: "RabbitMQ", 9092: "Kafka", 11211: "Memcached", 9042: "Cassandra",
	8086: "InfluxDB", 5984: "CouchDB", 7687: "Neo4j", 26257: "CockroachDB", 8123: "ClickHouse",
}

// dbNames are words a port's name has for them.
var dbNames = []struct{ word, db string }{
	{"postgres", "PostgreSQL"}, {"pgsql", "PostgreSQL"}, {"mysql", "MySQL"}, {"mariadb", "MariaDB"},
	{"oracle", "Oracle"}, {"mssql", "SQL Server"}, {"sqlserver", "SQL Server"}, {"tds", "SQL Server"},
	{"mongo", "MongoDB"}, {"redis", "Redis"}, {"amqp", "RabbitMQ"}, {"kafka", "Kafka"},
}

// database guesses the database a port leads to, by its name or number.
func database(name string, ports ...int32) string {
	name = strings.ToLower(name)
	for _, d := range dbNames {
		if strings.Contains(name, d.word) {
			return d.db
		}
	}
	for _, p := range ports {
		if db := dbPorts[p]; db != "" {
			return db
		}
	}
	return ""
}

// ---------------------------------------------------------------- backends

// finish adds what is behind each Service, and says what is wrong with the
// Services now that it is known which ones get traffic.
func (b *builder) finish() {
	health := map[string]string{}
	for _, sb := range slices.Clone(b.m.Boxes) {
		s := b.serviceOf[sb.ID]
		if s == nil {
			continue
		}
		sev := Warn
		if b.routed[sb.ID] {
			sev = Bad
		}
		if s.ExternalName != "" {
			eb := b.add(&Box{ID: "ext:" + s.Namespace + "/" + s.Name, Column: ColBackend, Kind: "ExternalName", Namespace: s.Namespace, Name: s.ExternalName})
			if db := b.serviceDB(s); db != "" {
				eb.Facts = append(eb.Facts, fact("db", db))
			}
			b.link(sb.ID, eb.ID, "")
			continue
		}
		if !b.m.EndpointsKnown {
			continue
		}
		ready := 0
		type group struct{ ready, total int }
		groups := map[string]*group{}
		var order []string
		for _, e := range s.Endpoints {
			if e.Ready {
				ready++
			}
			id := b.backend(s, e)
			g := groups[id]
			if g == nil {
				g = &group{}
				groups[id] = g
				order = append(order, id)
			}
			g.total++
			if e.Ready {
				g.ready++
			}
		}
		for _, id := range order {
			g, status := groups[id], ""
			switch {
			case g.ready == 0:
				status = Bad
			case g.ready < g.total:
				status = Warn
			}
			b.link(sb.ID, id, status)
		}
		total := len(s.Endpoints)
		switch {
		case total == 0 && len(s.Selector) > 0:
			sb.Problems = append(sb.Problems, problem(sev, "noEndpoints"))
			health[sb.ID] = sev
		case total == 0:
			sb.Problems = append(sb.Problems, problem(sev, "noAddresses"))
			health[sb.ID] = sev
		case ready == 0:
			sb.Problems = append(sb.Problems, problem(sev, "noneReady", strconv.Itoa(total)))
			health[sb.ID] = sev
		case ready < total:
			sb.Problems = append(sb.Problems, problem(Warn, "someNotReady", strconv.Itoa(ready), strconv.Itoa(total)))
			health[sb.ID] = Warn
		}
	}
	for id, ips := range b.addrs {
		if len(ips) > 3 {
			ips = append(ips[:3:3], "+"+strconv.Itoa(len(ips)-3))
		}
		b.boxes[id].Name = strings.Join(ips, ", ")
	}
	// What leads to a Service is as good as what the Service leads to.
	for i, l := range b.m.Links {
		box, _, _ := strings.Cut(l.To, "#")
		if h := health[box]; h != "" && rank(h) > rank(l.Status) && strings.HasPrefix(box, "svc:") {
			b.m.Links[i].Status = h
		}
	}
}

// backend is the box of what an endpoint of a Service is: the workload
// that runs its pod, the pod when nothing does, or the addresses of a
// Service without a selector.
func (b *builder) backend(s *protocol.Service, e protocol.Endpoint) string {
	if e.Pod == "" {
		id := "addr:" + s.Namespace + "/" + s.Name
		if e.IP != "" {
			b.addrs[id] = append(b.addrs[id], e.IP)
		}
		if b.boxes[id] == nil {
			bx := b.add(&Box{ID: id, Column: ColBackend, Kind: "Address", Namespace: s.Namespace})
			var ports []string
			for _, p := range s.Ports {
				ports = append(ports, strconv.Itoa(int(cmp.Or(p.EndpointPort, p.Port))))
			}
			if len(ports) > 0 {
				bx.Facts = append(bx.Facts, fact("ports", strings.Join(ports, ", ")))
			}
			if db := b.serviceDB(s); db != "" {
				bx.Facts = append(bx.Facts, fact("db", db))
			}
		}
		return id
	}
	p := b.pods[s.Namespace+"/"+e.Pod]
	if p == nil || p.Owner == "" {
		id := "pod:" + s.Namespace + "/" + e.Pod
		bx := b.add(&Box{ID: id, Column: ColBackend, Kind: "Pod", Namespace: s.Namespace, Name: e.Pod, Object: p != nil})
		if len(bx.Facts) == 0 {
			if e.Node != "" {
				bx.Facts = append(bx.Facts, fact("nodes", e.Node))
			}
			if !e.Ready {
				bx.Problems = append(bx.Problems, problem(Bad, "podNotReady"))
			}
		}
		return id
	}
	id := "wl:" + s.Namespace + "/" + p.Owner
	if bx := b.boxes[id]; bx != nil {
		return id
	}
	kind, name, _ := strings.Cut(p.Owner, "/")
	bx := &Box{ID: id, Column: ColBackend, Kind: kind, Namespace: s.Namespace, Name: name, Object: true}
	c := b.owned[s.Namespace+"/"+p.Owner]
	if c == nil {
		c = &podCount{}
	}
	ready, total, nodes := c.ready, c.total, slices.Clone(c.nodes)
	sort.Strings(nodes)
	bx.Facts = append(bx.Facts, fact("pods", strconv.Itoa(ready), strconv.Itoa(total)))
	if len(nodes) > 0 {
		bx.Facts = append(bx.Facts, fact("nodes", strings.Join(nodes, ", ")))
	}
	switch {
	case total > 0 && ready == 0:
		bx.Problems = append(bx.Problems, problem(Bad, "noPodReady"))
	case ready < total:
		bx.Problems = append(bx.Problems, problem(Warn, "podsNotReady", strconv.Itoa(ready), strconv.Itoa(total)))
	}
	b.add(bx)
	return id
}

// serviceDB is the database a Service's ports suggest.
func (b *builder) serviceDB(s *protocol.Service) string {
	for _, p := range s.Ports {
		if db := database(p.Name, p.Port, p.EndpointPort); db != "" {
			return db
		}
	}
	return ""
}

// running tells whether a pod is still there to take traffic, not one that
// finished.
func running(p protocol.Pod) bool { return p.Phase != "Succeeded" && p.Phase != "Failed" }
