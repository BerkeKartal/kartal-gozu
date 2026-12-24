// Package found tells which PostgreSQL servers and S3 services run in a
// cluster, by what its snapshot says of the pods and the Services. So they
// are seen without anyone adding them, and without a password: nothing is
// asked of them.
package found

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Workload is a database server or an S3 service that runs in a cluster:
// the pods of one workload, and the Service they are reached by.
type Workload struct {
	Namespace string `json:"namespace"`
	// Name is the workload's, and Owner says its kind too: Kind/name.
	Name  string `json:"name"`
	Owner string `json:"owner,omitempty"`
	// Product is what it is, such as PostgreSQL or MinIO, and Image what
	// says so.
	Product string `json:"product"`
	Image   string `json:"image"`
	Service string `json:"service"`
	Port    int32  `json:"port"`
	// Endpoint is an S3 service's address in the cluster.
	Endpoint string `json:"endpoint,omitempty"`
	// Pods counts its pods, and Ready those that are; Reason is what is
	// wrong with one that is not.
	Pods   int      `json:"pods"`
	Ready  int      `json:"ready"`
	Reason string   `json:"reason,omitempty"`
	Nodes  []string `json:"nodes,omitempty"`
	// Usage and Limits are of its pods together; Limits has only what each
	// of them is limited to.
	Usage     *protocol.Resources `json:"usage,omitempty"`
	Limits    *protocol.Resources `json:"limits,omitempty"`
	Volumes   []Volume            `json:"volumes,omitempty"`
	StartedAt time.Time           `json:"startedAt"`

	// services are all that lead to it, the one above among them.
	services []string
}

// Volume is a claim that the pods write to. What is used and what there is
// of it, of space and of inodes, is 0 when the agent does not know.
type Volume struct {
	Name          string `json:"name"`
	Capacity      string `json:"capacity,omitempty"`
	UsedBytes     int64  `json:"usedBytes,omitempty"`
	CapacityBytes int64  `json:"capacityBytes,omitempty"`
	InodesUsed    int64  `json:"inodesUsed,omitempty"`
	Inodes        int64  `json:"inodes,omitempty"`
}

// ServedBy tells whether a Service of the workload's namespace leads to it.
func (w Workload) ServedBy(service string) bool { return slices.Contains(w.services, service) }

// product is a kind of server: how its images and its port are told.
type product struct {
	name string
	// image matches the last part of an image's name, without the tag.
	// Others may have it for their own use, such as an init container that
	// waits for the database: only a Service to its port tells for sure.
	image *regexp.Regexp
	// pod, when there is one, has to match the workload's name too.
	pod *regexp.Regexp
	// port is where it usually listens; portName matches the name that a
	// Service gives to it elsewhere.
	port     int32
	portName *regexp.Regexp
}

var (
	// Tools whose names have a server's in them.
	notServer = regexp.MustCompile(`exporter|operator|bouncer|pool|proxy|backup|client|admin|postgrest|barman|migrat`)

	databases = []product{{
		name:     "PostgreSQL",
		image:    regexp.MustCompile(`postgres|postgis|timescaledb|pgvector|^spilo(-\d+)?$|^citus$|^paradedb$|^pg-?\d+$|^pgautoupgrade$`),
		port:     5432,
		portName: regexp.MustCompile(`^(tcp-)?(postgres|postgresql|pgsql|pg)$`),
	}}

	s3Port = regexp.MustCompile(`^((tcp|http|https)-)?(s3|s3-api|minio|minio-api)$`)

	stores = []product{
		{name: "MinIO", image: regexp.MustCompile(`^minio$|^minio-server$`), port: 9000, portName: s3Port},
		// One image is all of SeaweedFS's parts: the one that speaks S3 is
		// told by its port.
		{name: "SeaweedFS", image: regexp.MustCompile(`^seaweedfs$`), port: 8333, portName: s3Port},
		{name: "Garage", image: regexp.MustCompile(`^garage$`), port: 3900, portName: s3Port},
		{name: "RustFS", image: regexp.MustCompile(`^rustfs$`), port: 9000, portName: s3Port},
		{name: "VersityGW", image: regexp.MustCompile(`^versitygw$`), port: 7070, portName: s3Port},
		{name: "Ceph RGW", image: regexp.MustCompile(`^ceph$`), pod: regexp.MustCompile(`(^|-)rgw(-|$)`), port: 8080,
			portName: regexp.MustCompile(`^https?$|^rgw$`)},
	}
)

// Databases are the PostgreSQL servers of a snapshot.
func Databases(snap *protocol.Snapshot) []Workload { return find(snap, databases) }

// Stores are the S3 services of a snapshot.
func Stores(snap *protocol.Snapshot) []Workload {
	out := find(snap, stores)
	for i, w := range out {
		out[i].Endpoint = endpoint(snap, w)
	}
	return out
}

// imageName is the last part of an image's name, without tag and digest.
func imageName(image string) string {
	image, _, _ = strings.Cut(image, "@")
	name := path.Base(image)
	name, _, _ = strings.Cut(name, ":")
	return strings.ToLower(name)
}

func (p product) of(images []string) string {
	for _, image := range images {
		if name := imageName(image); p.image.MatchString(name) && !notServer.MatchString(name) {
			return image
		}
	}
	return ""
}

// leads tells whether a port of a Service is the product's.
func (p product) leads(port protocol.ServicePort) bool {
	if port.Protocol == "UDP" {
		return false
	}
	at := port.EndpointPort
	if at == 0 {
		if n, err := strconv.ParseInt(port.TargetPort, 10, 32); err == nil {
			at = int32(n)
		} else if at = port.Port; port.TargetPort != "" && p.portName.MatchString(port.TargetPort) {
			at = p.port
		}
	}
	return at == p.port || p.portName.MatchString(strings.ToLower(port.Name))
}

type group struct {
	owner string
	pods  []protocol.Pod
}

func find(snap *protocol.Snapshot, products []product) []Workload {
	if snap == nil {
		return nil
	}
	groups := map[string]*group{}
	var order []string
	// Thousands of pods run a few images.
	known := map[string]bool{}
	server := func(image string) bool {
		is, ok := known[image]
		if !ok {
			is = slices.ContainsFunc(products, func(x product) bool { return x.of([]string{image}) != "" })
			known[image] = is
		}
		return is
	}
	for _, p := range snap.Pods {
		// What a Job runs with such an image is a dump, a restore or a
		// migration, and a pod that ended serves no one: another took its
		// place.
		if strings.HasPrefix(p.Owner, "Job/") || p.Phase == "Succeeded" || p.Phase == "Failed" {
			continue
		}
		if !slices.ContainsFunc(p.Images, server) {
			continue
		}
		key := p.Namespace + "/" + cmp.Or(p.Owner, "Pod/"+p.Name)
		g := groups[key]
		if g == nil {
			g = &group{owner: p.Owner}
			groups[key] = g
			order = append(order, key)
		}
		g.pods = append(g.pods, p)
	}
	services := map[string][]protocol.Service{}
	for _, s := range snap.Services {
		services[s.Namespace] = append(services[s.Namespace], s)
	}
	claims := map[string]protocol.VolumeClaim{}
	for _, c := range snap.VolumeClaims {
		claims[c.Namespace+"/"+c.Name] = c
	}
	var out []Workload
	for _, key := range order {
		g := groups[key]
		// While one takes the place of another, the one that goes is no part
		// of how the server is.
		if stay := slices.DeleteFunc(slices.Clone(g.pods), func(p protocol.Pod) bool { return p.Terminating }); len(stay) > 0 {
			g.pods = stay
		}
		for _, p := range products {
			if w, ok := g.is(p, services[g.pods[0].Namespace], claims); ok {
				out = append(out, w)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b Workload) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Owner, b.Owner))
	})
	return out
}

// is tells whether the pods of a workload are a server of a product that a
// Service leads to.
func (g *group) is(p product, services []protocol.Service, claims map[string]protocol.VolumeClaim) (Workload, bool) {
	first := g.pods[0]
	_, name, _ := strings.Cut(g.owner, "/")
	w := Workload{Namespace: first.Namespace, Owner: g.owner, Name: cmp.Or(name, first.Name), Product: p.name, Pods: len(g.pods)}
	if p.pod != nil && !p.pod.MatchString(w.Name) {
		return w, false
	}
	for _, pod := range g.pods {
		if w.Image = p.of(pod.Images); w.Image != "" {
			break
		}
	}
	if w.Image == "" {
		return w, false
	}
	type way struct {
		protocol.Service
		port protocol.ServicePort
	}
	var ways []way
	add := func(s protocol.Service) {
		if i := slices.IndexFunc(s.Ports, p.leads); i >= 0 {
			// The port that is the product's own comes before one that only
			// has such a name.
			if j := slices.IndexFunc(s.Ports, func(x protocol.ServicePort) bool { return x.EndpointPort == p.port && p.leads(x) }); j >= 0 {
				i = j
			}
			ways = append(ways, way{s, s.Ports[i]})
		}
	}
	for _, s := range services {
		if g.behind(s) {
			add(s)
		}
	}
	if len(ways) == 0 {
		// None of its pods has an address, as when no node takes it: that is
		// when it matters to see it. A Service that leads nowhere, and is
		// named as the workload, is taken for its own.
		for _, s := range services {
			if len(s.Endpoints) == 0 && s.Type != "ExternalName" && akin(s.Name, w.Name) {
				add(s)
			}
		}
	}
	if len(ways) == 0 {
		return w, false
	}
	slices.SortStableFunc(ways, func(a, b way) int {
		return cmp.Or(cmp.Compare(rank(a.Service), rank(b.Service)), cmp.Compare(len(a.Name), len(b.Name)), cmp.Compare(a.Name, b.Name))
	})
	w.Service, w.Port = ways[0].Name, ways[0].port.Port
	for _, x := range ways {
		w.services = append(w.services, x.Name)
	}
	g.sum(&w, claims)
	return w, true
}

// behind tells whether a Service leads to the workload's pods.
func (g *group) behind(s protocol.Service) bool {
	for _, e := range s.Endpoints {
		if slices.ContainsFunc(g.pods, func(p protocol.Pod) bool {
			return e.Pod != "" && e.Pod == p.Name || e.Pod == "" && e.IP != "" && e.IP == p.IP
		}) {
			return true
		}
	}
	return false
}

// akin tells whether two names are the same, or one goes on where the other
// ends, as orders and orders-db do.
func akin(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"-") || strings.HasPrefix(b, a+"-")
}

var (
	writes = regexp.MustCompile(`-(rw|primary|master)$`)
	reads  = regexp.MustCompile(`-(ro|r|repl|replicas?|read|readonly|secondary|standby)$`)
)

// rank puts the Service that people use first: the one that leads to where
// is written, not to replicas, nor to each pod by its name.
func rank(s protocol.Service) int {
	switch {
	case s.ClusterIP == "None":
		return 3
	case reads.MatchString(s.Name):
		return 2
	case writes.MatchString(s.Name):
		return 0
	}
	return 1
}

// sum adds up what the pods use.
func (g *group) sum(w *Workload, claims map[string]protocol.VolumeClaim) {
	limits := protocol.Resources{}
	noCPU, noMemory := false, false
	for _, p := range g.pods {
		if p.Phase == "Running" && p.Ready == p.Total && !p.Terminating {
			w.Ready++
		} else if w.Reason == "" {
			// One that runs and is not ready yet has nothing more to say.
			if w.Reason = p.Reason; w.Reason == "" && p.Phase != "Running" {
				w.Reason = p.Phase
			}
		}
		if p.Node != "" && !slices.Contains(w.Nodes, p.Node) {
			w.Nodes = append(w.Nodes, p.Node)
		}
		if w.StartedAt.IsZero() || p.StartedAt.Before(w.StartedAt) && !p.StartedAt.IsZero() {
			w.StartedAt = p.StartedAt
		}
		if u := p.Usage; u != nil {
			if w.Usage == nil {
				w.Usage = &protocol.Resources{}
			}
			w.Usage.CPUMilli += u.CPUMilli
			w.Usage.MemoryBytes += u.MemoryBytes
		}
		l := p.Limits
		if l == nil {
			l = &protocol.Resources{}
		}
		noCPU = noCPU || l.CPUMilli == 0 || slices.Contains(p.Unlimited, "cpu")
		noMemory = noMemory || l.MemoryBytes == 0 || slices.Contains(p.Unlimited, "memory")
		limits.CPUMilli += l.CPUMilli
		limits.MemoryBytes += l.MemoryBytes
		for _, name := range p.Claims {
			if slices.ContainsFunc(w.Volumes, func(v Volume) bool { return v.Name == name }) {
				continue
			}
			c := claims[p.Namespace+"/"+name]
			w.Volumes = append(w.Volumes, Volume{Name: name, Capacity: c.Capacity, UsedBytes: c.UsedBytes, CapacityBytes: c.CapacityBytes,
				InodesUsed: c.InodesUsed, Inodes: c.Inodes})
		}
	}
	if noCPU {
		limits.CPUMilli = 0
	}
	if noMemory {
		limits.MemoryBytes = 0
	}
	if limits.CPUMilli > 0 || limits.MemoryBytes > 0 {
		w.Limits = &limits
	}
	slices.Sort(w.Nodes)
	slices.SortFunc(w.Volumes, func(a, b Volume) int { return cmp.Compare(a.Name, b.Name) })
}

// endpoint is where pods of the cluster reach an S3 service.
func endpoint(snap *protocol.Snapshot, w Workload) string {
	scheme := "http"
	for _, s := range snap.Services {
		if s.Namespace != w.Namespace || s.Name != w.Service {
			continue
		}
		for _, p := range s.Ports {
			if p.Port == w.Port && (p.Port == 443 || p.EndpointPort == 443 || strings.HasPrefix(strings.ToLower(p.Name), "https")) {
				scheme = "https"
			}
		}
	}
	out := scheme + "://" + w.Service + "." + w.Namespace + ".svc"
	if w.Port != map[string]int32{"http": 80, "https": 443}[scheme] {
		out += ":" + strconv.Itoa(int(w.Port))
	}
	return out
}

// At tells whether the host of an address, with or without its port, is a
// Service of the workload, by one of the names the cluster's DNS has.
func (w Workload) At(host string) bool {
	host = strings.ToLower(host)
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	return len(parts) >= 2 && w.ServedBy(parts[0]) && parts[1] == w.Namespace && (len(parts) == 2 || parts[2] == "svc")
}
