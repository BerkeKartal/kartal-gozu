// Package protocol holds the wire types shared by the server and the agent.
package protocol

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Snapshot is the periodic summary an agent sends about its cluster. It
// carries names and status only; object contents are fetched on demand.
type Snapshot struct {
	Cluster          string      `json:"cluster"`
	AgentVersion     string      `json:"agentVersion"`
	KubeVersion      string      `json:"kubeVersion"`
	CollectedAt      time.Time   `json:"collectedAt"`
	MetricsAvailable bool        `json:"metricsAvailable"`
	Nodes            []Node      `json:"nodes"`
	Namespaces       []Namespace `json:"namespaces"`
	Workloads        []Workload  `json:"workloads"`
	Pods             []Pod       `json:"pods"`
	Services         []Service   `json:"services"`
	// EndpointsKnown says the Services' Endpoints were read: a Service
	// without any has nothing behind it, rather than an agent too old, or
	// without the RBAC, to tell.
	EndpointsKnown bool      `json:"endpointsKnown,omitempty"`
	Ingresses      []Ingress `json:"ingresses"`
	// Routes are Traefik's IngressRoutes, IngressRouteTCPs and
	// IngressRouteUDPs, when the cluster has them.
	Routes       []Route       `json:"routes,omitempty"`
	ConfigMaps   []ObjectRef   `json:"configMaps"`
	Secrets      []ObjectRef   `json:"secrets,omitempty"`
	VolumeClaims []VolumeClaim `json:"volumeClaims"`
	Jobs         []Job         `json:"jobs"`
	CronJobs     []CronJob     `json:"cronJobs"`
	Events       []Event       `json:"events"`
	// Certificates are those of TLS Secrets, when the agent may read them
	// (KARTAL_TLS_SECRETS).
	Certificates []Certificate `json:"certificates,omitempty"`
	// Errors lists parts that could not be collected (e.g. missing RBAC);
	// the rest of the snapshot is still valid.
	Errors []string `json:"errors,omitempty"`
	// Capabilities lists what this agent was allowed to do beyond reading:
	// CapabilityWrite, CapabilityExec, CapabilityEdit, CapabilityScrape.
	Capabilities []string `json:"capabilities,omitempty"`
}

// PartPanicked is what Errors calls a part whose collection broke down
// before it could say which list it was.
const PartPanicked = "a part of the report"

// Missed tells whether one of these lists, named as Errors names them
// ("pods", "deployments"), could not be read, or not whole: what is not in
// it is not gone, nothing is known of it. The API server fails a list now
// and then, most of all when a cluster is in trouble.
func (s *Snapshot) Missed(lists ...string) bool { return Unread(s.Errors).Any(lists...) }

// MissedIn is Missed for what is in one namespace: an agent that sees some
// namespaces (KARTAL_NAMESPACES) lists each by itself, and one that it may
// not read any more says nothing against the others.
func (s *Snapshot) MissedIn(namespace string, lists ...string) bool {
	return Unread(s.Errors).In(namespace, lists...)
}

// Unread names lists that could not be read, as Errors does: "pods: why",
// and of one namespace alone (ListIn) "pods in shop: why".
type Unread []string

// ListIn names the list of one namespace.
func ListIn(list, namespace string) string { return list + " in " + namespace }

func unread(e string) (list, namespace string) {
	what, _, _ := strings.Cut(e, ":")
	list, namespace, _ = strings.Cut(what, " in ")
	return list, namespace
}

// Any tells whether one of the lists is among them, of whichever namespace.
func (u Unread) Any(lists ...string) bool {
	return slices.ContainsFunc(u, func(e string) bool {
		list, _ := unread(e)
		return list == PartPanicked || slices.Contains(lists, list)
	})
}

// In tells whether one of the lists is among them, for a namespace.
func (u Unread) In(namespace string, lists ...string) bool {
	return slices.ContainsFunc(u, func(e string) bool {
		list, ns := unread(e)
		return list == PartPanicked || (ns == "" || ns == namespace) && slices.Contains(lists, list)
	})
}

// Still names the lists that could not be read before, nor now: nothing was
// ever known of what is in them. It leaves out why, which may be told
// differently every time.
func (u Unread) Still(before Unread) Unread {
	var out Unread
	for _, now := range u {
		list, ns := unread(now)
		for _, then := range before {
			l, n := unread(then)
			switch {
			case l == PartPanicked:
				l, n = list, ns
			case list == PartPanicked, l == list && (ns == "" || ns == n):
			case l == list && n == "":
				n = ns
			default:
				continue
			}
			if n != "" {
				l = ListIn(l, n)
			}
			if !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
	}
	return out
}

const (
	// CapabilityWrite covers restart, scale, pod delete, cordon, CronJob
	// suspend/trigger and rollback.
	CapabilityWrite = "write"
	// CapabilityExec covers running commands in containers.
	CapabilityExec = "exec"
	// CapabilityEdit covers changing objects from their YAML.
	CapabilityEdit = "edit"
	// CapabilityScrape covers reading the metrics that pods expose.
	CapabilityScrape = "scrape"
	// CapabilityCollect covers reading all of a pod's metrics for the
	// server's store (CommandCollect); agents older than it lack it.
	CapabilityCollect = "collect"
	// CapabilityDataSource covers HTTP requests to the data sources the
	// agent allows (KARTAL_DATASOURCE_URLS): Prometheus and Elasticsearch
	// servers that only the cluster reaches.
	CapabilityDataSource = "datasource"
	// CapabilityNetCheck covers trying TCP connections to addresses that
	// people give, from the agent and from short-lived pods on the nodes
	// (KARTAL_NETWORK_CHECKS).
	CapabilityNetCheck = "netcheck"
	// CapabilitySecurity covers security scans (CommandSecurityScan), which
	// read the workloads' setups and the ConfigMaps' contents.
	CapabilitySecurity = "security"
	// CapabilityAppScan covers scanning web apps that admins name
	// (CommandAppScan): HTTP requests from the agent to them, as anyone
	// and as the users whose tokens the admins give.
	CapabilityAppScan = "appscan"
)

// Resources is an amount of CPU (millicores), memory (bytes), pod slots and
// ephemeral storage: the local disk that containers write to (their
// writable layer, logs and emptyDir volumes), in bytes.
type Resources struct {
	CPUMilli    int64 `json:"cpuMilli"`
	MemoryBytes int64 `json:"memoryBytes"`
	Pods        int64 `json:"pods,omitempty"`
	DiskBytes   int64 `json:"diskBytes,omitempty"`
}

// Disk is how full a file system is, as its node's kubelet sees it. Used
// is what is no longer available: on ext4, blocks kept for root count.
type Disk struct {
	UsedBytes     int64 `json:"usedBytes"`
	CapacityBytes int64 `json:"capacityBytes"`
	InodesUsed    int64 `json:"inodesUsed,omitempty"`
	Inodes        int64 `json:"inodes,omitempty"`
}

// Fill is how full the file system is, in percent, by space or by inodes,
// whichever is fuller; -1 when nothing is known.
func (d *Disk) Fill() float64 {
	p := -1.0
	if d == nil {
		return p
	}
	if d.CapacityBytes > 0 {
		p = 100 * float64(d.UsedBytes) / float64(d.CapacityBytes)
	}
	if d.Inodes > 0 {
		p = max(p, 100*float64(d.InodesUsed)/float64(d.Inodes))
	}
	return p
}

type Node struct {
	Name             string     `json:"name"`
	Ready            bool       `json:"ready"`
	Unschedulable    bool       `json:"unschedulable"`
	Roles            []string   `json:"roles"`
	InternalIP       string     `json:"internalIP"`
	KubeletVersion   string     `json:"kubeletVersion"`
	OSImage          string     `json:"osImage"`
	ContainerRuntime string     `json:"containerRuntime"`
	Capacity         Resources  `json:"capacity"`
	Allocatable      Resources  `json:"allocatable"`
	Usage            *Resources `json:"usage,omitempty"`
	// Requests and Limits are summed over the node's running pods: how much
	// of Allocatable has been promised, as the scheduler sees it.
	Requests  *Resources `json:"requests,omitempty"`
	Limits    *Resources `json:"limits,omitempty"`
	Pressure  []string   `json:"pressure,omitempty"`
	Taints    []string   `json:"taints,omitempty"`
	PodCount  int        `json:"podCount"`
	CreatedAt time.Time  `json:"createdAt"`
	// Disk is the node's root file system, where the kubelet keeps pods'
	// logs and writable layers; ImageDisk the container images', when they
	// are on a file system of their own. They need KARTAL_VOLUME_STATS.
	Disk      *Disk `json:"disk,omitempty"`
	ImageDisk *Disk `json:"imageDisk,omitempty"`
	// Labels are the node's labels, by which workloads pick nodes.
	Labels map[string]string `json:"labels,omitempty"`
}

type Namespace struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Workload struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Desired   int32  `json:"desired"`
	Ready     int32  `json:"ready"`
	Updated   int32  `json:"updated"`
	// Outdated are the pods of an earlier version that still run, which a
	// Deployment keeps until the new ones are ready: they count as Ready.
	Outdated  int32     `json:"outdated,omitempty"`
	Images    []string  `json:"images"`
	CreatedAt time.Time `json:"createdAt"`
	// InitImages are its init containers', when it has any.
	InitImages []string `json:"initImages,omitempty"`
	// Usage is the sum over the workload's pods; it needs metrics-server.
	Usage *Resources `json:"usage,omitempty"`
	// Generation counts spec changes; one without a change of images or
	// replicas is a change of the pod template, such as a restart.
	Generation int64 `json:"generation,omitempty"`
	// ObservedGeneration is the generation the controller has acted on; until
	// it reaches Generation, Ready and Updated describe the spec before.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// ManualRollout says new pods wait for someone: to delete the old ones
	// (an OnDelete or partitioned update strategy), or to resume a paused
	// Deployment.
	ManualRollout bool `json:"manualRollout,omitempty"`
	// NodeSelector and NodeAffinity say which nodes the pods may run on:
	// the pod template's node selector, and the node labels its required
	// node affinity names.
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	NodeAffinity []string          `json:"nodeAffinity,omitempty"`
	// Probes are the pod template's containers and the probes each has;
	// nil from an agent too old to tell.
	Probes []ContainerProbes `json:"probes,omitempty"`
	// Traefik is what the arguments of the Traefik the workload runs say;
	// nil for any other workload, or a Traefik set up from a file.
	Traefik *Traefik `json:"traefik,omitempty"`
}

// Traefik is how a Traefik takes traffic in and which routes it serves: its
// entry points, and the namespaces its Kubernetes providers read routes
// from (none named: all of them). A provider it does not run serves none.
type Traefik struct {
	EntryPoints []EntryPoint `json:"entryPoints"`
	// CRD and Ingress say it reads IngressRoutes and Ingresses; when its
	// arguments name neither provider, both are taken to be on.
	CRD               bool     `json:"crd,omitempty"`
	CRDNamespaces     []string `json:"crdNamespaces,omitempty"`
	Ingress           bool     `json:"ingress,omitempty"`
	IngressNamespaces []string `json:"ingressNamespaces,omitempty"`
	// IngressClass is the only class of Ingresses it serves, when it is set.
	IngressClass string `json:"ingressClass,omitempty"`
	// HostNetwork says its pods are on their nodes' network: every entry
	// point is open on those nodes, at its own port.
	HostNetwork bool `json:"hostNetwork,omitempty"`
}

// EntryPoint is where a Traefik listens: a port of its pods, which a
// hostPort may open on their nodes.
type EntryPoint struct {
	Name     string `json:"name"`
	Port     int32  `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	HostPort int32  `json:"hostPort,omitempty"`
	// Default marks the entry points a route that names none listens on;
	// when none is marked, such a route listens on all of them.
	Default bool `json:"default,omitempty"`
}

// ContainerProbes tells which probes a container has: readiness, without
// which it gets traffic before it can answer; liveness, without which it
// is not restarted when it hangs; startup, which holds the others back
// while it starts.
type ContainerProbes struct {
	Container string `json:"container"`
	Readiness bool   `json:"readiness,omitempty"`
	Liveness  bool   `json:"liveness,omitempty"`
	Startup   bool   `json:"startup,omitempty"`
}

// RolledOut reports whether every replica runs the current spec and is
// ready, as the controller has seen that spec, and none runs an earlier one.
func (w Workload) RolledOut() bool {
	return w.ObservedGeneration >= w.Generation && w.Updated >= w.Desired && w.Outdated == 0 && w.Ready >= w.Desired
}

// Degraded reports whether fewer replicas are ready than desired.
func (w Workload) Degraded() bool { return w.Ready < w.Desired }

type Pod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	Reason    string `json:"reason,omitempty"`
	// Terminating says that the pod is being deleted. Its Reason says so
	// too once that takes much longer than it should.
	Terminating bool   `json:"terminating,omitempty"`
	Node        string `json:"node"`
	IP          string `json:"ip"`
	Ready       int    `json:"ready"`
	Total       int    `json:"total"`
	Restarts    int32  `json:"restarts"`
	Owner       string `json:"owner,omitempty"`
	// RunsOnce says that its containers are not started again once they
	// end, as those of a CI job or of most Jobs.
	RunsOnce bool `json:"runsOnce,omitempty"`
	// Containers are those that run as long as the pod does, sidecars
	// (init containers that keep running) too; Total counts them.
	Containers []string   `json:"containers"`
	Usage      *Resources `json:"usage,omitempty"`
	// Requests and Limits are the pod's effective values, as the scheduler
	// counts them: the containers' sum, or the largest init container's.
	Requests  *Resources `json:"requests,omitempty"`
	Limits    *Resources `json:"limits,omitempty"`
	StartedAt time.Time  `json:"startedAt"`
	// DiskBytes is the ephemeral storage the pod uses (writable layers,
	// logs, emptyDir), as its kubelet reports; it needs KARTAL_VOLUME_STATS.
	DiskBytes *int64 `json:"diskBytes,omitempty"`
	// LastTermination is why a container of the pod last stopped, such as
	// OOMKilled, and LastTerminatedAt when; empty when none restarted.
	LastTermination  string     `json:"lastTermination,omitempty"`
	LastTerminatedAt *time.Time `json:"lastTerminatedAt,omitempty"`
	// Unlimited names the resources ("cpu", "memory") that some of the
	// pod's containers have no limit for: the pod as a whole has none then,
	// whatever Limits adds up.
	Unlimited []string `json:"unlimited,omitempty"`
	// Images are the images of its containers, init containers too, and
	// ImageIDs the digests they were pulled by, as the kubelet says: an
	// image registry keeps what runs.
	Images   []string `json:"images,omitempty"`
	ImageIDs []string `json:"imageIDs,omitempty"`
	// Claims are the PersistentVolumeClaims it mounts.
	Claims []string `json:"claims,omitempty"`
}

// Healthy reports whether the pod is running with all containers ready,
// finished successfully or is going away in time.
func (p Pod) Healthy() bool {
	if p.Phase == "Succeeded" {
		return true
	}
	if p.Terminating {
		return p.Reason == ""
	}
	return p.Phase == "Running" && p.Ready == p.Total && p.Reason == ""
}

// Replaced reports whether the pod stopped for good and its controller
// already runs another in its place, like an evicted pod of a Deployment.
// Kubernetes keeps such pods until someone deletes them. They are history,
// not a problem: the workload's own readiness says whether it suffers.
func (p Pod) Replaced() bool {
	kind, _, _ := strings.Cut(p.Owner, "/")
	return p.Phase == "Failed" && replacing[kind]
}

// replacing are the controllers that start a new pod when one fails.
var replacing = map[string]bool{"Deployment": true, "ReplicaSet": true, "StatefulSet": true, "DaemonSet": true}

// Troubled reports whether the pod needs someone's attention: it is not
// healthy, and no controller has taken over from it.
func (p Pod) Troubled() bool { return !p.Healthy() && !p.Replaced() }

type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Port       int32  `json:"port"`
	TargetPort string `json:"targetPort,omitempty"`
	NodePort   int32  `json:"nodePort,omitempty"`
	Protocol   string `json:"protocol"`
	// EndpointPort is the port traffic reaches the pods on, a named
	// TargetPort looked up, as the Service's Endpoints say.
	EndpointPort int32 `json:"endpointPort,omitempty"`
}

type Service struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Type      string            `json:"type"`
	ClusterIP string            `json:"clusterIP"`
	Ports     []ServicePort     `json:"ports"`
	Selector  map[string]string `json:"selector,omitempty"`
	CreatedAt time.Time         `json:"createdAt"`
	// ExternalName is the host an ExternalName Service stands for.
	ExternalName string `json:"externalName,omitempty"`
	// ExternalIPs are where it is reached from outside: the addresses a
	// LoadBalancer was given, and the Service's own external IPs.
	ExternalIPs []string `json:"externalIPs,omitempty"`
	// Endpoints are what the Service sends traffic to, when the snapshot's
	// EndpointsKnown: its pods, or for a Service without a selector the
	// addresses someone listed by hand.
	Endpoints []Endpoint `json:"endpoints,omitempty"`
}

// Endpoint is one address behind a Service: a pod of its namespace, or an
// address that is no pod, such as a database outside the cluster.
type Endpoint struct {
	Pod   string `json:"pod,omitempty"`
	IP    string `json:"ip,omitempty"`
	Node  string `json:"node,omitempty"`
	Ready bool   `json:"ready"`
}

type IngressRule struct {
	Host    string `json:"host"`
	Path    string `json:"path"`
	Backend string `json:"backend"`
	// Default says it is the Ingress's default backend, which takes what
	// no rule does.
	Default bool `json:"default,omitempty"`
}

type Ingress struct {
	Namespace string        `json:"namespace"`
	Name      string        `json:"name"`
	Class     string        `json:"class,omitempty"`
	TLS       bool          `json:"tls"`
	Rules     []IngressRule `json:"rules"`
	CreatedAt time.Time     `json:"createdAt"`
	// TLSHosts and TLSSecrets are the hosts served over TLS and the Secrets
	// that hold their certificates.
	TLSHosts   []string `json:"tlsHosts,omitempty"`
	TLSSecrets []string `json:"tlsSecrets,omitempty"`
	// EntryPoints are the Traefik entry points it is limited to (its
	// traefik.ingress.kubernetes.io/router.entrypoints annotation).
	EntryPoints []string `json:"entryPoints,omitempty"`
}

// Route is a Traefik IngressRoute, IngressRouteTCP or IngressRouteUDP: the
// hosts its rules match, where it listens, and where its certificate comes
// from.
type Route struct {
	// Kind is IngressRoute when empty (an agent older than the others).
	Kind        string   `json:"kind,omitempty"`
	Namespace   string   `json:"namespace"`
	Name        string   `json:"name"`
	Hosts       []string `json:"hosts,omitempty"`
	EntryPoints []string `json:"entryPoints,omitempty"`
	Services    []string `json:"services,omitempty"`
	TLS         bool     `json:"tls"`
	// TLSSecret holds the certificate; CertResolver gets one (from ACME,
	// say); with neither, Traefik serves its default certificate.
	TLSSecret    string `json:"tlsSecret,omitempty"`
	CertResolver string `json:"certResolver,omitempty"`
	// Passthrough says a TCP route hands TLS on to its Services.
	Passthrough bool      `json:"passthrough,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	// Rules are its rules one by one: what each matches, and where it sends
	// what it matches.
	Rules []RouteRule `json:"rules,omitempty"`
}

// RouteRule is one rule of a Traefik route: its match (none for UDP), its
// middlewares and its services.
type RouteRule struct {
	Match       string         `json:"match,omitempty"`
	Middlewares []string       `json:"middlewares,omitempty"`
	Services    []RouteService `json:"services,omitempty"`
}

// RouteService is where a rule sends traffic: a Service (of the route's
// namespace when Namespace is empty) and its port, by number or name; or,
// with a Kind of TraefikService, one of Traefik's own services.
type RouteService struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Port      string `json:"port,omitempty"`
	Kind      string `json:"kind,omitempty"`
}

// Route kinds.
const (
	KindIngressRoute    = "IngressRoute"
	KindIngressRouteTCP = "IngressRouteTCP"
	KindIngressRouteUDP = "IngressRouteUDP"
)

// ObjectRef identifies an object without any of its contents.
type ObjectRef struct {
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

type VolumeClaim struct {
	Namespace    string    `json:"namespace"`
	Name         string    `json:"name"`
	Phase        string    `json:"phase"`
	StorageClass string    `json:"storageClass,omitempty"`
	Capacity     string    `json:"capacity,omitempty"`
	VolumeName   string    `json:"volumeName,omitempty"`
	AccessModes  []string  `json:"accessModes"`
	CreatedAt    time.Time `json:"createdAt"`
	// UsedBytes and CapacityBytes describe the volume's file system as the
	// kubelet sees it, when the agent may ask (KARTAL_VOLUME_STATS). Used
	// is what is no longer available, reserved blocks included.
	UsedBytes     int64 `json:"usedBytes,omitempty"`
	CapacityBytes int64 `json:"capacityBytes,omitempty"`
	InodesUsed    int64 `json:"inodesUsed,omitempty"`
	Inodes        int64 `json:"inodes,omitempty"`
}

// Fill is how full the volume is, in percent, by space or by inodes,
// whichever is fuller; -1 when the agent does not know.
func (v VolumeClaim) Fill() float64 {
	p := -1.0
	if v.CapacityBytes > 0 {
		p = 100 * float64(v.UsedBytes) / float64(v.CapacityBytes)
	}
	if v.Inodes > 0 {
		p = max(p, 100*float64(v.InodesUsed)/float64(v.Inodes))
	}
	return p
}

// Certificate is what the tls.crt of a kubernetes.io/tls Secret says about
// itself: names and dates, which are public. The key is never read.
type Certificate struct {
	Namespace string    `json:"namespace"`
	Secret    string    `json:"secret"`
	Subject   string    `json:"subject,omitempty"`
	DNSNames  []string  `json:"dnsNames,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	// Error says why tls.crt could not be read; the dates are then zero.
	Error string `json:"error,omitempty"`
}

type Job struct {
	Namespace   string     `json:"namespace"`
	Name        string     `json:"name"`
	Owner       string     `json:"owner,omitempty"`
	Completions int32      `json:"completions"`
	Succeeded   int32      `json:"succeeded"`
	Failed      int32      `json:"failed"`
	Active      int32      `json:"active"`
	StartedAt   *time.Time `json:"startedAt,omitempty"`
	CompletedAt *time.Time `json:"completedAt,omitempty"`
	// Condition is how the Job ended: "Complete" or "Failed"; empty while it runs.
	Condition string `json:"condition,omitempty"`
	// Suspended says that it runs no pods until someone resumes it.
	Suspended bool `json:"suspended,omitempty"`
	// Images are those of a Job that has not ended, its init containers'
	// too: one that is suspended, or waits to try again, has no pod that
	// runs them.
	Images []string `json:"images,omitempty"`
}

// HasFailed reports whether the Job gave up (its Failed condition). A Job
// that failed some pods but is still retrying has not.
func (j Job) HasFailed() bool { return j.Condition == "Failed" }

// OfDatabaseBackup reports whether the Job backs a database up for the
// server or tries restoring it (databases.go).
func (j Job) OfDatabaseBackup() bool {
	return strings.HasPrefix(j.Name, BackupJobPrefix) || strings.HasPrefix(j.Name, DrillJobPrefix)
}

type CronJob struct {
	Namespace    string     `json:"namespace"`
	Name         string     `json:"name"`
	Schedule     string     `json:"schedule"`
	Suspended    bool       `json:"suspended"`
	Active       int        `json:"active"`
	LastSchedule *time.Time `json:"lastSchedule,omitempty"`
	LastSuccess  *time.Time `json:"lastSuccess,omitempty"`
	// Images are those its jobs run, which no pod may run between them, and
	// InitImages their init containers'.
	Images     []string `json:"images,omitempty"`
	InitImages []string `json:"initImages,omitempty"`
}

type Event struct {
	Namespace string    `json:"namespace"`
	Object    string    `json:"object"`
	Reason    string    `json:"reason"`
	Message   string    `json:"message"`
	Count     int32     `json:"count"`
	LastSeen  time.Time `json:"lastSeen"`
}

// APIResource is one listable resource type of a cluster, CRDs included.
type APIResource struct {
	Group      string `json:"group"`
	Version    string `json:"version"`
	Resource   string `json:"resource"`
	Kind       string `json:"kind"`
	Namespaced bool   `json:"namespaced"`
}

// ObjectEvent is one event about a single object, of any type.
type ObjectEvent struct {
	Type      string    `json:"type"`
	Reason    string    `json:"reason"`
	Message   string    `json:"message"`
	Count     int32     `json:"count"`
	Source    string    `json:"source,omitempty"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
}

// Revision is one entry of a Deployment's rollout history.
type Revision struct {
	Revision    int64     `json:"revision"`
	ReplicaSet  string    `json:"replicaSet"`
	Images      []string  `json:"images"`
	ChangeCause string    `json:"changeCause,omitempty"`
	Replicas    int32     `json:"replicas"`
	Ready       int32     `json:"ready"`
	CreatedAt   time.Time `json:"createdAt"`
}

// History is a Deployment's rollout history, newest revision first.
type History struct {
	Current   int64      `json:"current"`
	Revisions []Revision `json:"revisions"`
}

// ExecResult is the outcome of a command run in a container.
type ExecResult struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exitCode"`
	Truncated bool   `json:"truncated,omitempty"`
}

// HelmRelease is the latest revision of one Helm release. Its values are
// never read.
type HelmRelease struct {
	Namespace    string    `json:"namespace"`
	Name         string    `json:"name"`
	Revision     int       `json:"revision"`
	Status       string    `json:"status"`
	Chart        string    `json:"chart,omitempty"`
	ChartVersion string    `json:"chartVersion,omitempty"`
	AppVersion   string    `json:"appVersion,omitempty"`
	Description  string    `json:"description,omitempty"`
	Updated      time.Time `json:"updated"`
}

const (
	CommandLogs      = "logs"
	CommandRestart   = "restart"
	CommandScale     = "scale"
	CommandResources = "resources"
	CommandList      = "list"
	CommandGet       = "get"
	// CommandEvents lists the events of one object (Kind, Namespace, Name).
	CommandEvents = "events"
	// CommandDelete deletes a pod, which its controller then replaces.
	CommandDelete = "delete"
	// CommandCordon sets a node's unschedulable flag to Flag.
	CommandCordon = "cordon"
	// CommandSuspend sets a CronJob's suspend flag to Flag.
	CommandSuspend = "suspend"
	// CommandTrigger starts a Job from a CronJob right away.
	CommandTrigger = "trigger"
	// CommandHistory returns a Deployment's rollout History.
	CommandHistory = "history"
	// CommandRollback rolls a Deployment back to Revision.
	CommandRollback = "rollback"
	// CommandExec runs Exec in a container and returns an ExecResult.
	CommandExec = "exec"
	// CommandApply replaces an object with the YAML in Body (DryRun only
	// shows the result) and returns the object as the API server saved it.
	CommandApply = "apply"
	// CommandHelm lists Helm releases.
	CommandHelm = "helm"
	// CommandScrape reads the metrics a pod (Namespace, Name) exposes at
	// Port and Path, in the Prometheus text format, and returns a Scrape.
	CommandScrape = "scrape"
	// CommandSample reads the samples named in Metrics from each of Pods
	// (in Namespace) at Port and Path, and returns []PodSamples.
	CommandSample = "sample"
	// CommandFindMetrics looks for the workloads that expose metrics, in
	// Namespace or everywhere, by asking one running pod of each at its
	// ports, and returns MetricsSources.
	CommandFindMetrics = "find-metrics"
	// CommandHTTP makes an HTTP request to a data source the agent allows,
	// and returns HTTPResponse.
	CommandHTTP = "http"
	// CommandCollect reads every metric of each of Pods (in Namespace) at
	// Port and Path for the server's store, and returns []PodMetrics.
	CommandCollect = "collect"
	// CommandNetCheck tries the TCP connections of the NetCheckRequest in
	// Body and returns NetCheckStarted: the agent's own results at once, and
	// the nodes' later, from CommandNetCheckStatus.
	CommandNetCheck = "net-check"
	// CommandNetCheckStatus returns the NetCheckStatus of the check Name.
	CommandNetCheckStatus = "net-check-status"
	// CommandNetworkPolicies returns the PolicyReport of a pod (Namespace,
	// Name): the NetworkPolicies that decide who may reach its Port.
	CommandNetworkPolicies = "network-policies"
	// CommandSecurityScan looks at how the cluster's workloads are set up
	// for security and returns a SecurityReport.
	CommandSecurityScan = "security-scan"
	// CommandAppScan scans the web app of the command's AppScan and returns
	// an AppScanReport.
	CommandAppScan = "app-scan"
)

// SecurityReport is what a security scan of a cluster found: risky setups
// of workloads, secrets kept in the open (masked), what is exposed, and
// what roles give to whom.
type SecurityReport struct {
	Findings []SecurityFinding `json:"findings"`
	// Looked counts what was looked at: "pods", "workloads", "configMaps",
	// "services", "ingresses", "namespaces", "roleBindings".
	Looked map[string]int `json:"looked"`
	// Skipped are the checks that could not run, and why, such as roles
	// that the agent may not read.
	Skipped []string `json:"skipped,omitempty"`
	// Incomplete says that some of them could not run this time alone, as
	// the API server did not answer: what they would have found may well
	// still be there.
	Incomplete bool `json:"incomplete,omitempty"`
	// Truncated says more was found than a report holds: the least severe
	// findings were left out.
	Truncated bool `json:"truncated,omitempty"`
	// Millis is how long the scan took.
	Millis int64 `json:"millis"`
}

// SecurityFinding is one thing a security scan found.
type SecurityFinding struct {
	// Check says what was found, such as "privileged" or "secret-in-env",
	// and Severity how bad it is: CRITICAL, HIGH, MEDIUM or LOW.
	Check    string `json:"check"`
	Severity string `json:"severity"`
	// Title says it in a few words; for a secret, what kind it is.
	Title     string `json:"title"`
	Namespace string `json:"namespace,omitempty"`
	// Object is where it was found, as Kind/name: the workload a pod
	// belongs to (Deployment/web), a ConfigMap, a Service, a binding.
	Object    string `json:"object"`
	Container string `json:"container,omitempty"`
	// Detail tells what exactly, such as the path of a node's directory.
	Detail string `json:"detail,omitempty"`
	// Key is the name a secret was set to (an environment variable, a key
	// of a ConfigMap); Masked shows its start and length, and Fingerprint
	// tells one value from another without showing it. Line and Excerpt
	// (masked) say where it is in a ConfigMap's file.
	Key         string `json:"key,omitempty"`
	Masked      string `json:"masked,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Line        int    `json:"line,omitempty"`
	Excerpt     string `json:"excerpt,omitempty"`
	// System says it is in a namespace of the cluster's own components
	// (kube-system and the like), which often need what apps should not
	// have; Windows that the pod runs on Windows.
	System  bool `json:"system,omitempty"`
	Windows bool `json:"windows,omitempty"`
}

// Limits of one network check.
const (
	MaxNetCheckTargets = 32
	MaxNetCheckNodes   = 64
)

// NetCheckRequest asks to try TCP connections to Targets ("host:port")
// from the agent's pod (Agent) and from a pod on each of Nodes.
type NetCheckRequest struct {
	Targets []string `json:"targets"`
	Agent   bool     `json:"agent,omitempty"`
	Nodes   []string `json:"nodes,omitempty"`
}

// Reach is how one connection attempt went. Result is "ok", or why it
// failed: "timeout" (nothing answered; often a firewall dropping it),
// "refused" (the host answered, nothing listens on the port), "dns" (the
// name was not found), "unreachable" (no route) or "error".
type Reach struct {
	Target string `json:"target"`
	Result string `json:"result"`
	// Address is the IP address tried; Millis how long the attempt took.
	Address string `json:"address,omitempty"`
	Millis  int64  `json:"millis"`
	Error   string `json:"error,omitempty"`
}

// NetCheckStarted is the answer to CommandNetCheck: the agent's own results,
// and the check whose nodes' results CommandNetCheckStatus brings.
type NetCheckStarted struct {
	// Targets are the ones tried, in their usual spelling and without
	// repeats, in the order of the results.
	Targets []string `json:"targets"`
	ID      string   `json:"id,omitempty"`
	Agent   []Reach  `json:"agent,omitempty"`
	Nodes   []string `json:"nodes,omitempty"`
	// Errors are the nodes on which the check could not be started.
	Errors map[string]string `json:"errors,omitempty"`
}

// NetCheckStatus is where a network check's pods are.
type NetCheckStatus struct {
	Nodes []NodeReach `json:"nodes"`
	// Done says every pod finished; they are then removed.
	Done bool `json:"done"`
}

// NodeReach is one node's part of a network check. State is "waiting",
// "done" or "failed"; Detail says what it waits for, or why it failed.
type NodeReach struct {
	Node    string  `json:"node"`
	State   string  `json:"state"`
	Detail  string  `json:"detail,omitempty"`
	Results []Reach `json:"results,omitempty"`
}

// PolicyReport tells whether the NetworkPolicies of a pod's namespace let
// connections reach its Port from outside the pods: from the API server's
// proxy, the nodes or other networks.
type PolicyReport struct {
	Pod  string `json:"pod"`
	Port string `json:"port"`
	// Verdict is "none" (no policy limits who reaches the pod), "open" (a
	// policy admits every source on the port), "maybe" (only address ranges
	// admit it), or "blocked" (only pods may reach it).
	Verdict  string        `json:"verdict"`
	Policies []PolicyMatch `json:"policies"`
	// Suggestion is a NetworkPolicy that would admit every source on the
	// port, to apply if that is wanted.
	Suggestion string `json:"suggestion,omitempty"`
}

// PolicyMatch is one NetworkPolicy that selects the pod for incoming
// connections, with its rules written out.
type PolicyMatch struct {
	Name  string   `json:"name"`
	Rules []string `json:"rules"`
	// Admits is what the policy lets reach the port: "all", "ranges",
	// "pods" or "nothing".
	Admits string `json:"admits"`
}

// HTTPRequest is a request to a data source, made by an agent.
type HTTPRequest struct {
	Method string            `json:"method"` // GET or POST
	URL    string            `json:"url"`
	Header map[string]string `json:"header,omitempty"`
	Body   []byte            `json:"body,omitempty"`
	// Insecure skips verifying the server's certificate.
	Insecure bool `json:"insecure,omitempty"`
}

// HTTPResponse is what a data source answered.
type HTTPResponse struct {
	Status      int    `json:"status"`
	ContentType string `json:"contentType,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

// PodMetrics is a pod's metrics in the text format (help texts dropped),
// or why they could not be read.
type PodMetrics struct {
	Pod  string `json:"pod"`
	Text string `json:"text,omitempty"`
	// Truncated says the pod exposed more samples than one round takes.
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
	// Alone says the pod's metrics did not fit next to the others' in one
	// answer: ask for the pod by itself.
	Alone bool `json:"alone,omitempty"`
}

// MetricsSources are the workloads found to expose metrics.
type MetricsSources struct {
	Sources []MetricsSource `json:"sources"`
	// Tried is how many workloads had a port to ask; Unfinished says that
	// time ran out before every one was asked.
	Tried      int  `json:"tried"`
	Unfinished bool `json:"unfinished,omitempty"`
}

// MetricsSource is a workload whose pod answered with metrics: where, and
// how many metrics it exposes. What they say is not part of it.
type MetricsSource struct {
	Namespace string `json:"namespace"`
	// Workload is the pod's controller, such as Deployment/web, or
	// Pod/<name> for a pod of its own.
	Workload string `json:"workload"`
	Pod      string `json:"pod"`
	Port     string `json:"port"`
	Path     string `json:"path"`
	Metrics  int    `json:"metrics"`
}

// Scrape is what a pod exposes: its metrics, by name.
type Scrape struct {
	Families []MetricFamily `json:"families"`
	// Truncated says that more samples were exposed than are returned.
	Truncated bool `json:"truncated,omitempty"`
}

// MetricFamily is one metric with its samples. A histogram's samples are
// named <name>_bucket, <name>_sum and <name>_count.
type MetricFamily struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"` // counter, gauge, histogram, summary or untyped
	Help    string   `json:"help,omitempty"`
	Samples []Sample `json:"samples"`
}

// Sample is one value of a metric, for one set of labels.
type Sample struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  Number            `json:"value"`
}

// PodSamples are the samples read from one pod, or why it could not be read.
type PodSamples struct {
	Pod     string   `json:"pod"`
	Samples []Sample `json:"samples,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// Number is a sample's value. JSON has no NaN or infinity, which samples
// can be (a summary with no observations), so those travel as the strings
// "NaN", "+Inf" and "-Inf".
type Number float64

func (n Number) MarshalJSON() ([]byte, error) {
	f := float64(n)
	switch {
	case math.IsNaN(f):
		return []byte(`"NaN"`), nil
	case math.IsInf(f, 1):
		return []byte(`"+Inf"`), nil
	case math.IsInf(f, -1):
		return []byte(`"-Inf"`), nil
	}
	return strconv.AppendFloat(nil, f, 'g', -1, 64), nil
}

func (n *Number) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("invalid sample value %s", b)
	}
	*n = Number(f)
	return nil
}

// AgentHeader is, in an agent's asking for commands, what it calls itself
// since it started: the server gives up what an earlier one had taken.
const AgentHeader = "Kartal-Agent"

// Command is an action the server asks an agent to perform.
type Command struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Namespace string `json:"namespace,omitempty"`
	// Group, Version and Resource address any resource type for list/get;
	// Group is empty for the core API.
	Group     string `json:"group,omitempty"`
	Version   string `json:"version,omitempty"`
	Resource  string `json:"resource,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`
	Container string `json:"container,omitempty"`
	TailLines int    `json:"tailLines,omitempty"`
	// Previous asks for the logs of the container's previous instance.
	Previous bool   `json:"previous,omitempty"`
	Replicas *int32 `json:"replicas,omitempty"`
	// Flag is the new value for cordon and suspend.
	Flag     *bool    `json:"flag,omitempty"`
	Revision int64    `json:"revision,omitempty"`
	Exec     []string `json:"exec,omitempty"`
	Body     string   `json:"body,omitempty"`
	DryRun   bool     `json:"dryRun,omitempty"`
	// Port (a number) and Path are where pods expose their metrics; Pods
	// and Metrics say which to read for CommandSample.
	Port    string   `json:"port,omitempty"`
	Path    string   `json:"path,omitempty"`
	Pods    []string `json:"pods,omitempty"`
	Metrics []string `json:"metrics,omitempty"`
	// HTTP is the request of CommandHTTP.
	HTTP *HTTPRequest `json:"http,omitempty"`
	// AppScan is what CommandAppScan scans.
	AppScan *AppScanRequest `json:"appScan,omitempty"`
	// Database is what CommandDatabase does, and Backup what CommandBackup.
	Database *DatabaseRequest `json:"database,omitempty"`
	Backup   *BackupRequest   `json:"backup,omitempty"`
	// Bucket is what CommandBucket does.
	Bucket *BucketRequest `json:"bucket,omitempty"`
}

// AppScanRequest is a web app to scan, and how. The app is at URL (Kind
// "url"), or is the Service or the Pod Name in Namespace (Kind "service" or
// "pod") on Port, over HTTPS when HTTPS is set.
type AppScanRequest struct {
	Kind      string `json:"kind"`
	URL       string `json:"url,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	Port      int    `json:"port,omitempty"`
	HTTPS     bool   `json:"https,omitempty"`
	// Paths are where to start besides the app's root, such as /api/ or
	// an OpenAPI description; Exclude are paths never asked for, with what
	// they start.
	Paths   []string `json:"paths,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// Identities are the users to ask as, by their tokens: what each sees
	// is compared with what anyone sees.
	Identities []AppIdentity `json:"identities,omitempty"`
	// Active adds the checks that send made-up input (a harmless marker, a
	// quote, an address of the reserved .invalid domain) and changed
	// tokens: only for apps whose owners agreed to it.
	Active bool `json:"active,omitempty"`
	// MaxRequests and PerSecond bound the requests (defaults when 0).
	MaxRequests int `json:"maxRequests,omitempty"`
	PerSecond   int `json:"perSecond,omitempty"`
}

// AppIdentity is a user an app scan asks as: each of its requests carries
// Header set to Value ("Authorization: Bearer ..."). Value is a secret: no
// report holds it, and it is not logged.
type AppIdentity struct {
	Name   string `json:"name"`
	Header string `json:"header"`
	Value  string `json:"value"`
}

// AppScanReport is what an app scan found.
type AppScanReport struct {
	// Target is the address scanned: its root.
	Target   string       `json:"target"`
	Findings []AppFinding `json:"findings"`
	// Requests counts those made; Pages the addresses looked at.
	Requests int `json:"requests"`
	Pages    int `json:"pages"`
	// Skipped says what could not be done, and why: the requests ran out,
	// the app did not accept an identity's token.
	Skipped   []string `json:"skipped,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	Millis    int64    `json:"millis"`
}

// AppFinding is one thing an app scan found.
type AppFinding struct {
	// Check says what was found ("app-git"), and Severity how bad it is:
	// CRITICAL, HIGH, MEDIUM or LOW.
	Check    string `json:"check"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	// Path is where: the address's path, and its query when that matters;
	// empty for all of the app, as for its certificate.
	Path string `json:"path,omitempty"`
	// Identity names the user it was found as; empty for anyone.
	Identity string `json:"identity,omitempty"`
	// Detail tells what exactly: the header, how the answers differed.
	Detail string `json:"detail,omitempty"`
	// For a secret in an answer, as in SecurityFinding: the name it was set
	// to, its start and length, its fingerprint, and the line, masked.
	Key         string `json:"key,omitempty"`
	Masked      string `json:"masked,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Line        int    `json:"line,omitempty"`
	Excerpt     string `json:"excerpt,omitempty"`
	// Count is how many addresses showed it, when more than one.
	Count int `json:"count,omitempty"`
}

type Result struct {
	CommandID string `json:"commandId"`
	OK        bool   `json:"ok"`
	Output    string `json:"output,omitempty"`
	Error     string `json:"error,omitempty"`
}

var metricsPath = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*/?$`)

// CheckEndpoint accepts where pods expose metrics: a port number and a
// plain path. Both become part of the URL that the API server proxies to
// the pod; it does not look up ports by name.
func CheckEndpoint(port, path string) error {
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("invalid port %q: it must be a port number", port)
	}
	if path == "" || len(path) > 200 || !metricsPath.MatchString(path) {
		return fmt.Errorf("invalid path %q: it must look like /metrics", path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("invalid path %q", path)
		}
	}
	return nil
}
