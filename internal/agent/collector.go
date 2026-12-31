package agent

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Collector builds a Snapshot from the Kubernetes API.
type Collector struct {
	Kube *kube.Client
	// Namespaces limits collection; empty means the whole cluster.
	Namespaces []string
	// IncludeSecrets adds Secret names (never their values) to the snapshot.
	IncludeSecrets bool
	// VolumeStats asks the kubelets how full the volumes and the nodes' disks
	// are, and how much disk the pods use, through the API server's node
	// proxy (rbac-volumes.yaml).
	VolumeStats bool
	// TLSSecrets reads when the certificates of TLS Secrets expire
	// (rbac-certificates.yaml); their keys are never read.
	TLSSecrets bool
	MaxEvents  int
	Version    string
	Now        func() time.Time

	volumes slowPart[kubeletStats]
	certs   slowPart[[]protocol.Certificate]
	used    usageKeeper
}

// collectConcurrency bounds parallel API calls; they share one HTTP/2
// connection, so this mostly limits load on the API server.
const collectConcurrency = 6

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// scopes returns the path fragments to query: one per watched namespace, or
// a single cluster-wide scope.
func (c *Collector) scopes() []string {
	if len(c.Namespaces) == 0 {
		return []string{""}
	}
	out := make([]string, len(c.Namespaces))
	for i, ns := range c.Namespaces {
		out[i] = "/namespaces/" + kube.Seg(ns)
	}
	return out
}

// each lists one resource in every scope and converts the items.
func each[K, P any](ctx context.Context, c *Collector, fail func(string, error), what, prefix, resource string, query url.Values, conv func(K) P) []P {
	var out []P
	for i, scope := range c.scopes() {
		items, err := kube.ListAll[K](ctx, c.Kube, prefix+scope+"/"+resource, query)
		if err != nil {
			list := what
			if len(c.Namespaces) > 0 {
				list = protocol.ListIn(what, c.Namespaces[i])
			}
			fail(list, err)
			continue
		}
		for _, it := range items {
			out = append(out, conv(it))
		}
	}
	return out
}

func (c *Collector) Collect(ctx context.Context) *protocol.Snapshot {
	snap := &protocol.Snapshot{AgentVersion: c.Version, CollectedAt: c.now().UTC()}
	var (
		mu                                    sync.Mutex
		deployments, statefulsets, daemonsets []protocol.Workload
		nodeUsage, podUsage                   map[string]protocol.Resources
		endpoints                             map[string][]kube.EndpointSlice
	)
	fail := func(what string, err error) {
		mu.Lock()
		defer mu.Unlock()
		snap.Errors = append(snap.Errors, what+": "+err.Error())
	}
	warnings := url.Values{"fieldSelector": {"type=Warning"}}

	// Every task writes only its own variables, so they can run in parallel.
	tasks := []func(){
		func() {
			if v, err := c.Kube.ServerVersion(ctx); err != nil {
				fail("version", err)
			} else {
				snap.KubeVersion = v
			}
		},
		func() {
			ns, err := c.namespaces(ctx)
			if err != nil {
				fail("namespaces", err)
			}
			snap.Namespaces = ns
		},
		func() {
			if items, err := kube.ListAll[kube.Node](ctx, c.Kube, "/api/v1/nodes", nil); err != nil {
				fail("nodes", err)
			} else {
				for _, n := range items {
					snap.Nodes = append(snap.Nodes, toNode(n))
				}
			}
		},
		func() {
			deployments = each(ctx, c, fail, "deployments", "/apis/apps/v1", "deployments", nil,
				func(r kube.Replicated) protocol.Workload { return replicatedWorkload("Deployment", r) })
		},
		func() {
			statefulsets = each(ctx, c, fail, "statefulsets", "/apis/apps/v1", "statefulsets", nil,
				func(r kube.Replicated) protocol.Workload { return replicatedWorkload("StatefulSet", r) })
		},
		func() {
			daemonsets = each(ctx, c, fail, "daemonsets", "/apis/apps/v1", "daemonsets", nil, daemonSetWorkload)
		},
		func() { snap.Pods = each(ctx, c, fail, "pods", "/api/v1", "pods", nil, toPod) },
		func() { snap.Services = each(ctx, c, fail, "services", "/api/v1", "services", nil, toService) },
		func() { endpoints = c.endpointSlices(ctx, fail) },
		func() {
			snap.Ingresses = each(ctx, c, fail, "ingresses", "/apis/networking.k8s.io/v1", "ingresses", nil, toIngress)
		},
		func() { snap.Routes = c.routes(ctx, fail) },
		func() { snap.ConfigMaps = c.metaRefs(ctx, fail, "configmaps") },
		func() {
			if c.IncludeSecrets {
				snap.Secrets = c.metaRefs(ctx, fail, "secrets")
			}
		},
		func() {
			snap.VolumeClaims = each(ctx, c, fail, "persistentvolumeclaims", "/api/v1", "persistentvolumeclaims", nil, toVolumeClaim)
		},
		func() { snap.Jobs = each(ctx, c, fail, "jobs", "/apis/batch/v1", "jobs", nil, toJob) },
		func() { snap.CronJobs = each(ctx, c, fail, "cronjobs", "/apis/batch/v1", "cronjobs", nil, toCronJob) },
		func() { snap.Events = each(ctx, c, fail, "events", "/api/v1", "events", warnings, toEvent) },
		func() { nodeUsage = c.nodeMetrics(ctx, fail) },
		func() { podUsage = c.podMetrics(ctx, fail) },
		func() {
			if !c.TLSSecrets {
				return
			}
			certs, err := c.certs.get(c.now(), certificateEvery, func() ([]protocol.Certificate, bool, error) { return c.certificates(ctx) })
			if err != nil {
				fail("certificates", err)
			}
			snap.Certificates = certs
		},
	}

	sem := make(chan struct{}, collectConcurrency)
	var wg sync.WaitGroup
	for _, task := range tasks {
		wg.Add(1)
		sem <- struct{}{}
		go func(task func()) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := guard.Do(nil, protocol.PartPanicked, task); err != nil {
				fail(protocol.PartPanicked, err)
			}
		}(task)
	}
	wg.Wait()

	snap.Workloads = append(append(deployments, statefulsets...), daemonsets...)
	snap.MetricsAvailable = nodeUsage != nil || podUsage != nil
	if endpoints != nil {
		snap.EndpointsKnown = true
		addEndpoints(snap.Services, endpoints)
	}
	if c.VolumeStats {
		c.addVolumeStats(ctx, snap)
	}
	podUsage = c.used.fill(c.now(), snap, nodeUsage, podUsage)
	podsPerNode := map[string]int{}
	nodeRequests := map[string]*protocol.Resources{}
	nodeLimits := map[string]*protocol.Resources{}
	workloadUsage := map[string]*protocol.Resources{}
	for i := range snap.Pods {
		p := &snap.Pods[i]
		if u, ok := podUsage[p.Namespace+"/"+p.Name]; ok {
			p.Usage = &u
			if p.Owner != "" {
				addTo(workloadUsage, p.Namespace+"/"+p.Owner, &u)
			}
		}
		// Finished pods no longer take a slot or any resources on their node.
		if p.Phase == "Succeeded" || p.Phase == "Failed" {
			continue
		}
		podsPerNode[p.Node]++
		addTo(nodeRequests, p.Node, p.Requests)
		addTo(nodeLimits, p.Node, p.Limits)
	}
	for i := range snap.Nodes {
		n := &snap.Nodes[i]
		n.PodCount = podsPerNode[n.Name]
		n.Requests, n.Limits = nodeRequests[n.Name], nodeLimits[n.Name]
		if u, ok := nodeUsage[n.Name]; ok {
			n.Usage = &u
		}
	}
	for i := range snap.Workloads {
		w := &snap.Workloads[i]
		w.Usage = workloadUsage[w.Namespace+"/"+w.Kind+"/"+w.Name]
	}

	sort.Slice(snap.Nodes, func(i, j int) bool { return snap.Nodes[i].Name < snap.Nodes[j].Name })
	sortByNSName(snap.Workloads, func(x protocol.Workload) (string, string) { return x.Namespace, x.Kind + "/" + x.Name })
	sortByNSName(snap.Pods, func(x protocol.Pod) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.Services, func(x protocol.Service) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.Ingresses, func(x protocol.Ingress) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.Routes, func(x protocol.Route) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.ConfigMaps, func(x protocol.ObjectRef) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.Secrets, func(x protocol.ObjectRef) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.VolumeClaims, func(x protocol.VolumeClaim) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.Jobs, func(x protocol.Job) (string, string) { return x.Namespace, x.Name })
	sortByNSName(snap.CronJobs, func(x protocol.CronJob) (string, string) { return x.Namespace, x.Name })
	sort.Slice(snap.Events, func(i, j int) bool { return snap.Events[i].LastSeen.After(snap.Events[j].LastSeen) })
	if limit := c.MaxEvents; limit > 0 && len(snap.Events) > limit {
		snap.Events = snap.Events[:limit]
	}
	sort.Strings(snap.Errors)
	return snap
}

func sortByNSName[T any](s []T, key func(T) (string, string)) {
	sort.Slice(s, func(i, j int) bool {
		ai, an := key(s[i])
		bi, bn := key(s[j])
		if ai != bi {
			return ai < bi
		}
		return an < bn
	})
}

func (c *Collector) namespaces(ctx context.Context) ([]protocol.Namespace, error) {
	if len(c.Namespaces) == 0 {
		items, err := kube.ListAll[kube.Namespace](ctx, c.Kube, "/api/v1/namespaces", nil)
		if err != nil {
			return nil, err
		}
		out := make([]protocol.Namespace, 0, len(items))
		for _, it := range items {
			out = append(out, protocol.Namespace{Name: it.Metadata.Name, Status: it.Status.Phase})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out, nil
	}
	// Watched namespaces are listed even when one cannot be read (it may not
	// exist yet, or RBAC may not allow it): the rest of the data still is.
	out := make([]protocol.Namespace, 0, len(c.Namespaces))
	var firstErr error
	for _, name := range c.Namespaces {
		var ns kube.Namespace
		if err := c.Kube.Get(ctx, "/api/v1/namespaces/"+kube.Seg(name), &ns); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", name, err)
			}
			out = append(out, protocol.Namespace{Name: name})
			continue
		}
		out = append(out, protocol.Namespace{Name: ns.Metadata.Name, Status: ns.Status.Phase})
	}
	return out, firstErr
}

// metaRefs lists names only: object contents are never transferred.
func (c *Collector) metaRefs(ctx context.Context, fail func(string, error), resource string) []protocol.ObjectRef {
	var out []protocol.ObjectRef
	for _, scope := range c.scopes() {
		items, err := kube.ListMeta(ctx, c.Kube, "/api/v1"+scope+"/"+resource, 0)
		if err != nil {
			fail(resource, err)
			continue
		}
		for _, m := range items {
			out = append(out, protocol.ObjectRef{Namespace: m.Namespace, Name: m.Name, CreatedAt: m.CreationTimestamp})
		}
	}
	return out
}

// nodeMetrics returns nil when metrics-server is not installed.
func (c *Collector) nodeMetrics(ctx context.Context, fail func(string, error)) map[string]protocol.Resources {
	items, err := kube.ListAll[kube.NodeMetrics](ctx, c.Kube, "/apis/metrics.k8s.io/v1beta1/nodes", nil)
	if err != nil {
		if !kube.IsNotFound(err) {
			fail("node metrics", err)
		}
		return nil
	}
	out := make(map[string]protocol.Resources, len(items))
	for _, it := range items {
		out[it.Metadata.Name] = protocol.Resources{CPUMilli: kube.MilliValue(it.Usage["cpu"]), MemoryBytes: kube.Value(it.Usage["memory"])}
	}
	return out
}

func (c *Collector) podMetrics(ctx context.Context, fail func(string, error)) map[string]protocol.Resources {
	var out map[string]protocol.Resources
	for _, scope := range c.scopes() {
		items, err := kube.ListAll[kube.PodMetrics](ctx, c.Kube, "/apis/metrics.k8s.io/v1beta1"+scope+"/pods", nil)
		if err != nil {
			if !kube.IsNotFound(err) {
				fail("pod metrics", err)
			}
			continue
		}
		if out == nil {
			out = map[string]protocol.Resources{}
		}
		for _, it := range items {
			var r protocol.Resources
			for _, ct := range it.Containers {
				r.CPUMilli += kube.MilliValue(ct.Usage["cpu"])
				r.MemoryBytes += kube.Value(ct.Usage["memory"])
			}
			out[it.Metadata.Namespace+"/"+it.Metadata.Name] = r
		}
	}
	return out
}

func images(t kube.PodTemplate) []string {
	out := make([]string, 0, len(t.Spec.Containers))
	for _, c := range t.Spec.Containers {
		out = append(out, c.Image)
	}
	return out
}

// initImages are the images of the template's init containers.
func initImages(t kube.PodTemplate) []string {
	var out []string
	for _, c := range t.Spec.InitContainers {
		if c.Image != "" && !slices.Contains(out, c.Image) {
			out = append(out, c.Image)
		}
	}
	return out
}

// probes tells which probes each container of the template has.
func probes(t kube.PodTemplate) []protocol.ContainerProbes {
	out := make([]protocol.ContainerProbes, 0, len(t.Spec.Containers))
	for _, c := range t.Spec.Containers {
		out = append(out, protocol.ContainerProbes{Container: c.Name,
			Readiness: c.ReadinessProbe != nil, Liveness: c.LivenessProbe != nil, Startup: c.StartupProbe != nil})
	}
	return out
}

// affinityKeys lists the node labels the template's required node affinity
// names, each once.
func affinityKeys(t kube.PodTemplate) []string {
	a := t.Spec.Affinity
	if a == nil || a.NodeAffinity == nil || a.NodeAffinity.Required == nil {
		return nil
	}
	var out []string
	for _, term := range a.NodeAffinity.Required.Terms {
		for _, e := range term.MatchExpressions {
			if !slices.Contains(out, e.Key) {
				out = append(out, e.Key)
			}
		}
	}
	sort.Strings(out)
	return out
}

func replicatedWorkload(kind string, r kube.Replicated) protocol.Workload {
	desired := int32(1) // Kubernetes defaults an unset replicas field to 1
	if r.Spec.Replicas != nil {
		desired = *r.Spec.Replicas
	}
	return protocol.Workload{
		Kind:               kind,
		Namespace:          r.Metadata.Namespace,
		Name:               r.Metadata.Name,
		Desired:            desired,
		Ready:              r.Status.ReadyReplicas,
		Updated:            r.Status.UpdatedReplicas,
		Outdated:           max(0, r.Status.Replicas-r.Status.UpdatedReplicas),
		Images:             images(r.Spec.Template),
		InitImages:         initImages(r.Spec.Template),
		Generation:         r.Metadata.Generation,
		ObservedGeneration: r.Status.ObservedGeneration,
		ManualRollout:      r.Spec.Paused || r.Spec.UpdateStrategy.Manual(),
		CreatedAt:          r.Metadata.CreationTimestamp,
		NodeSelector:       r.Spec.Template.Spec.NodeSelector,
		NodeAffinity:       affinityKeys(r.Spec.Template),
		Probes:             probes(r.Spec.Template),
		Traefik:            traefikOf(r.Spec.Template),
	}
}

func daemonSetWorkload(d kube.DaemonSet) protocol.Workload {
	return protocol.Workload{
		Kind:               "DaemonSet",
		Namespace:          d.Metadata.Namespace,
		Name:               d.Metadata.Name,
		Desired:            d.Status.DesiredNumberScheduled,
		Ready:              d.Status.NumberReady,
		Updated:            d.Status.UpdatedNumberScheduled,
		Images:             images(d.Spec.Template),
		InitImages:         initImages(d.Spec.Template),
		Generation:         d.Metadata.Generation,
		ObservedGeneration: d.Status.ObservedGeneration,
		ManualRollout:      d.Spec.UpdateStrategy.Manual(),
		CreatedAt:          d.Metadata.CreationTimestamp,
		NodeSelector:       d.Spec.Template.Spec.NodeSelector,
		NodeAffinity:       affinityKeys(d.Spec.Template),
		Probes:             probes(d.Spec.Template),
		Traefik:            traefikOf(d.Spec.Template),
	}
}

func resources(m map[string]string) protocol.Resources {
	return protocol.Resources{CPUMilli: kube.MilliValue(m["cpu"]), MemoryBytes: kube.Value(m["memory"]), Pods: kube.Value(m["pods"]),
		DiskBytes: kube.Value(m["ephemeral-storage"])}
}

// addTo adds r (if any) to the running total under key.
func addTo(totals map[string]*protocol.Resources, key string, r *protocol.Resources) {
	if r == nil {
		return
	}
	t := totals[key]
	if t == nil {
		t = &protocol.Resources{}
		totals[key] = t
	}
	t.CPUMilli += r.CPUMilli
	t.MemoryBytes += r.MemoryBytes
	t.DiskBytes += r.DiskBytes
}

// podResources gives a pod's effective requests and limits.
func podResources(p kube.Pod) (requests, limits *protocol.Resources) {
	req := effective(p, func(r kube.ResourceNeeds) map[string]string { return r.Requests })
	lim := effective(p, func(r kube.ResourceNeeds) map[string]string { return r.Limits })
	over := quantities(p.Spec.Overhead)
	req = addResources(req, over)
	// It is no limit where there is none.
	if lim.CPUMilli > 0 {
		lim.CPUMilli += over.CPUMilli
	}
	if lim.MemoryBytes > 0 {
		lim.MemoryBytes += over.MemoryBytes
	}
	if lim.DiskBytes > 0 {
		lim.DiskBytes += over.DiskBytes
	}
	if req != (protocol.Resources{}) {
		requests = &req
	}
	if lim != (protocol.Resources{}) {
		limits = &lim
	}
	return requests, limits
}

// effective counts resources the way the scheduler does (Kubernetes'
// PodRequests): app containers and sidecars (init containers that keep
// running) add up; a plain init container runs next to the sidecars started
// before it; the pod needs the most any of those moments needs. CPU and
// memory that the pod sets as a whole go before all that.
func effective(p kube.Pod, pick func(kube.ResourceNeeds) map[string]string) protocol.Resources {
	var total, sidecars, initPeak protocol.Resources
	for _, c := range p.Spec.Containers {
		total = addResources(total, quantities(pick(c.Resources)))
	}
	for _, c := range p.Spec.InitContainers {
		r := quantities(pick(c.Resources))
		if c.RestartPolicy == "Always" {
			total = addResources(total, r)
			sidecars = addResources(sidecars, r)
			r = sidecars
		} else {
			r = addResources(r, sidecars)
		}
		initPeak = maxResources(initPeak, r)
	}
	out := maxResources(total, initPeak)
	whole := pick(p.Spec.Resources)
	if v, ok := whole["cpu"]; ok {
		out.CPUMilli = kube.MilliValue(v)
	}
	if v, ok := whole["memory"]; ok {
		out.MemoryBytes = kube.Value(v)
	}
	return out
}

func quantities(m map[string]string) protocol.Resources {
	return protocol.Resources{CPUMilli: kube.MilliValue(m["cpu"]), MemoryBytes: kube.Value(m["memory"]), DiskBytes: kube.Value(m["ephemeral-storage"])}
}

func addResources(a, b protocol.Resources) protocol.Resources {
	return protocol.Resources{CPUMilli: a.CPUMilli + b.CPUMilli, MemoryBytes: a.MemoryBytes + b.MemoryBytes, DiskBytes: a.DiskBytes + b.DiskBytes}
}

func maxResources(a, b protocol.Resources) protocol.Resources {
	return protocol.Resources{CPUMilli: max(a.CPUMilli, b.CPUMilli), MemoryBytes: max(a.MemoryBytes, b.MemoryBytes), DiskBytes: max(a.DiskBytes, b.DiskBytes)}
}

func toNode(n kube.Node) protocol.Node {
	out := protocol.Node{
		Name:             n.Metadata.Name,
		Unschedulable:    n.Spec.Unschedulable,
		KubeletVersion:   n.Status.NodeInfo.KubeletVersion,
		OSImage:          n.Status.NodeInfo.OSImage,
		ContainerRuntime: n.Status.NodeInfo.ContainerRuntimeVersion,
		Capacity:         resources(n.Status.Capacity),
		Allocatable:      resources(n.Status.Allocatable),
		CreatedAt:        n.Metadata.CreationTimestamp,
		Labels:           n.Metadata.Labels,
	}
	for label := range n.Metadata.Labels {
		if role, ok := strings.CutPrefix(label, "node-role.kubernetes.io/"); ok && role != "" {
			out.Roles = append(out.Roles, role)
		}
	}
	sort.Strings(out.Roles)
	for _, a := range n.Status.Addresses {
		if a.Type == "InternalIP" {
			out.InternalIP = a.Address
			break
		}
	}
	for _, cond := range n.Status.Conditions {
		switch {
		case cond.Type == "Ready":
			out.Ready = cond.Status == "True"
		case cond.Status == "True" && !goodCondition(cond.Type):
			out.Pressure = append(out.Pressure, cond.Type)
		}
	}
	for _, t := range n.Spec.Taints {
		s := t.Key
		if t.Value != "" {
			s += "=" + t.Value
		}
		out.Taints = append(out.Taints, s+":"+t.Effect)
	}
	return out
}

// goodCondition tells the conditions of a node that are good when they are
// true, as most are not: that a server of k3s or RKE2 votes in etcd, and
// that parts of a node are ready (KernelReady, NetworkingReady: EKS).
func goodCondition(kind string) bool {
	return kind == "EtcdIsVoter" || strings.HasSuffix(kind, "Ready")
}

// quiet are the reasons of containers that are well: one of them must not
// hide what is wrong with another container of the pod.
var quiet = map[string]bool{"": true, "Completed": true, "ContainerCreating": true, "PodInitializing": true}

func stateReason(s kube.ContainerState) string {
	if s.Waiting != nil {
		return s.Waiting.Reason
	}
	if s.Terminated != nil {
		return s.Terminated.Reason
	}
	return ""
}

func toPod(p kube.Pod) protocol.Pod {
	out := protocol.Pod{
		Namespace: p.Metadata.Namespace,
		Name:      p.Metadata.Name,
		Phase:     p.Status.Phase,
		Reason:    p.Status.Reason,
		Node:      p.Spec.NodeName,
		IP:        p.Status.PodIP,
		Owner:     ownerOf(p.Metadata),
		RunsOnce:  p.Spec.RestartPolicy == "Never",
	}
	out.Requests, out.Limits = podResources(p)
	out.Unlimited = unlimited(p)
	if p.Status.StartTime != nil {
		out.StartedAt = *p.Status.StartTime
	}
	sidecars := map[string]bool{}
	for _, c := range p.Spec.InitContainers {
		if c.RestartPolicy == "Always" {
			sidecars[c.Name] = true
			out.Containers = append(out.Containers, c.Name)
		}
	}
	for _, c := range p.Spec.Containers {
		out.Containers = append(out.Containers, c.Name)
	}
	out.Total = len(out.Containers)
	for _, c := range append(append([]kube.Container(nil), p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Image != "" && !slices.Contains(out.Images, c.Image) {
			out.Images = append(out.Images, c.Image)
		}
	}
	for _, cs := range append(append([]kube.ContainerStatus(nil), p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
		if cs.ImageID != "" && !slices.Contains(out.ImageIDs, cs.ImageID) {
			out.ImageIDs = append(out.ImageIDs, cs.ImageID)
		}
	}
	for _, v := range p.Spec.Volumes {
		name := ""
		if v.PersistentVolumeClaim != nil {
			name = v.PersistentVolumeClaim.ClaimName
		} else if v.Ephemeral != nil {
			name = p.Metadata.Name + "-" + v.Name
		}
		if name != "" && !slices.Contains(out.Claims, name) {
			out.Claims = append(out.Claims, name)
		}
	}
	setPodState(&out, p, sidecars, time.Now())
	return out
}

// deleteLate is how long after it should be gone a pod is stuck: its node
// does not answer, or a finalizer holds it.
const deleteLate = 5 * time.Minute

// setPodState says how a pod is doing, by the rules of kubectl get pods:
// the containers ready, the restarts and the reason it is not well.
func setPodState(out *protocol.Pod, p kube.Pod, sidecars map[string]bool, now time.Time) {
	initialized := false
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Reason == "SchedulingGated" && out.Reason == "" {
			out.Reason = c.Reason
		}
		if c.Type == "PodScheduled" && c.Status == "False" && c.Reason == "Unschedulable" && out.Reason == "" {
			out.Reason = unplaced(c.Message)
		}
		initialized = initialized || c.Type == "Initialized" && c.Status == "True"
	}

	// The first init container that is not done says what the pod waits
	// for. A sidecar is done with that once it has started.
	initReason, initRestarts := "", int32(0)
	for i, cs := range p.Status.InitContainerStatuses {
		initRestarts += cs.RestartCount
		if sidecars[cs.Name] {
			out.Restarts += cs.RestartCount
			noteTermination(out, cs)
			if cs.Ready {
				out.Ready++
			}
		}
		if t := cs.State.Terminated; initReason != "" || t != nil && t.ExitCode == 0 || sidecars[cs.Name] && cs.Started {
			continue
		}
		initReason = stateReason(cs.State)
		if quiet[initReason] {
			initReason = fmt.Sprintf("%d/%d", i, len(p.Spec.InitContainers))
		}
	}
	if initReason == "" {
		initialized = true
	}
	if !initialized {
		// Until then every restart is one of an init container.
		out.Restarts = initRestarts
	}

	reason, running := "", false
	for _, cs := range p.Status.ContainerStatuses {
		noteTermination(out, cs)
		if cs.Ready {
			out.Ready++
		}
		out.Restarts += cs.RestartCount
		running = running || cs.State.Running != nil
		if r := stateReason(cs.State); reason == "" || quiet[reason] && !quiet[r] {
			reason = r
		}
	}
	if reason == "Completed" && running {
		// One container did its work, the pod did not: it is not ready.
		reason = ""
	}
	// What is wrong with a container matters more than with a sidecar,
	// which is stopped when the pod is done.
	if initReason != "" && (!initialized || quiet[reason] && p.Status.Phase != "Failed") {
		reason = "Init:" + initReason
	}
	if out.Reason == "" && p.Status.Phase != "Succeeded" {
		out.Reason = reason
	}

	// Containers that stop as the pod is deleted are no trouble.
	if at := p.Metadata.DeletionTimestamp; at != nil && p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" {
		out.Terminating, out.Reason = true, ""
		if now.Sub(*at) > deleteLate {
			out.Reason = "Terminating"
		}
	}
}

var lacking = regexp.MustCompile(`Insufficient ([a-z0-9./-]*[a-z0-9])`)

// unplaced is why a pod is on no node yet, and what the nodes have too
// little of, if the scheduler says: "Unschedulable: Insufficient memory".
func unplaced(message string) string {
	var of []string
	for _, m := range lacking.FindAllStringSubmatch(message, -1) {
		if !slices.Contains(of, m[1]) {
			of = append(of, m[1])
		}
	}
	if len(of) == 0 {
		return "Unschedulable"
	}
	return "Unschedulable: Insufficient " + strings.Join(of, ", ")
}

// noteTermination keeps why a container of the pod stopped last.
func noteTermination(out *protocol.Pod, cs kube.ContainerStatus) {
	if t := cs.LastState.Terminated; t != nil && t.Reason != "" &&
		(out.LastTerminatedAt == nil || (t.FinishedAt != nil && t.FinishedAt.After(*out.LastTerminatedAt))) {
		out.LastTermination, out.LastTerminatedAt = t.Reason, t.FinishedAt
	}
}

func toService(s kube.Service) protocol.Service {
	out := protocol.Service{
		Namespace: s.Metadata.Namespace,
		Name:      s.Metadata.Name,
		Type:      s.Spec.Type,
		ClusterIP: s.Spec.ClusterIP,
		Selector:  s.Spec.Selector,
		CreatedAt: s.Metadata.CreationTimestamp,
	}
	// The field means something for a Service of type ExternalName only.
	if s.Spec.Type == "ExternalName" {
		out.ExternalName = s.Spec.ExternalName
	}
	addresses := slices.Clone(s.Spec.ExternalIPs)
	for _, in := range s.Status.LoadBalancer.Ingress {
		addresses = append(addresses, in.IP, in.Hostname)
	}
	for _, a := range addresses {
		if a != "" && !slices.Contains(out.ExternalIPs, a) {
			out.ExternalIPs = append(out.ExternalIPs, a)
		}
	}
	for _, p := range s.Spec.Ports {
		out.Ports = append(out.Ports, protocol.ServicePort{
			Name: p.Name, Port: p.Port, TargetPort: string(p.TargetPort), NodePort: p.NodePort, Protocol: p.Protocol,
		})
	}
	return out
}

func toIngress(in kube.Ingress) protocol.Ingress {
	out := protocol.Ingress{
		Namespace: in.Metadata.Namespace,
		Name:      in.Metadata.Name,
		TLS:       len(in.Spec.TLS) > 0,
		CreatedAt: in.Metadata.CreationTimestamp,
	}
	if in.Spec.IngressClassName != nil {
		out.Class = *in.Spec.IngressClassName
	}
	for _, ep := range strings.Split(in.Metadata.Annotations["traefik.ingress.kubernetes.io/router.entrypoints"], ",") {
		if ep = strings.TrimSpace(ep); ep != "" {
			out.EntryPoints = append(out.EntryPoints, ep)
		}
	}
	for _, t := range in.Spec.TLS {
		out.TLSHosts = append(out.TLSHosts, t.Hosts...)
		if t.SecretName != "" && !slices.Contains(out.TLSSecrets, t.SecretName) {
			out.TLSSecrets = append(out.TLSSecrets, t.SecretName)
		}
	}
	for _, r := range in.Spec.Rules {
		if r.HTTP == nil {
			out.Rules = append(out.Rules, protocol.IngressRule{Host: r.Host})
			continue
		}
		for _, p := range r.HTTP.Paths {
			out.Rules = append(out.Rules, protocol.IngressRule{Host: r.Host, Path: p.Path, Backend: ingressBackend(p.Backend)})
		}
	}
	// Last, as it takes what the rules do not.
	if d := in.Spec.DefaultBackend; d != nil {
		out.Rules = append(out.Rules, protocol.IngressRule{Backend: ingressBackend(*d), Default: true})
	}
	return out
}

// ingressBackend writes a backend as service:port; one that is no Service
// is empty.
func ingressBackend(b kube.IngressBackend) string {
	svc := b.Service
	if svc == nil {
		return ""
	}
	port := svc.Port.Name
	if port == "" {
		port = strconv.Itoa(int(svc.Port.Number))
	}
	return svc.Name + ":" + port
}

func toVolumeClaim(p kube.PersistentVolumeClaim) protocol.VolumeClaim {
	out := protocol.VolumeClaim{
		Namespace:   p.Metadata.Namespace,
		Name:        p.Metadata.Name,
		Phase:       p.Status.Phase,
		Capacity:    p.Status.Capacity["storage"],
		VolumeName:  p.Spec.VolumeName,
		AccessModes: p.Spec.AccessModes,
		CreatedAt:   p.Metadata.CreationTimestamp,
	}
	if p.Spec.StorageClassName != nil {
		out.StorageClass = *p.Spec.StorageClassName
	}
	return out
}

func toJob(j kube.Job) protocol.Job {
	completions := int32(1)
	if j.Spec.Completions != nil {
		completions = *j.Spec.Completions
	}
	out := protocol.Job{
		Namespace:   j.Metadata.Namespace,
		Name:        j.Metadata.Name,
		Owner:       ownerOf(j.Metadata),
		Completions: completions,
		Succeeded:   j.Status.Succeeded,
		Failed:      j.Status.Failed,
		Active:      j.Status.Active,
		StartedAt:   j.Status.StartTime,
		CompletedAt: j.Status.CompletionTime,
		Suspended:   j.Spec.Suspend != nil && *j.Spec.Suspend,
	}
	for _, c := range j.Status.Conditions {
		if (c.Type == "Complete" || c.Type == "Failed") && c.Status == "True" {
			out.Condition = c.Type
		}
	}
	if out.Condition == "" {
		out.Images = append(images(j.Spec.Template), initImages(j.Spec.Template)...)
	}
	return out
}

func toCronJob(cj kube.CronJob) protocol.CronJob {
	return protocol.CronJob{
		Namespace:    cj.Metadata.Namespace,
		Name:         cj.Metadata.Name,
		Schedule:     cj.Spec.Schedule,
		Suspended:    cj.Spec.Suspend != nil && *cj.Spec.Suspend,
		Active:       len(cj.Status.Active),
		LastSchedule: cj.Status.LastScheduleTime,
		LastSuccess:  cj.Status.LastSuccessfulTime,
		Images:       images(cj.Spec.JobTemplate.Spec.Template),
		InitImages:   initImages(cj.Spec.JobTemplate.Spec.Template),
	}
}

// ownerOf names the controlling object (see kube.Owner).
func ownerOf(m kube.Meta) string { return kube.Owner(m) }

func latest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

func toEvent(e kube.Event) protocol.Event {
	count, last := seen(e)
	ns := e.InvolvedObject.Namespace
	if ns == "" {
		ns = e.Metadata.Namespace
	}
	return protocol.Event{
		Namespace: ns,
		Object:    e.InvolvedObject.Kind + "/" + e.InvolvedObject.Name,
		Reason:    e.Reason,
		Message:   e.Message,
		Count:     count,
		LastSeen:  last,
	}
}

// seen is how often an event was seen, and when last.
func seen(e kube.Event) (count int32, last time.Time) {
	count, last = max(e.Count, 1), latest(e.LastTimestamp, e.EventTime, e.FirstTimestamp, e.Metadata.CreationTimestamp)
	if s := e.Series; s != nil {
		count, last = max(count, s.Count), latest(last, s.LastObservedTime)
	}
	return count, last
}

// traefikGroups are where Traefik keeps its IngressRoutes: traefik.io since
// Traefik 2.10, traefik.containo.us before.
var traefikGroups = []string{"/apis/traefik.io/v1alpha1", "/apis/traefik.containo.us/v1alpha1"}

// routeKind is a kind of Traefik route and the resource it is listed by.
type routeKind struct{ resource, kind string }

var routeKinds = []routeKind{
	{"ingressroutes", protocol.KindIngressRoute},
	{"ingressroutetcps", protocol.KindIngressRouteTCP},
	{"ingressrouteudps", protocol.KindIngressRouteUDP},
}

// routes lists Traefik's routes of every kind, from the first group the
// cluster has IngressRoutes in; a cluster without Traefik has none, nor one
// without its TCP or UDP routes, which is no error.
func (c *Collector) routes(ctx context.Context, fail func(string, error)) []protocol.Route {
	for _, group := range traefikGroups {
		out, found := c.routesOf(ctx, fail, group, routeKinds[0])
		if !found {
			continue
		}
		for _, k := range routeKinds[1:] {
			more, _ := c.routesOf(ctx, fail, group, k)
			out = append(out, more...)
		}
		return out
	}
	return nil
}

// routesOf lists one kind of route in every scope; found is false when the
// cluster does not have that kind.
func (c *Collector) routesOf(ctx context.Context, fail func(string, error), group string, k routeKind) (out []protocol.Route, found bool) {
	for _, scope := range c.scopes() {
		items, err := kube.ListAll[kube.IngressRoute](ctx, c.Kube, group+scope+"/"+k.resource, nil)
		if kube.IsNotFound(err) {
			return nil, false
		}
		if err != nil {
			fail(k.resource, err)
			return out, true
		}
		for _, it := range items {
			out = append(out, toRoute(k.kind, it))
		}
	}
	return out, true
}

var (
	hostRule  = regexp.MustCompile(`\bHost\(([^)]*)\)`)
	ruleValue = regexp.MustCompile("`([^`]*)`|\"([^\"]*)\"")
)

// ruleHosts reads the hosts of a Traefik rule such as
// Host(`a.example.org`) || Host(`b.example.org`) && PathPrefix(`/api`).
func ruleHosts(match string) []string {
	var out []string
	for _, m := range hostRule.FindAllStringSubmatch(match, -1) {
		for _, v := range ruleValue.FindAllStringSubmatch(m[1], -1) {
			host := strings.ToLower(v[1] + v[2])
			if host != "" && !slices.Contains(out, host) {
				out = append(out, host)
			}
		}
	}
	return out
}

func toRoute(kind string, r kube.IngressRoute) protocol.Route {
	out := protocol.Route{
		Kind:        kind,
		Namespace:   r.Metadata.Namespace,
		Name:        r.Metadata.Name,
		EntryPoints: r.Spec.EntryPoints,
		CreatedAt:   r.Metadata.CreationTimestamp,
	}
	for _, rt := range r.Spec.Routes {
		// A TCP route's HostSNI is no Host rule; its hosts are no sites.
		for _, h := range ruleHosts(rt.Match) {
			if !slices.Contains(out.Hosts, h) {
				out.Hosts = append(out.Hosts, h)
			}
		}
		rule := protocol.RouteRule{Match: rt.Match}
		for _, m := range rt.Middlewares {
			rule.Middlewares = append(rule.Middlewares, m.Name)
		}
		for _, svc := range rt.Services {
			name := svc.Name
			if svc.Port != "" {
				name += ":" + string(svc.Port)
			}
			if !slices.Contains(out.Services, name) {
				out.Services = append(out.Services, name)
			}
			rule.Services = append(rule.Services, protocol.RouteService{Namespace: svc.Namespace, Name: svc.Name, Port: string(svc.Port), Kind: svc.Kind})
		}
		out.Rules = append(out.Rules, rule)
	}
	if t := r.Spec.TLS; t != nil {
		out.TLS, out.TLSSecret, out.CertResolver, out.Passthrough = true, t.SecretName, t.CertResolver, t.Passthrough
	}
	return out
}

// unlimited lists the resources that a container of the pod (an app
// container or a sidecar) has no limit for, when another one has and the
// pod as a whole has none.
func unlimited(p kube.Pod) []string {
	var out []string
	for _, res := range []string{"cpu", "memory"} {
		if _, ok := p.Spec.Resources.Limits[res]; ok {
			continue
		}
		some, all := false, true
		check := func(c kube.Container) {
			if _, ok := c.Resources.Limits[res]; ok {
				some = true
			} else {
				all = false
			}
		}
		for _, c := range p.Spec.Containers {
			check(c)
		}
		for _, c := range p.Spec.InitContainers {
			if c.RestartPolicy == "Always" {
				check(c)
			}
		}
		if some && !all {
			out = append(out, res)
		}
	}
	return out
}
