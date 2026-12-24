package agent

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

func TestCollectWholeCluster(t *testing.T) {
	_, kc := NewFakeKube(t)
	c := &Collector{Kube: kc, Version: "test", MaxEvents: 10, IncludeSecrets: true}

	snap := c.Collect(context.Background())

	if len(snap.Errors) != 0 {
		t.Fatalf("unexpected collection errors: %v", snap.Errors)
	}
	if snap.KubeVersion != "v1.30.14" || !snap.MetricsAvailable {
		t.Errorf("version=%q metrics=%v", snap.KubeVersion, snap.MetricsAvailable)
	}
	if len(snap.Namespaces) != 2 {
		t.Errorf("namespaces = %v", snap.Namespaces)
	}

	// Nodes: roles, readiness, pressure, taints, capacity, usage, pod count.
	if len(snap.Nodes) != 2 {
		t.Fatalf("nodes = %+v", snap.Nodes)
	}
	cp, worker := snap.Nodes[0], snap.Nodes[1]
	if !cp.Ready || !reflect.DeepEqual(cp.Roles, []string{"control-plane"}) || cp.InternalIP != "10.0.0.1" ||
		cp.Allocatable.CPUMilli != 3800 || cp.Allocatable.MemoryBytes != 7<<30 || cp.Capacity.Pods != 110 ||
		cp.Usage == nil || cp.Usage.CPUMilli != 250 || cp.PodCount != 1 ||
		!reflect.DeepEqual(cp.Taints, []string{"node-role.kubernetes.io/control-plane:NoSchedule"}) {
		t.Errorf("control-plane node: %+v", cp)
	}
	if worker.Ready || !reflect.DeepEqual(worker.Pressure, []string{"MemoryPressure"}) || worker.Usage != nil || worker.PodCount != 1 {
		t.Errorf("worker node: %+v", worker)
	}

	if len(snap.Pods) != 2 {
		t.Fatalf("expected both pagination pages, got %d pods", len(snap.Pods))
	}
	api := snap.Pods[0]
	if api.Name != "api-7c9f-abcde" || api.Owner != "Deployment/api" {
		t.Errorf("pod owner not resolved to deployment: %+v", api)
	}
	if api.Reason != "CrashLoopBackOff" || api.Restarts != 5 || api.Ready != 0 || api.Total != 1 || api.Healthy() {
		t.Errorf("pod status not summarised: %+v", api)
	}
	if api.Usage == nil || api.Usage.CPUMilli != 120 || api.Usage.MemoryBytes != 80<<20 {
		t.Errorf("pod usage should sum its containers: %+v", api.Usage)
	}
	if exporter := snap.Pods[1]; !exporter.Healthy() || exporter.Owner != "DaemonSet/node-exporter" {
		t.Errorf("exporter pod: %+v", exporter)
	}

	if len(snap.Workloads) != 2 || snap.Workloads[0].Kind != "Deployment" || !snap.Workloads[0].Degraded() {
		t.Errorf("workloads = %+v", snap.Workloads)
	}

	// The named target port as the EndpointSlice resolves it.
	wantPorts := []protocol.ServicePort{
		{Name: "http", Port: 80, TargetPort: "http", Protocol: "TCP", EndpointPort: 8080},
		{Name: "https", Port: 443, TargetPort: "8443", Protocol: "TCP", EndpointPort: 8443},
	}
	if len(snap.Services) != 1 || !reflect.DeepEqual(snap.Services[0].Ports, wantPorts) {
		t.Errorf("services = %+v", snap.Services)
	}
	wantEndpoints := []protocol.Endpoint{{Pod: "api-7c9f-abcde", IP: "10.0.0.5", Node: "worker1", Ready: false}}
	if !snap.EndpointsKnown || !reflect.DeepEqual(snap.Services[0].Endpoints, wantEndpoints) {
		t.Errorf("endpoints (known %v) = %+v", snap.EndpointsKnown, snap.Services[0].Endpoints)
	}
	if len(snap.Ingresses) != 1 || !snap.Ingresses[0].TLS || snap.Ingresses[0].Class != "traefik" ||
		!reflect.DeepEqual(snap.Ingresses[0].Rules, []protocol.IngressRule{{Host: "demo.example.org", Path: "/", Backend: "api:80"}}) {
		t.Errorf("ingresses = %+v", snap.Ingresses)
	}
	if len(snap.ConfigMaps) != 1 || snap.ConfigMaps[0].Name != "app-config" {
		t.Errorf("configmaps = %+v", snap.ConfigMaps)
	}
	if len(snap.Secrets) != 1 || snap.Secrets[0].Name != "db" {
		t.Errorf("secrets = %+v", snap.Secrets)
	}
	if len(snap.VolumeClaims) != 1 || snap.VolumeClaims[0].Capacity != "10Gi" || snap.VolumeClaims[0].StorageClass != "local" {
		t.Errorf("volume claims = %+v", snap.VolumeClaims)
	}
	if len(snap.Jobs) != 1 || snap.Jobs[0].Owner != "CronJob/backup" || snap.Jobs[0].Succeeded != 1 {
		t.Errorf("jobs = %+v", snap.Jobs)
	}
	if len(snap.CronJobs) != 1 || snap.CronJobs[0].Schedule != "0 3 * * *" || snap.CronJobs[0].Suspended {
		t.Errorf("cronjobs = %+v", snap.CronJobs)
	}
	if len(snap.Events) != 1 || snap.Events[0].Count != 12 || !snap.Events[0].LastSeen.Equal(time.Date(2026, 9, 29, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("events: %+v", snap.Events)
	}
}

func TestCollectProbes(t *testing.T) {
	_, kc := NewFakeKube(t)
	snap := (&Collector{Kube: kc}).Collect(context.Background())
	got := map[string][]protocol.ContainerProbes{}
	for _, w := range snap.Workloads {
		got[w.Kind+"/"+w.Name] = w.Probes
	}
	want := map[string][]protocol.ContainerProbes{
		"Deployment/api":          {{Container: "app", Readiness: true, Liveness: true}},
		"DaemonSet/node-exporter": {{Container: "exporter"}},
	}
	for k, w := range want {
		if !reflect.DeepEqual(got[k], w) {
			t.Errorf("%s: %+v, want %+v", k, got[k], w)
		}
	}
}

func TestSecretsAreOptIn(t *testing.T) {
	_, kc := NewFakeKube(t)
	snap := (&Collector{Kube: kc}).Collect(context.Background())
	if len(snap.Secrets) != 0 {
		t.Errorf("secret names collected without opt-in: %+v", snap.Secrets)
	}
}

func TestCollectOnlyWatchedNamespaces(t *testing.T) {
	_, kc := NewFakeKube(t)
	c := &Collector{Kube: kc, Namespaces: []string{"demo"}}

	snap := c.Collect(context.Background())

	if len(snap.Errors) != 0 {
		t.Fatalf("unexpected collection errors: %v", snap.Errors)
	}
	if len(snap.Namespaces) != 1 || snap.Namespaces[0].Name != "demo" {
		t.Errorf("namespaces = %v", snap.Namespaces)
	}
	for _, p := range snap.Pods {
		if p.Namespace != "demo" {
			t.Errorf("pod from unwatched namespace: %+v", p)
		}
	}
	if len(snap.Pods) != 1 || len(snap.Workloads) != 1 {
		t.Errorf("pods=%d workloads=%d", len(snap.Pods), len(snap.Workloads))
	}
}

func TestCollectWithoutMetricsServer(t *testing.T) {
	f, kc := NewFakeKube(t)
	f.NoMetrics = true

	snap := (&Collector{Kube: kc}).Collect(context.Background())

	if len(snap.Errors) != 0 {
		t.Errorf("a missing metrics-server is normal, not an error: %v", snap.Errors)
	}
	if snap.MetricsAvailable || snap.Nodes[0].Usage != nil || snap.Pods[0].Usage != nil {
		t.Error("usage reported although no metrics exist")
	}
}

func TestCollectKeepsGoingWhenAPartIsForbidden(t *testing.T) {
	f, kc := NewFakeKube(t)
	f.Forbid = []string{"/daemonsets"}

	snap := (&Collector{Kube: kc}).Collect(context.Background())

	if len(snap.Errors) != 1 || !strings.HasPrefix(snap.Errors[0], "daemonsets:") || !strings.Contains(snap.Errors[0], "403") {
		t.Fatalf("errors = %v", snap.Errors)
	}
	if len(snap.Pods) != 2 || len(snap.Workloads) != 1 || len(snap.Nodes) != 2 {
		t.Errorf("the rest of the snapshot should survive: pods=%d workloads=%d nodes=%d", len(snap.Pods), len(snap.Workloads), len(snap.Nodes))
	}
}

func TestUnreadableWatchedNamespaceStaysListed(t *testing.T) {
	f, kc := NewFakeKube(t)
	c := &Collector{Kube: kc, Namespaces: []string{"demo", "missing"}}

	snap := c.Collect(context.Background())

	if len(snap.Namespaces) != 2 || snap.Namespaces[0].Name != "demo" || snap.Namespaces[1].Name != "missing" {
		t.Errorf("namespaces = %+v", snap.Namespaces)
	}
	found := false
	for _, e := range snap.Errors {
		found = found || strings.HasPrefix(e, "namespaces: missing:")
	}
	if !found {
		t.Errorf("the unreadable namespace should be reported: %v", snap.Errors)
	}
	// What cannot be listed there is said of it alone.
	if !snap.MissedIn("missing", "pods") || snap.MissedIn("demo", "pods") {
		t.Errorf("which pods are not known: %v", snap.Errors)
	}
	if len(snap.Pods) != 1 {
		t.Errorf("the readable namespace should still be collected: %d pods", len(snap.Pods))
	}
	f.Forbid = []string{"/namespaces/demo/pods"}
	snap = c.Collect(context.Background())
	if !snap.MissedIn("demo", "pods") || snap.MissedIn("demo", "deployments") {
		t.Errorf("which pods are not known: %v", snap.Errors)
	}
}

func TestPodResourcesCountSidecars(t *testing.T) {
	var p kube.Pod
	err := json.Unmarshal([]byte(`{"spec":{
		"initContainers":[
			{"name":"proxy","restartPolicy":"Always","resources":{"requests":{"cpu":"100m","memory":"64Mi"}}},
			{"name":"migrate","resources":{"requests":{"cpu":"500m","memory":"32Mi"}}}],
		"containers":[{"name":"app","resources":{"requests":{"cpu":"200m","memory":"128Mi"},"limits":{"cpu":"1"}}}]}}`), &p)
	if err != nil {
		t.Fatal(err)
	}
	req, lim := podResources(p)
	// The app and the sidecar need 300m and 192Mi; "migrate" runs next to
	// the sidecar started before it: 600m and 96Mi. The pod needs the most.
	if req == nil || req.CPUMilli != 600 || req.MemoryBytes != 192<<20 || lim == nil || lim.CPUMilli != 1000 || lim.MemoryBytes != 0 {
		t.Errorf("requests %+v, limits %+v", req, lim)
	}
}

func TestVolumeStatsAndCertificates(t *testing.T) {
	f, kc := NewFakeKube(t)
	now := time.Now()
	c := &Collector{Kube: kc, Version: "test", VolumeStats: true, TLSSecrets: true, Now: func() time.Time { return now }}
	snap := c.Collect(context.Background())
	if len(snap.Errors) != 0 {
		t.Fatalf("errors: %v", snap.Errors)
	}
	// Used is what is no longer available, reserved blocks included.
	if v := snap.VolumeClaims[0]; v.UsedBytes != 62<<30/10 || v.CapacityBytes != 10<<30 || v.InodesUsed != 41_000 || v.Inodes != 655_360 {
		t.Errorf("volume: %+v", v)
	}
	if len(snap.Certificates) != 2 {
		t.Fatalf("certificates: %+v", snap.Certificates)
	}
	api := snap.Certificates[0]
	left := api.NotAfter.Sub(now)
	if api.Secret != "api-tls" || api.Subject != "demo.example.org" || api.Issuer != "Kartal Demo CA" ||
		len(api.DNSNames) != 2 || left < 11*24*time.Hour || left > 12*24*time.Hour {
		t.Errorf("certificate: %+v", api)
	}
	b, _ := json.Marshal(snap)
	if strings.Contains(string(b), "private-key") || strings.Contains(string(b), "BEGIN") {
		t.Error("the snapshot carries key or certificate material")
	}

	// Within the minute, the kubelets are not asked again; when they cannot
	// be asked, the last figures stay and the error is shown.
	f.Forbid = []string{"/proxy/stats/summary", "/secrets"}
	if snap := c.Collect(context.Background()); len(snap.Errors) != 0 || snap.VolumeClaims[0].UsedBytes == 0 {
		t.Errorf("asked again too soon: %v", snap.Errors)
	}
	now = now.Add(6 * time.Minute)
	snap = c.Collect(context.Background())
	if len(snap.Errors) != 2 || !strings.HasPrefix(snap.Errors[0], "certificates: ") || !strings.HasPrefix(snap.Errors[1], "volume stats: cp1: ") ||
		snap.VolumeClaims[0].UsedBytes == 0 || len(snap.Certificates) != 2 {
		t.Errorf("after a failure: %v %+v", snap.Errors, snap.VolumeClaims[0])
	}
	// After an hour without an answer, the old figures are dropped.
	now = now.Add(2 * time.Hour)
	if snap := c.Collect(context.Background()); snap.VolumeClaims[0].UsedBytes != 0 || len(snap.Certificates) != 0 {
		t.Errorf("stale figures kept: %+v", snap.VolumeClaims[0])
	}
}

func TestNodeAndPodDisks(t *testing.T) {
	f, kc := NewFakeKube(t)
	f.Extra = 2
	snap := (&Collector{Kube: kc, Version: "test", VolumeStats: true}).Collect(context.Background())
	if len(snap.Errors) != 0 {
		t.Fatalf("errors: %v", snap.Errors)
	}
	nodes := map[string]protocol.Node{}
	for _, n := range snap.Nodes {
		nodes[n.Name] = n
	}
	// The images share the root file system, so they are not counted twice;
	// the node that does not answer has no figures.
	const capacity = 98 << 30
	if d := nodes["cp1"].Disk; d == nil || d.CapacityBytes != capacity || d.UsedBytes != capacity-capacity*18/100 ||
		d.Inodes != 6_400_000 || nodes["cp1"].ImageDisk != nil {
		t.Errorf("cp1: %+v, images %+v", d, nodes["cp1"].ImageDisk)
	}
	if n := nodes["worker1"]; n.Disk != nil || n.ImageDisk != nil {
		t.Errorf("worker1: %+v", n.Disk)
	}
	if a := nodes["cp1"].Allocatable; a.DiskBytes != 88<<30 {
		t.Errorf("allocatable ephemeral storage: %+v", a)
	}
	disks := map[string]int64{}
	for _, p := range snap.Pods {
		if p.DiskBytes != nil {
			disks[p.Namespace+"/"+p.Name] = *p.DiskBytes
		}
		if p.Name == "web-5d8c-012" && (p.Requests == nil || p.Requests.DiskBytes != 100<<20 || p.Limits == nil || p.Limits.DiskBytes != 1<<30) {
			t.Errorf("ephemeral storage: requests %+v, limits %+v", p.Requests, p.Limits)
		}
	}
	if want := map[string]int64{"team-01/web-5d8c-012": 9 << 20, "team-02/web-5d8c-022": 18 << 20}; !reflect.DeepEqual(disks, want) {
		t.Errorf("pod disks: %v", disks)
	}
}

func TestRouteHosts(t *testing.T) {
	for match, want := range map[string]string{
		"Host(`a.example.org`) && PathPrefix(`/api`)":    "a.example.org",
		"Host(`A.example.org`) || Host(`b.example.org`)": "a.example.org,b.example.org",
		"Host(`a.example.org`, `c.example.org`)":         "a.example.org,c.example.org",
		`Host("q.example.org") && Path("/x")`:            "q.example.org",
		"HostRegexp(`{sub:[a-z]+}.example.org`)":         "",
		"PathPrefix(`/`)":                                "",
		"Host(`a.example.org`) || Host(`a.example.org`)": "a.example.org",
		"(Host(`x.example.org`) && Headers(`X-A`, `b`))": "x.example.org",
	} {
		if got := strings.Join(ruleHosts(match), ","); got != want {
			t.Errorf("ruleHosts(%q) = %q, want %q", match, got, want)
		}
	}
}

func TestRoutesAndTLS(t *testing.T) {
	_, kc := NewFakeKube(t)
	snap := (&Collector{Kube: kc}).Collect(context.Background())
	for _, e := range snap.Errors {
		if strings.HasPrefix(e, "ingressroutes") {
			t.Errorf("collect: %s", e)
		}
	}
	if len(snap.Routes) != 3 {
		t.Fatalf("routes: %+v", snap.Routes)
	}
	admin, status, web := snap.Routes[0], snap.Routes[1], snap.Routes[2]
	if strings.Join(admin.Hosts, ",") != "admin.example.org,ops.example.org" || admin.CertResolver != "letsencrypt" || !admin.TLS ||
		strings.Join(admin.Services, ",") != "api:http" {
		t.Errorf("admin: %+v", admin)
	}
	if web.TLS != true || web.TLSSecret != "" || strings.Join(web.EntryPoints, ",") != "websecure" || status.TLS {
		t.Errorf("web %+v, status %+v", web, status)
	}
	if in := snap.Ingresses[0]; strings.Join(in.TLSSecrets, ",") != "api-tls" || strings.Join(in.TLSHosts, ",") != "demo.example.org" {
		t.Errorf("ingress TLS: %+v", in)
	}
	// A cluster without Traefik has no routes, and that is no error.
	f := &fakekube.Server{Forbid: []string{"/apis/traefik.io/v1alpha1/ingressroutes"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	snap = (&Collector{Kube: kube.New(srv.URL, fakekube.Token, false)}).Collect(context.Background())
	if !slices.ContainsFunc(snap.Errors, func(e string) bool { return strings.HasPrefix(e, "ingressroutes") }) {
		t.Errorf("a refused list is an error: %v", snap.Errors)
	}
}

func TestUnlimited(t *testing.T) {
	for spec, want := range map[string]string{
		`{"containers":[{"name":"a","resources":{"limits":{"cpu":"1","memory":"1Gi"}}}]}`:    "",
		`{"containers":[{"name":"a","resources":{"limits":{"memory":"1Gi"}}},{"name":"b"}]}`: "memory",
		`{"containers":[{"name":"a"}]}`: "",
		`{"containers":[{"name":"a","resources":{"limits":{"cpu":"1","memory":"1Gi"}}}],"initContainers":[{"name":"i"}]}`:                          "",
		`{"containers":[{"name":"a","resources":{"limits":{"cpu":"1","memory":"1Gi"}}}],"initContainers":[{"name":"s","restartPolicy":"Always"}]}`: "cpu,memory",
	} {
		p := decodeAs[kube.Pod](t, `{"spec":`+spec+`}`)
		if got := strings.Join(unlimited(p), ","); got != want {
			t.Errorf("%s: %q, want %q", spec, got, want)
		}
	}
}

// What runs, for an image registry to keep: the images of a pod's
// containers, the digests the kubelet pulled them by, and a CronJob's.
func TestRunningImages(t *testing.T) {
	var p kube.Pod
	d := "sha256:" + strings.Repeat("b", 64)
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"web-1","namespace":"shop"},
		"spec":{"initContainers":[{"name":"init","image":"registry.example.org/shop/init:1"}],
			"containers":[{"name":"web","image":"registry.example.org/shop/web:1.4"},{"name":"side","image":"registry.example.org/shop/web:1.4"}]},
		"status":{"phase":"Running","containerStatuses":[{"name":"web","ready":true,"imageID":"docker-pullable://registry.example.org/shop/web@`+d+`"},
			{"name":"side","ready":true,"imageID":"docker-pullable://registry.example.org/shop/web@`+d+`"}]}}`), &p); err != nil {
		t.Fatal(err)
	}
	out := toPod(p)
	if !reflect.DeepEqual(out.Images, []string{"registry.example.org/shop/init:1", "registry.example.org/shop/web:1.4"}) ||
		!reflect.DeepEqual(out.ImageIDs, []string{"docker-pullable://registry.example.org/shop/web@" + d}) {
		t.Errorf("the pod's images: %v %v", out.Images, out.ImageIDs)
	}
	var cj kube.CronJob
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"report","namespace":"shop"},"spec":{"schedule":"0 1 * * *",
		"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"report","image":"registry.example.org/shop/report:2"}]}}}}}}`), &cj); err != nil {
		t.Fatal(err)
	}
	if got := toCronJob(cj).Images; !reflect.DeepEqual(got, []string{"registry.example.org/shop/report:2"}) {
		t.Errorf("the CronJob's images: %v", got)
	}
}

// The images of init containers are told of too, each once: with no pod to
// be seen, of a workload scaled to zero or a CronJob between its runs,
// nothing else keeps them in the registry.
func TestInitImages(t *testing.T) {
	const template = `{"spec":{"initContainers":[{"name":"wait","image":"registry.example.org/shop/wait:1"},
		{"name":"migrate","image":"registry.example.org/shop/migrate:3"},{"name":"wait-too","image":"registry.example.org/shop/wait:1"}],
		"containers":[{"name":"web","image":"registry.example.org/shop/web:1.4"}]}}`
	want := []string{"registry.example.org/shop/wait:1", "registry.example.org/shop/migrate:3"}
	var r kube.Replicated
	var d kube.DaemonSet
	var cj kube.CronJob
	for text, into := range map[string]any{
		`{"spec":{"replicas":0,"template":` + template + `}}`:                                    &r,
		`{"spec":{"template":` + template + `}}`:                                                 &d,
		`{"spec":{"schedule":"0 1 * * *","jobTemplate":{"spec":{"template":` + template + `}}}}`: &cj,
	} {
		if err := json.Unmarshal([]byte(text), into); err != nil {
			t.Fatal(err)
		}
	}
	for what, got := range map[string][]string{
		"a Deployment's": replicatedWorkload("Deployment", r).InitImages, "a DaemonSet's": daemonSetWorkload(d).InitImages, "a CronJob's": toCronJob(cj).InitImages,
	} {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s init images: %v", what, got)
		}
	}
}

func TestIngressBackends(t *testing.T) {
	var in kube.Ingress
	raw := `{"metadata": {"namespace": "shop", "name": "web"}, "spec": {
		"defaultBackend": {"service": {"name": "fallback", "port": {"name": "http"}}},
		"rules": [{"host": "shop.example.org", "http": {"paths": [
			{"path": "/", "backend": {"service": {"name": "web", "port": {"number": 80}}}},
			{"path": "/static", "backend": {"resource": {"apiGroup": "k8s.example.com", "kind": "StorageBucket", "name": "assets"}}}]}}]}}`
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	want := []protocol.IngressRule{
		{Host: "shop.example.org", Path: "/", Backend: "web:80"},
		{Host: "shop.example.org", Path: "/static"},
		{Backend: "fallback:http", Default: true},
	}
	if got := toIngress(in).Rules; !reflect.DeepEqual(got, want) {
		t.Errorf("rules = %+v, want %+v", got, want)
	}
}

// Without the nodes there is no kubelet to ask: how full the volumes are is
// not known, and that is said until they are asked again.
func TestVolumeStatsWithoutTheNodes(t *testing.T) {
	f, kc := NewFakeKube(t)
	now := time.Now()
	c := &Collector{Kube: kc, VolumeStats: true, Now: func() time.Time { return now }}
	f.Forbid = []string{"/api/v1/nodes"}
	if snap := c.Collect(context.Background()); !snap.Missed("volume stats") {
		t.Errorf("no node to ask: %v", snap.Errors)
	}
	f.Forbid = nil
	now = now.Add(10 * time.Second)
	if snap := c.Collect(context.Background()); snap.VolumeClaims[0].CapacityBytes == 0 && !snap.Missed("volume stats") {
		t.Errorf("not asked yet: %v", snap.Errors)
	}
	now = now.Add(2 * time.Minute)
	if snap := c.Collect(context.Background()); snap.VolumeClaims[0].CapacityBytes == 0 || len(snap.Errors) != 0 {
		t.Errorf("asked again: %v %+v", snap.Errors, snap.VolumeClaims[0])
	}
}

// The claims a pod mounts say which disks are a database's.
func TestPodClaims(t *testing.T) {
	var p kube.Pod
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"pg-0","namespace":"shop"},"spec":{"containers":[{"name":"pg","image":"postgres:16"}],"volumes":[
		{"name":"data","persistentVolumeClaim":{"claimName":"data-pg-0"}},{"name":"again","persistentVolumeClaim":{"claimName":"data-pg-0","readOnly":true}},
		{"name":"scratch","ephemeral":{"volumeClaimTemplate":{"spec":{"accessModes":["ReadWriteOnce"]}}}},
		{"name":"conf","configMap":{"name":"pg"}},{"name":"tmp","emptyDir":{}}]},"status":{"phase":"Running"}}`), &p); err != nil {
		t.Fatal(err)
	}
	if got := toPod(p).Claims; !reflect.DeepEqual(got, []string{"data-pg-0", "pg-0-scratch"}) {
		t.Errorf("claims %v", got)
	}
}
