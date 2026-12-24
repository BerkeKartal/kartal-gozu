package found

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

const gib = 1 << 30

func pod(ns, name, owner string, images ...string) protocol.Pod {
	return protocol.Pod{Namespace: ns, Name: name, Owner: owner, Images: images, Phase: "Running", Ready: 1, Total: 1, Node: "n1", IP: "10.0.0." + fmt.Sprint(len(name))}
}

func svc(ns, name string, ports []protocol.ServicePort, pods ...string) protocol.Service {
	s := protocol.Service{Namespace: ns, Name: name, Type: "ClusterIP", ClusterIP: "10.96.0.1", Ports: ports}
	for _, p := range pods {
		s.Endpoints = append(s.Endpoints, protocol.Endpoint{Pod: p, Ready: true})
	}
	return s
}

func port(name string, port, to int32) []protocol.ServicePort {
	return []protocol.ServicePort{{Name: name, Port: port, EndpointPort: to, Protocol: "TCP"}}
}

// said is what was found, in short.
func said(ws []Workload) string {
	var out []string
	for _, w := range ws {
		s := fmt.Sprintf("%s/%s %s %s:%d %d/%d", w.Namespace, w.Name, w.Product, w.Service, w.Port, w.Ready, w.Pods)
		if w.Endpoint != "" {
			s += " " + w.Endpoint
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func TestDatabases(t *testing.T) {
	pg := port("postgres", 5432, 5432)
	for _, c := range []struct {
		name string
		snap protocol.Snapshot
		want string
	}{
		{"none", protocol.Snapshot{}, ""},
		{"a Deployment, from a mirror", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "pg-1", "Deployment/pg", "registry.example.org:5000/library/postgres:16-alpine@sha256:abc")},
			Services: []protocol.Service{svc("shop", "pg", port("", 5432, 5432), "pg-1")},
		}, "shop/pg PostgreSQL pg:5432 1/1"},
		{"an app that waits for its database with psql", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "web-1", "Deployment/web", "postgres:16", "shop/web:1")},
			Services: []protocol.Service{svc("shop", "web", port("http", 80, 8080), "web-1")},
		}, ""},
		{"the dump of a Job, a pod that ended, one that was evicted", protocol.Snapshot{
			Pods: []protocol.Pod{pod("shop", "dump-1", "Job/dump", "postgres:16"), {Namespace: "shop", Name: "pg-0", Owner: "Deployment/pg", Images: []string{"postgres:16"}, Phase: "Failed", Reason: "Evicted"},
				{Namespace: "shop", Name: "once", Images: []string{"postgres:16"}, Phase: "Succeeded"}},
			Services: []protocol.Service{svc("shop", "pg", pg, "dump-1", "pg-0", "once")},
		}, ""},
		{"an evicted pod's place was taken", protocol.Snapshot{
			Pods: []protocol.Pod{{Namespace: "shop", Name: "pg-0", Owner: "Deployment/pg", Images: []string{"postgres:16"}, Phase: "Failed", Reason: "Evicted"},
				pod("shop", "pg-1", "Deployment/pg", "postgres:16")},
			Services: []protocol.Service{svc("shop", "pg", pg, "pg-1")},
		}, "shop/pg PostgreSQL pg:5432 1/1"},
		{"tools with its name", protocol.Snapshot{
			Pods: []protocol.Pod{pod("m", "e-1", "Deployment/e", "prometheuscommunity/postgres-exporter:v0.15"), pod("m", "o-1", "Deployment/o", "ghcr.io/zalando/postgres-operator:v1"),
				pod("m", "r-1", "Deployment/r", "postgrest/postgrest"), pod("m", "p-1", "Deployment/p", "bitnami/pgpool:4")},
			Services: []protocol.Service{svc("m", "all", pg, "e-1", "o-1", "r-1", "p-1")},
		}, ""},
		{"beside its exporter", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "pg-0", "StatefulSet/pg", "bitnami/postgres-exporter:1", "bitnami/postgresql:17")},
			Services: []protocol.Service{svc("shop", "pg-metrics", port("metrics", 9187, 9187), "pg-0"), svc("shop", "pg", port("tcp-postgresql", 5432, 5432), "pg-0")},
		}, "shop/pg PostgreSQL pg:5432 1/1"},
		{"where is written comes first", protocol.Snapshot{
			Pods: []protocol.Pod{pod("shop", "db-1", "Cluster/db", "ghcr.io/cloudnative-pg/postgresql:16.2"), pod("shop", "db-2", "Cluster/db", "ghcr.io/cloudnative-pg/postgresql:16.2")},
			Services: []protocol.Service{svc("shop", "db-r", pg, "db-1", "db-2"), svc("shop", "db-ro", pg, "db-2"),
				{Namespace: "shop", Name: "db", ClusterIP: "None", Ports: pg, Endpoints: []protocol.Endpoint{{Pod: "db-1"}}}, svc("shop", "db-rw", pg, "db-1")},
		}, "shop/db PostgreSQL db-rw:5432 2/2"},
		{"at another port, by its name", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "geo-0", "StatefulSet/geo", "postgis/postgis:16-3.4")},
			Services: []protocol.Service{svc("shop", "geo", port("postgresql", 6000, 6001), "geo-0")},
		}, "shop/geo PostgreSQL geo:6000 1/1"},
		{"one that does not start has no address yet", protocol.Snapshot{
			Pods:     []protocol.Pod{{Namespace: "shop", Name: "pg-1", Owner: "Deployment/pg", Images: []string{"postgres:16"}, Phase: "Pending", Reason: "Unschedulable", Total: 1}},
			Services: []protocol.Service{{Namespace: "shop", Name: "pg", Type: "ClusterIP", Ports: []protocol.ServicePort{{Port: 5432, TargetPort: "5432", Protocol: "TCP"}}}},
		}, "shop/pg PostgreSQL pg:5432 0/1"},
		{"nor does its Service have to be named as it is", protocol.Snapshot{
			Pods: []protocol.Pod{{Namespace: "shop", Name: "orders-1", Owner: "Deployment/orders", Images: []string{"postgres:16"}, Phase: "Pending", Total: 1}},
			Services: []protocol.Service{{Namespace: "shop", Name: "orders-db", Type: "ClusterIP", Ports: pg}, {Namespace: "shop", Name: "ordersdb", Type: "ClusterIP", Ports: pg},
				{Namespace: "shop", Name: "orders", Type: "ExternalName", ExternalName: "db.example.org", Ports: pg}},
		}, "shop/orders PostgreSQL orders-db:5432 0/1"},
		{"a Service that leads nowhere is not taken where another leads to it", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "pg-1", "Deployment/pg", "postgres:16")},
			Services: []protocol.Service{{Namespace: "shop", Name: "pg-primary", Type: "ClusterIP", Ports: pg}, svc("shop", "pg-main", pg, "pg-1")},
		}, "shop/pg PostgreSQL pg-main:5432 1/1"},
		{"a Service that leads to others is not a waiting server's", protocol.Snapshot{
			Pods:     []protocol.Pod{{Namespace: "shop", Name: "orders-1", Owner: "Deployment/orders", Images: []string{"postgres:16"}, Phase: "Pending", Total: 1}, pod("shop", "odb-1", "StatefulSet/orders-db", "postgres:16")},
			Services: []protocol.Service{svc("shop", "orders-db", pg, "odb-1")},
		}, "shop/orders-db PostgreSQL orders-db:5432 1/1"},
		{"the namespaces are apart", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("test", "pg-1", "Deployment/pg", "postgres:18"), pod("dev", "pg-1", "Deployment/pg", "postgres:18")},
			Services: []protocol.Service{svc("test", "pg", pg, "pg-1"), svc("dev", "pg", pg, "pg-1")},
		}, "dev/pg PostgreSQL pg:5432 1/1\ntest/pg PostgreSQL pg:5432 1/1"},
		{"the old one goes while the new one starts", protocol.Snapshot{
			Pods: []protocol.Pod{{Namespace: "shop", Name: "pg-old", Owner: "Deployment/pg", Images: []string{"postgres:16"}, Phase: "Running", Terminating: true, Ready: 1, Total: 1},
				{Namespace: "shop", Name: "pg-new", Owner: "Deployment/pg", Images: []string{"postgres:17"}, Phase: "Running", Total: 1}},
			Services: []protocol.Service{svc("shop", "pg", pg, "pg-old", "pg-new")},
		}, "shop/pg PostgreSQL pg:5432 0/1"},
		{"a name for a database outside", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "psql-1", "Deployment/psql", "postgres:16")},
			Services: []protocol.Service{{Namespace: "shop", Name: "psql", Type: "ExternalName", ExternalName: "db.example.org", Ports: pg}},
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := said(Databases(&c.snap)); got != c.want {
				t.Errorf("found:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
	if got := Databases(nil); got != nil {
		t.Errorf("an agent that said nothing yet: %v", got)
	}
}

func TestStores(t *testing.T) {
	minioPorts := []protocol.ServicePort{{Name: "console", Port: 9001, EndpointPort: 9001, Protocol: "TCP"}, {Name: "api", Port: 9000, EndpointPort: 9000, Protocol: "TCP"}}
	weed := "chrislusf/seaweedfs:4.52"
	for _, c := range []struct {
		name string
		snap protocol.Snapshot
		want string
	}{
		{"MinIO, not its console", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("docs", "minio-1", "Deployment/minio", "cgr.dev/chainguard/minio:latest")},
			Services: []protocol.Service{svc("docs", "minio-console", port("console", 9001, 9001), "minio-1"), svc("docs", "minio", minioPorts, "minio-1")},
		}, "docs/minio MinIO minio:9000 1/1 http://minio.docs.svc:9000"},
		{"MinIO's operator serves TLS", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("docs", "t-pool-0-0", "StatefulSet/t-pool-0", "minio/minio:R", "minio/operator-sidecar:1")},
			Services: []protocol.Service{svc("docs", "minio", port("https-minio", 443, 9000), "t-pool-0-0")},
		}, "docs/t-pool-0 MinIO minio:443 1/1 https://minio.docs.svc"},
		{"of SeaweedFS, the part that speaks S3", protocol.Snapshot{
			Pods: []protocol.Pod{pod("docs", "weed-master-0", "StatefulSet/weed-master", weed), pod("docs", "weed-s3-1", "Deployment/weed-s3", weed)},
			Services: []protocol.Service{svc("docs", "weed-master", port("master", 9333, 9333), "weed-master-0"),
				svc("docs", "weed-s3", port("s3", 80, 8333), "weed-s3-1")},
		}, "docs/weed-s3 SeaweedFS weed-s3:80 1/1 http://weed-s3.docs.svc"},
		{"of Ceph, the gateway", protocol.Snapshot{
			Pods: []protocol.Pod{pod("rook-ceph", "a", "Deployment/rook-ceph-mgr-a", "quay.io/ceph/ceph:v19"), pod("rook-ceph", "bb", "Deployment/rook-ceph-rgw-store-a", "quay.io/ceph/ceph:v19")},
			Services: []protocol.Service{svc("rook-ceph", "rook-ceph-mgr-dashboard", port("http", 7000, 7000), "a"),
				svc("rook-ceph", "rook-ceph-rgw-store", port("http", 80, 8080), "bb")},
		}, "rook-ceph/rook-ceph-rgw-store-a Ceph RGW rook-ceph-rgw-store:80 1/1 http://rook-ceph-rgw-store.rook-ceph.svc"},
		{"an app with MinIO's client", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("docs", "web-1", "Deployment/web", "minio/mc:latest", "docs/web:1")},
			Services: []protocol.Service{svc("docs", "web", port("api", 9000, 9000), "web-1")},
		}, ""},
		{"a database is none", protocol.Snapshot{
			Pods:     []protocol.Pod{pod("shop", "pg-1", "Deployment/pg", "postgres:16")},
			Services: []protocol.Service{svc("shop", "pg", port("postgres", 5432, 5432), "pg-1")},
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := said(Stores(&c.snap)); got != c.want {
				t.Errorf("found:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

func TestWhatItUses(t *testing.T) {
	use := func(cpu, mem int64) *protocol.Resources {
		return &protocol.Resources{CPUMilli: cpu, MemoryBytes: mem}
	}
	a := pod("shop", "pg-0", "StatefulSet/pg", "postgres:16")
	a.Usage, a.Limits, a.Unlimited, a.Claims = use(100, gib), use(0, 2*gib), []string{"cpu"}, []string{"data-pg-0", "shared"}
	b := pod("shop", "pg-1", "StatefulSet/pg", "postgres:16")
	b.Usage, b.Limits, b.Claims, b.Node, b.Ready, b.Reason = use(50, gib/2), use(500, 2*gib), []string{"data-pg-1", "shared"}, "n0", 0, "CrashLoopBackOff"
	snap := &protocol.Snapshot{Pods: []protocol.Pod{a, b},
		Services: []protocol.Service{svc("shop", "pg", port("", 5432, 5432), "pg-0", "pg-1"), svc("shop", "pg-replicas", port("", 5432, 5432), "pg-1")},
		VolumeClaims: []protocol.VolumeClaim{{Namespace: "shop", Name: "data-pg-0", Capacity: "20Gi", UsedBytes: 7 * gib, CapacityBytes: 20 * gib, InodesUsed: 9, Inodes: 10},
			{Namespace: "other", Name: "data-pg-1", Capacity: "1Gi"}, {Namespace: "shop", Name: "shared", Capacity: "5Gi"}},
	}
	got := Databases(snap)
	if len(got) != 1 {
		t.Fatalf("found %s", said(got))
	}
	w := got[0]
	if !reflect.DeepEqual(w.Usage, use(150, gib+gib/2)) || !reflect.DeepEqual(w.Limits, use(0, 4*gib)) || w.Ready != 1 || w.Pods != 2 || w.Reason != "CrashLoopBackOff" {
		t.Errorf("uses %+v of %+v, %d/%d %s", w.Usage, w.Limits, w.Ready, w.Pods, w.Reason)
	}
	if want := []Volume{{Name: "data-pg-0", Capacity: "20Gi", UsedBytes: 7 * gib, CapacityBytes: 20 * gib, InodesUsed: 9, Inodes: 10}, {Name: "data-pg-1"}, {Name: "shared", Capacity: "5Gi"}}; !reflect.DeepEqual(w.Volumes, want) {
		t.Errorf("volumes %+v, want %+v", w.Volumes, want)
	}
	if !reflect.DeepEqual(w.Nodes, []string{"n0", "n1"}) {
		t.Errorf("nodes %v", w.Nodes)
	}
	if !w.ServedBy("pg") || !w.ServedBy("pg-replicas") || w.ServedBy("other") {
		t.Error("the Services that lead to it are not told apart from others")
	}
	for host, want := range map[string]bool{"pg.shop.svc:5432": true, "pg.shop": true, "PG.shop.svc.cluster.local.": true, "pg-replicas.shop.svc": true,
		"pg.other.svc": false, "pg": false, "pg.shop.example.org": false, "": false} {
		if w.At(host) != want {
			t.Errorf("At(%q) is %v", host, !want)
		}
	}
}

// A server that runs and is not ready yet gives no reason that is none.
func TestWhyNotReady(t *testing.T) {
	for _, c := range []struct{ phase, reason, want string }{
		{"Running", "", ""}, {"Running", "CrashLoopBackOff", "CrashLoopBackOff"}, {"Pending", "", "Pending"}, {"Pending", "Unschedulable", "Unschedulable"},
	} {
		got := Databases(&protocol.Snapshot{
			Pods:     []protocol.Pod{{Namespace: "shop", Name: "pg-1", Owner: "Deployment/pg", Images: []string{"postgres:16"}, Phase: c.phase, Reason: c.reason, Total: 1}},
			Services: []protocol.Service{svc("shop", "pg", port("", 5432, 5432), "pg-1")},
		})
		if len(got) != 1 || got[0].Reason != c.want {
			t.Errorf("%s %q: %+v", c.phase, c.reason, got)
		}
	}
}
