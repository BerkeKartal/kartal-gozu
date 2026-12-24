package fakekube

import (
	"encoding/json"
	"fmt"
)

// sliceAPI is what backs the demo namespace's api Service: its one pod,
// which is not ready.
const sliceAPI = `{"metadata":{"name":"api-x7k2p","namespace":"demo","labels":{"kubernetes.io/service-name":"api"}},
	"addressType":"IPv4",
	"endpoints":[{"addresses":["10.0.0.5"],"conditions":{"ready":false},"nodeName":"worker1",
		"targetRef":{"kind":"Pod","name":"api-7c9f-abcde","namespace":"demo"}}],
	"ports":[{"name":"http","port":8080,"protocol":"TCP"},{"name":"https","port":8443,"protocol":"TCP"}]}`

// object turns a fixture written as Go values into the JSON the API
// server would send.
func object(v map[string]any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

type obj = map[string]any
type arr = []any

// endpoint is one address of an EndpointSlice; a pod's when pod is set.
func endpoint(ns, pod, ip, node string, ready bool) obj {
	e := obj{"addresses": arr{ip}, "conditions": obj{"ready": ready}}
	if node != "" {
		e["nodeName"] = node
	}
	if pod != "" {
		e["targetRef"] = obj{"kind": "Pod", "name": pod, "namespace": ns}
	}
	return e
}

func slice(ns, service string, endpoints arr, ports ...obj) string {
	return object(obj{
		"metadata":    obj{"name": service + "-" + "s1", "namespace": ns, "labels": obj{"kubernetes.io/service-name": service}},
		"addressType": "IPv4", "endpoints": endpoints, "ports": ports,
	})
}

func service(ns, name string, spec obj) string {
	return object(obj{"metadata": obj{"name": name, "namespace": ns, "creationTimestamp": "2026-09-10T10:00:00Z"}, "spec": spec})
}

// traefikRoute is one of Traefik's routes, of one rule.
func traefikRoute(ns, name string, entryPoints arr, match string, services arr, tls obj) string {
	rule := obj{"services": services}
	if match != "" {
		rule["match"] = match
	}
	spec := obj{"entryPoints": entryPoints, "routes": arr{rule}}
	if tls != nil {
		spec["tls"] = tls
	}
	return object(obj{"metadata": obj{"name": name, "namespace": ns, "creationTimestamp": "2026-09-12T10:00:00Z"}, "spec": spec})
}

func port(name string, number int, target any) obj {
	p := obj{"name": name, "port": number, "protocol": "TCP"}
	if target != nil {
		p["targetPort"] = target
	}
	return p
}

// network adds what the demo's network map draws: a Traefik in front of
// the teams' Services, and the ways a route can go wrong.
func (f *Server) network(e *extra) {
	e.namespaces = append(e.namespaces, `{"metadata":{"name":"traefik"},"status":{"phase":"Active"}}`)
	// The Traefik everything comes in through, behind a LoadBalancer, and
	// one more for a single team only, on a hostPort.
	traefik := func(name, hash string, base, replicas int, args arr, ports arr) {
		e.deployments = append(e.deployments, object(obj{
			"metadata": obj{"name": name, "namespace": "traefik", "creationTimestamp": "2026-09-05T10:00:00Z"},
			"spec": obj{"replicas": replicas, "template": obj{"spec": obj{"containers": arr{obj{
				"name": "traefik", "image": "traefik:v3.3.2", "args": args, "ports": ports,
				"readinessProbe": obj{"httpGet": obj{"path": "/ping", "port": 9000}}, "livenessProbe": obj{"httpGet": obj{"path": "/ping", "port": 9000}},
			}}}}},
			"status": obj{"readyReplicas": replicas, "updatedReplicas": replicas},
		}))
		for r := 1; r <= replicas; r++ {
			pod := fmt.Sprintf("%s-%s-%d", name, hash, r)
			node := []string{"cp1", "worker1"}[r%2]
			e.pods = append(e.pods, object(obj{
				"metadata": obj{"name": pod, "namespace": "traefik", "labels": obj{"app": name, "pod-template-hash": hash},
					"ownerReferences": arr{obj{"kind": "ReplicaSet", "name": name + "-" + hash, "controller": true}}},
				"spec": obj{"nodeName": node, "containers": arr{obj{"name": "traefik", "image": "traefik:v3.3.2",
					"resources": obj{"requests": obj{"cpu": "100m", "memory": "128Mi"}, "limits": obj{"memory": "256Mi"}}}}},
				"status": obj{"phase": "Running", "podIP": fmt.Sprintf("10.1.100.%d", base+r), "startTime": "2026-09-25T08:00:00Z",
					"containerStatuses": arr{obj{"name": "traefik", "ready": true, "restartCount": 0, "state": obj{"running": obj{}}}}},
			}))
			e.podMetrics = append(e.podMetrics, fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"traefik"},"containers":[{"usage":{"cpu":"%dm","memory":"90Mi"}}]}`, pod, f.drift(40, r)))
		}
	}
	traefik("traefik", "6d4b", 0, 2, arr{
		"--entryPoints.web.address=:8000/tcp", "--entryPoints.websecure.address=:8443/tcp",
		"--entryPoints.web.asDefault=true", "--entryPoints.websecure.asDefault=true",
		"--entryPoints.postgres.address=:5432/tcp", "--entryPoints.statsd.address=:8125/udp",
		"--providers.kubernetescrd", "--providers.kubernetesingress",
	}, arr{
		obj{"name": "web", "containerPort": 8000}, obj{"name": "websecure", "containerPort": 8443},
		obj{"name": "postgres", "containerPort": 5432}, obj{"name": "statsd", "containerPort": 8125, "protocol": "UDP"},
	})
	traefik("traefik-internal", "7f2c", 10, 1, arr{
		"--entryPoints.internal.address=:9443/tcp", "--providers.kubernetescrd.namespaces=team-01",
	}, arr{obj{"name": "internal", "containerPort": 9443, "hostPort": 9443}})
	e.services = append(e.services, object(obj{
		"metadata": obj{"name": "traefik", "namespace": "traefik", "creationTimestamp": "2026-09-05T10:00:00Z"},
		"spec": obj{"type": "LoadBalancer", "clusterIP": "10.96.0.80", "selector": obj{"app": "traefik"}, "ports": arr{
			obj{"name": "web", "port": 80, "targetPort": "web", "nodePort": 30080, "protocol": "TCP"},
			obj{"name": "websecure", "port": 443, "targetPort": "websecure", "nodePort": 30443, "protocol": "TCP"},
			obj{"name": "postgres", "port": 5432, "targetPort": "postgres", "nodePort": 30432, "protocol": "TCP"},
		}},
		"status": obj{"loadBalancer": obj{"ingress": arr{obj{"ip": "203.0.113.10"}}}},
	}))
	e.slices = append(e.slices, slice("traefik", "traefik", arr{
		endpoint("traefik", "traefik-6d4b-1", "10.1.100.1", "worker1", true), endpoint("traefik", "traefik-6d4b-2", "10.1.100.2", "cp1", true),
	}, obj{"name": "web", "port": 8000}, obj{"name": "websecure", "port": 8443}, obj{"name": "postgres", "port": 5432}))

	https := obj{"certResolver": "letsencrypt"}
	for i := 1; i <= f.Extra; i++ {
		ns := fmt.Sprintf("team-%02d", i)
		broken := i%3 == 0
		// The team's web pods, as extra() makes them.
		var web arr
		for r := 1; r <= 3; r++ {
			node := []string{"cp1", "worker1"}[r%2]
			if i%2 == 0 {
				node = "worker1"
			}
			web = append(web, endpoint(ns, fmt.Sprintf("web-5d8c-%02d%d", i, r), fmt.Sprintf("10.1.%d.%d", i, r), node, !(broken && r == 3)))
		}
		e.services = append(e.services, service(ns, "web", obj{"type": "ClusterIP", "clusterIP": fmt.Sprintf("10.96.%d.10", i),
			"selector": obj{"app": "web"}, "ports": arr{port("http", 80, "http")}}))
		e.slices = append(e.slices, slice(ns, "web", web, obj{"name": "http", "port": 8080}))
		host := "Host(`" + ns + ".example.org`)"
		switch i {
		case 5:
			// A route left behind by a rename: its Service is gone.
			e.routes = append(e.routes, traefikRoute(ns, "web", arr{"websecure"}, host, arr{obj{"name": "web-v2", "port": 80}}, https))
		case 6:
			// A route to a port the Service does not have.
			e.routes = append(e.routes, traefikRoute(ns, "web", arr{"websecure"}, host, arr{obj{"name": "web", "port": 8080}}, https))
		default:
			e.routes = append(e.routes, traefikRoute(ns, "web", arr{"websecure"}, host+" && PathPrefix(`/`)", arr{obj{"name": "web", "port": 80}}, https))
		}
		switch i {
		case 1:
			// An API whose pods were all scaled away, and a page that only
			// the internal Traefik serves.
			e.services = append(e.services, service(ns, "api", obj{"type": "ClusterIP", "clusterIP": "10.96.1.11",
				"selector": obj{"app": "api"}, "ports": arr{port("http", 80, 8080)}}))
			e.slices = append(e.slices, slice(ns, "api", arr{}, obj{"name": "http", "port": 8080}))
			e.routes = append(e.routes, traefikRoute(ns, "api", arr{"websecure"}, "Host(`api."+ns+".example.org`)", arr{obj{"name": "api", "port": "http"}}, https))
			e.routes = append(e.routes, traefikRoute(ns, "admin", arr{"internal"}, "Host(`admin."+ns+".internal`)", arr{obj{"name": "web", "port": 80}}, obj{}))
		case 2:
			// An Ingress of the old site, one of its paths to nothing, and
			// statsd over UDP.
			e.ingresses = append(e.ingresses, object(obj{
				"metadata": obj{"name": "legacy", "namespace": ns, "creationTimestamp": "2026-09-08T10:00:00Z",
					"annotations": obj{"traefik.ingress.kubernetes.io/router.entrypoints": "web"}},
				"spec": obj{"ingressClassName": "traefik", "rules": arr{obj{"host": "old." + ns + ".example.org", "http": obj{"paths": arr{
					obj{"path": "/legacy", "pathType": "Prefix", "backend": obj{"service": obj{"name": "web", "port": obj{"number": 80}}}},
					obj{"path": "/shop", "pathType": "Prefix", "backend": obj{"service": obj{"name": "old-shop", "port": obj{"number": 80}}}},
				}}}}},
			}))
			e.services = append(e.services, service(ns, "statsd", obj{"type": "ClusterIP", "clusterIP": "10.96.2.12",
				"selector": obj{"app": "web"}, "ports": arr{obj{"port": 8125, "targetPort": 8125, "protocol": "UDP"}}}))
			e.slices = append(e.slices, slice(ns, "statsd", web, obj{"port": 8125, "protocol": "UDP"}))
			e.udpRoutes = append(e.udpRoutes, traefikRoute(ns, "statsd", arr{"statsd"}, "", arr{obj{"name": "statsd", "port": 8125}}, nil))
		case 3:
			// The team's pages straight on every node, past Traefik; and a
			// route that only a Traefik not watching the team would serve.
			e.services = append(e.services, service(ns, "web-nodeport", obj{"type": "NodePort", "clusterIP": "10.96.3.13",
				"selector": obj{"app": "web"}, "ports": arr{obj{"name": "http", "port": 80, "targetPort": "http", "nodePort": 30903, "protocol": "TCP"}}}))
			e.slices = append(e.slices, slice(ns, "web-nodeport", web, obj{"name": "http", "port": 8080}))
			e.routes = append(e.routes, traefikRoute(ns, "admin", arr{"internal"}, "Host(`admin."+ns+".internal`)", arr{obj{"name": "web", "port": 80}}, obj{}))
		case 4:
			// A database in the cluster, which Traefik opens over TCP.
			e.statefulsets = append(e.statefulsets, object(obj{
				"metadata": obj{"name": "postgres", "namespace": ns, "creationTimestamp": "2026-09-06T10:00:00Z"},
				"spec": obj{"replicas": 1, "template": obj{"spec": obj{"containers": arr{obj{"name": "postgres", "image": "postgres:16.4",
					"ports": arr{obj{"name": "postgres", "containerPort": 5432}}, "readinessProbe": obj{"exec": obj{"command": arr{"pg_isready"}}}}}}}},
				"status": obj{"readyReplicas": 1, "updatedReplicas": 1},
			}))
			e.pods = append(e.pods, object(obj{
				"metadata": obj{"name": "postgres-0", "namespace": ns, "labels": obj{"app": "postgres"},
					"ownerReferences": arr{obj{"kind": "StatefulSet", "name": "postgres", "controller": true}}},
				"spec": obj{"nodeName": "worker1", "volumes": arr{obj{"name": "data", "persistentVolumeClaim": obj{"claimName": "data"}}},
					"containers": arr{obj{"name": "postgres", "image": "postgres:16.4",
						"resources": obj{"requests": obj{"cpu": "250m", "memory": "512Mi"}, "limits": obj{"memory": "1Gi"}}}}},
				"status": obj{"phase": "Running", "podIP": "10.1.4.20", "startTime": "2026-09-22T08:00:00Z",
					"containerStatuses": arr{obj{"name": "postgres", "ready": true, "restartCount": 0, "state": obj{"running": obj{}}}}},
			}))
			e.podMetrics = append(e.podMetrics, fmt.Sprintf(`{"metadata":{"name":"postgres-0","namespace":%q},"containers":[{"usage":{"cpu":"%dm","memory":"400Mi"}}]}`, ns, f.drift(60, 4)))
			e.services = append(e.services, service(ns, "postgres", obj{"type": "ClusterIP", "clusterIP": "10.96.4.14",
				"selector": obj{"app": "postgres"}, "ports": arr{port("postgres", 5432, "postgres")}}))
			e.slices = append(e.slices, slice(ns, "postgres", arr{endpoint(ns, "postgres-0", "10.1.4.20", "worker1", true)}, obj{"name": "postgres", "port": 5432}))
			e.tcpRoutes = append(e.tcpRoutes, traefikRoute(ns, "postgres", arr{"postgres"}, "HostSNI(`*`)", arr{obj{"name": "postgres", "port": 5432}}, nil))
		case 5:
			// An S3 service in the cluster, with its console.
			e.deployments = append(e.deployments, object(obj{
				"metadata": obj{"name": "minio", "namespace": ns, "creationTimestamp": "2026-09-07T10:00:00Z"},
				"spec":     obj{"replicas": 1, "template": obj{"spec": obj{"containers": arr{obj{"name": "minio", "image": "quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z"}}}}},
				"status":   obj{"readyReplicas": 1, "updatedReplicas": 1, "availableReplicas": 1},
			}))
			e.pods = append(e.pods, object(obj{
				"metadata": obj{"name": "minio-6c9f7d5b8-x2k4p", "namespace": ns, "labels": obj{"app": "minio", "pod-template-hash": "6c9f7d5b8"},
					"ownerReferences": arr{obj{"kind": "ReplicaSet", "name": "minio-6c9f7d5b8", "controller": true}}},
				"spec": obj{"nodeName": "cp1", "volumes": arr{obj{"name": "data", "persistentVolumeClaim": obj{"claimName": "minio"}}},
					"containers": arr{obj{"name": "minio", "image": "quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z",
						"resources": obj{"requests": obj{"cpu": "100m", "memory": "256Mi"}, "limits": obj{"memory": "1Gi"}}}}},
				"status": obj{"phase": "Running", "podIP": "10.1.5.30", "startTime": "2026-09-22T08:00:00Z",
					"containerStatuses": arr{obj{"name": "minio", "ready": true, "restartCount": 0, "state": obj{"running": obj{}}}}},
			}))
			e.podMetrics = append(e.podMetrics, fmt.Sprintf(`{"metadata":{"name":"minio-6c9f7d5b8-x2k4p","namespace":%q},"containers":[{"usage":{"cpu":"%dm","memory":"310Mi"}}]}`, ns, f.drift(35, 5)))
			e.services = append(e.services, service(ns, "minio", obj{"type": "ClusterIP", "clusterIP": "10.96.5.15",
				"selector": obj{"app": "minio"}, "ports": arr{port("console", 9001, 9001), port("api", 9000, 9000)}}))
			e.slices = append(e.slices, slice(ns, "minio", arr{endpoint(ns, "minio-6c9f7d5b8-x2k4p", "10.1.5.30", "cp1", true)},
				obj{"name": "console", "port": 9001}, obj{"name": "api", "port": 9000}))
			e.pvcs = append(e.pvcs, fmt.Sprintf(`{"metadata":{"name":"minio","namespace":%q,"creationTimestamp":"2026-09-07T10:00:00Z"},
				"spec":{"storageClassName":"local","volumeName":"pv-%s-minio","accessModes":["ReadWriteOnce"]},
				"status":{"phase":"Bound","capacity":{"storage":"50Gi"}}}`, ns, ns))
			e.volumes = append(e.volumes, volumeUse{ns: ns, claim: "minio", node: "cp1", used: 31 * gib, capacity: 50 * gib, inodesUsed: 88_000, inodes: 3_276_800})
		case 6:
			// Databases outside the cluster: one by name, one by address.
			e.services = append(e.services, service(ns, "oracle", obj{"type": "ExternalName", "externalName": "oracle.db.example.org",
				"ports": arr{port("", 1521, 1521)}}))
			e.services = append(e.services, service(ns, "mssql", obj{"type": "ClusterIP", "clusterIP": "10.96.6.16",
				"ports": arr{port("", 1433, 1433)}}))
			e.slices = append(e.slices, slice(ns, "mssql", arr{endpoint(ns, "", "10.20.0.15", "", true)}, obj{"port": 1433}))
		}
	}
}
