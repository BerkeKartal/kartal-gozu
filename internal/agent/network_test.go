package agent

import (
	"context"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

func TestTraefikArgs(t *testing.T) {
	helm := `{"spec":{"containers":[{"name":"traefik","args":[
		"--entryPoints.web.address=:8000/tcp","--entryPoints.websecure.address=:8443/tcp","--entryPoints.websecure.asDefault=true",
		"--entrypoints.dns.address=0.0.0.0:53/udp","--providers.kubernetescrd","--providers.kubernetescrd.namespaces=a, b",
		"--providers.kubernetesingress.ingressClass=traefik-int"],
		"ports":[{"containerPort":8000,"hostPort":80},{"containerPort":53,"hostPort":53,"protocol":"UDP"},{"containerPort":8443}]}]}}`
	got := traefikOf(decodeAs[kube.PodTemplate](t, helm))
	want := &protocol.Traefik{
		EntryPoints: []protocol.EntryPoint{
			{Name: "web", Port: 8000, Protocol: "tcp", HostPort: 80},
			{Name: "websecure", Port: 8443, Protocol: "tcp", Default: true},
			{Name: "dns", Port: 53, Protocol: "udp", HostPort: 53},
		},
		CRD: true, CRDNamespaces: []string{"a", "b"}, Ingress: true, IngressClass: "traefik-int",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("helm:\n got %+v\nwant %+v", got, want)
	}

	for name, c := range map[string]struct {
		spec         string
		crd, ingress bool
	}{
		// Providers not named: both taken to run.
		"unnamed":  {`{"args":["--entrypoints.web.address=:80"]}`, true, true},
		"crd only": {`{"command":["traefik","--entrypoints.web.address=:80","--providers.kubernetescrd=true"]}`, true, false},
		"crd off":  {`{"args":["--entrypoints.web.address=:80","--providers.kubernetescrd=false","--providers.kubernetesingress"]}`, false, true},
		// An option of its own with a dot still turns the provider on.
		"dotted": {`{"args":["--entrypoints.web.address=:80","--providers.kubernetescrd","--providers.kubernetesingress.ingressendpoint.publishedservice=kube-system/traefik"]}`, true, true},
	} {
		tr := traefikOf(decodeAs[kube.PodTemplate](t, `{"spec":{"containers":[`+c.spec+`]}}`))
		if tr == nil || tr.CRD != c.crd || tr.Ingress != c.ingress || tr.EntryPoints[0].Port != 80 {
			t.Errorf("%s: %+v", name, tr)
		}
	}
	// On the node's network, its entry points are the nodes' ports.
	if tr := traefikOf(decodeAs[kube.PodTemplate](t, `{"spec":{"hostNetwork":true,"containers":[{"args":["--entrypoints.web.address=:80"]}]}}`)); tr == nil || !tr.HostNetwork {
		t.Errorf("host network: %+v", tr)
	}
	// Another app, and a Traefik set up from a file.
	for _, spec := range []string{`{"args":["--port=80"]}`, `{"args":["--configFile=/etc/traefik/traefik.yml"]}`} {
		if tr := traefikOf(decodeAs[kube.PodTemplate](t, `{"spec":{"containers":[`+spec+`]}}`)); tr != nil {
			t.Errorf("%s: %+v", spec, tr)
		}
	}
}

func TestAddEndpoints(t *testing.T) {
	// A dual-stack Service has a slice per address family, with the same pods.
	slice := func(ip string) kube.EndpointSlice {
		return decodeAs[kube.EndpointSlice](t, `{"endpoints":[
			{"addresses":["`+ip+`"],"targetRef":{"kind":"Pod","name":"web-1"},"nodeName":"n1"},
			{"addresses":["`+ip+`9"],"conditions":{"ready":false},"targetRef":{"kind":"Pod","name":"web-2"}}],
			"ports":[{"name":"http","port":8080}]}`)
	}
	services := []protocol.Service{{Namespace: "a", Name: "web", Ports: []protocol.ServicePort{{Name: "http", Port: 80}, {Name: "metrics", Port: 9100}}}}
	addEndpoints(services, map[string][]kube.EndpointSlice{"a/web": {slice("10.0.0.1"), slice("fd00::1")}})
	want := []protocol.Endpoint{{Pod: "web-1", IP: "10.0.0.1", Node: "n1", Ready: true}, {Pod: "web-2", IP: "10.0.0.19"}}
	if s := services[0]; !reflect.DeepEqual(s.Endpoints, want) || s.Ports[0].EndpointPort != 8080 || s.Ports[1].EndpointPort != 0 {
		t.Errorf("service: %+v", s)
	}
}

func TestNetworkCollect(t *testing.T) {
	srv := httptest.NewServer(&fakekube.Server{Extra: 6, Network: true})
	defer srv.Close()
	snap := (&Collector{Kube: kube.New(srv.URL, fakekube.Token, false)}).Collect(context.Background())
	if len(snap.Errors) != 0 || !snap.EndpointsKnown {
		t.Fatalf("errors %v, endpoints known %v", snap.Errors, snap.EndpointsKnown)
	}
	workload := func(ns, name string) protocol.Workload {
		i := slices.IndexFunc(snap.Workloads, func(w protocol.Workload) bool { return w.Namespace == ns && w.Name == name })
		if i < 0 {
			t.Fatalf("no workload %s/%s", ns, name)
		}
		return snap.Workloads[i]
	}
	if tr := workload("traefik", "traefik").Traefik; tr == nil || len(tr.EntryPoints) != 4 || tr.EntryPoints[3].Protocol != "udp" || !tr.CRD || !tr.Ingress {
		t.Errorf("traefik: %+v", tr)
	}
	if tr := workload("traefik", "traefik-internal").Traefik; tr == nil || tr.EntryPoints[0].HostPort != 9443 || strings.Join(tr.CRDNamespaces, ",") != "team-01" || tr.Ingress {
		t.Errorf("internal: %+v", tr)
	}
	if workload("team-01", "web").Traefik != nil {
		t.Error("the team's web is no Traefik")
	}
	service := func(ns, name string) protocol.Service {
		i := slices.IndexFunc(snap.Services, func(s protocol.Service) bool { return s.Namespace == ns && s.Name == name })
		if i < 0 {
			t.Fatalf("no service %s/%s", ns, name)
		}
		return snap.Services[i]
	}
	if s := service("traefik", "traefik"); strings.Join(s.ExternalIPs, ",") != "203.0.113.10" || s.Ports[1].EndpointPort != 8443 {
		t.Errorf("traefik service: %+v", s)
	}
	if s := service("team-03", "web"); len(s.Endpoints) != 3 || s.Endpoints[2].Ready {
		t.Errorf("a crash-looping replica is no ready endpoint: %+v", s.Endpoints)
	}
	if s := service("team-06", "oracle"); s.ExternalName != "oracle.db.example.org" {
		t.Errorf("oracle: %+v", s)
	}
	if s := service("team-06", "mssql"); len(s.Endpoints) != 1 || s.Endpoints[0].Pod != "" || s.Endpoints[0].IP != "10.20.0.15" {
		t.Errorf("mssql: %+v", s)
	}
	kinds := map[string]int{}
	for _, r := range snap.Routes {
		kinds[r.Kind]++
		if r.Kind == protocol.KindIngressRouteTCP && (r.Rules[0].Match != "HostSNI(`*`)" || r.Rules[0].Services[0].Port != "5432" || len(r.Hosts) != 0) {
			t.Errorf("tcp route: %+v", r)
		}
	}
	if kinds[protocol.KindIngressRoute] != 3+6+3 || kinds[protocol.KindIngressRouteTCP] != 1 || kinds[protocol.KindIngressRouteUDP] != 1 {
		t.Errorf("routes by kind: %v", kinds)
	}
	i := slices.IndexFunc(snap.Ingresses, func(in protocol.Ingress) bool { return in.Name == "legacy" })
	if i < 0 || strings.Join(snap.Ingresses[i].EntryPoints, ",") != "web" {
		t.Errorf("legacy ingress: %+v", snap.Ingresses)
	}
}

func TestEndpointsForbidden(t *testing.T) {
	// An agent without the RBAC to read them: not known, rather than none.
	srv := httptest.NewServer(&fakekube.Server{Forbid: []string{"/endpointslices"}})
	defer srv.Close()
	snap := (&Collector{Kube: kube.New(srv.URL, fakekube.Token, false)}).Collect(context.Background())
	if snap.EndpointsKnown || len(snap.Services) != 1 || snap.Services[0].Endpoints != nil {
		t.Errorf("known %v, services %+v", snap.EndpointsKnown, snap.Services)
	}
	if !slices.ContainsFunc(snap.Errors, func(e string) bool { return strings.HasPrefix(e, "endpointslices:") }) {
		t.Errorf("errors: %v", snap.Errors)
	}
}
