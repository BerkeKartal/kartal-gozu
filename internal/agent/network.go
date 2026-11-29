package agent

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// maxEndpoints bounds what one Service reports of what backs it: a Service
// of thousands of pods is not looked at pod by pod.
const maxEndpoints = 1000

// endpointSlices lists the EndpointSlices of every scope by the Service each
// belongs to (namespace/name). It returns nil when a scope could not be
// read: a Service without pods would look like one whose pods went unread.
func (c *Collector) endpointSlices(ctx context.Context, fail func(string, error)) map[string][]kube.EndpointSlice {
	out := map[string][]kube.EndpointSlice{}
	for _, scope := range c.scopes() {
		items, err := kube.ListAll[kube.EndpointSlice](ctx, c.Kube, "/apis/discovery.k8s.io/v1"+scope+"/endpointslices", nil)
		if err != nil {
			fail("endpointslices", err)
			return nil
		}
		for _, s := range items {
			if svc := s.Metadata.Labels["kubernetes.io/service-name"]; svc != "" {
				key := s.Metadata.Namespace + "/" + svc
				out[key] = append(out[key], s)
			}
		}
	}
	return out
}

// addEndpoints tells each Service what backs it, from its EndpointSlices:
// each pod once (a dual-stack Service has a slice per address family), and
// the port each of the Service's ports reaches the pods on.
func addEndpoints(services []protocol.Service, slicesOf map[string][]kube.EndpointSlice) {
	for i := range services {
		s := &services[i]
		seen := map[string]bool{}
		for _, sl := range slicesOf[s.Namespace+"/"+s.Name] {
			for _, e := range sl.Endpoints {
				ep := protocol.Endpoint{Node: e.NodeName, Ready: e.Conditions.Ready == nil || *e.Conditions.Ready}
				if len(e.Addresses) > 0 {
					ep.IP = e.Addresses[0]
				}
				key := "ip:" + ep.IP
				if e.TargetRef != nil && e.TargetRef.Kind == "Pod" {
					ep.Pod = e.TargetRef.Name
					key = "pod:" + ep.Pod
				}
				if seen[key] || len(s.Endpoints) >= maxEndpoints {
					continue
				}
				seen[key] = true
				s.Endpoints = append(s.Endpoints, ep)
			}
			// A slice's ports carry the names of the Service's.
			for _, p := range sl.Ports {
				if p.Port == nil {
					continue
				}
				name := ""
				if p.Name != nil {
					name = *p.Name
				}
				for j := range s.Ports {
					if s.Ports[j].Name == name && s.Ports[j].EndpointPort == 0 {
						s.Ports[j].EndpointPort = *p.Port
					}
				}
			}
		}
		sort.Slice(s.Endpoints, func(a, b int) bool {
			x, y := s.Endpoints[a], s.Endpoints[b]
			if x.Pod != y.Pod {
				return x.Pod < y.Pod
			}
			return x.IP < y.IP
		})
	}
}

var (
	entryPointArg = regexp.MustCompile(`(?i)^--entrypoints\.([^.=]+)\.(address|asdefault)(?:=(.*))?$`)
	providerArg   = regexp.MustCompile(`(?i)^--providers\.(kubernetescrd|kubernetesingress)(?:\.([a-z0-9.]+))?(?:=(.*))?$`)
)

// traefikOf reads how the Traefik a pod template runs takes traffic in: the
// entry points and providers its arguments set, as Traefik's Helm chart
// passes them. It is nil for a template that runs no Traefik, or one whose
// Traefik is set up from a file.
func traefikOf(t kube.PodTemplate) *protocol.Traefik {
	for _, c := range t.Spec.Containers {
		var out protocol.Traefik
		var crdNamed, ingressNamed bool
		args := append(slices.Clone(c.Command), c.Args...)
		for _, a := range args {
			if m := entryPointArg.FindStringSubmatch(a); m != nil {
				i := slices.IndexFunc(out.EntryPoints, func(ep protocol.EntryPoint) bool { return strings.EqualFold(ep.Name, m[1]) })
				if i < 0 {
					out.EntryPoints = append(out.EntryPoints, protocol.EntryPoint{Name: m[1]})
					i = len(out.EntryPoints) - 1
				}
				ep := &out.EntryPoints[i]
				if strings.EqualFold(m[2], "asdefault") {
					ep.Default = !strings.EqualFold(m[3], "false")
					continue
				}
				ep.Port, ep.Protocol = address(m[3])
				for _, p := range c.Ports {
					if ep.Port > 0 && p.ContainerPort == ep.Port && p.HostPort > 0 && strings.EqualFold(cmp.Or(p.Protocol, "TCP"), ep.Protocol) {
						ep.HostPort = p.HostPort
					}
				}
				continue
			}
			m := providerArg.FindStringSubmatch(a)
			if m == nil {
				continue
			}
			crd := strings.EqualFold(m[1], "kubernetescrd")
			option, value := strings.ToLower(m[2]), m[3]
			// Setting any option of a provider turns it on, as in Traefik.
			on := option != "" || !strings.EqualFold(value, "false")
			if crd {
				crdNamed, out.CRD = true, on
			} else {
				ingressNamed, out.Ingress = true, on
			}
			switch {
			case option == "namespaces" && crd:
				out.CRDNamespaces = splitList(value)
			case option == "namespaces":
				out.IngressNamespaces = splitList(value)
			case option == "ingressclass" && !crd:
				out.IngressClass = strings.TrimSpace(value)
			}
		}
		if len(out.EntryPoints) == 0 {
			continue
		}
		// Without either named, its providers are not known: say both run
		// rather than leave every route without a Traefik.
		if !crdNamed && !ingressNamed {
			out.CRD, out.Ingress = true, true
		}
		out.HostNetwork = t.Spec.HostNetwork
		return &out
	}
	return nil
}

// address reads an entry point's address such as ":8000/tcp",
// "0.0.0.0:443" or "[::]:53/udp".
func address(s string) (port int32, proto string) {
	proto = "tcp"
	if i := strings.LastIndex(s, "/"); i >= 0 {
		proto, s = strings.ToLower(s[i+1:]), s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[i+1:]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 65535 {
		return 0, proto
	}
	return int32(n), proto
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
