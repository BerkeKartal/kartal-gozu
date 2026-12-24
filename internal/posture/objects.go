package posture

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// ConfigMap is a ConfigMap's name and text data; binary data is not read.
type ConfigMap struct {
	Metadata Meta              `json:"metadata"`
	Data     map[string]string `json:"data"`
}

// ConfigMap looks for secrets in a ConfigMap, which anyone who may read
// the namespace's settings reads: a key that holds one value (DB_PASSWORD,
// app.secret) is read as that name set to it, a key that holds a file
// (appsettings.json, application.yaml, web.config) as that file. A
// ConfigMap that turns a framework's development mode on, for the pods
// that take their environment from it, is found too.
func (s *Scanner) ConfigMap(cm ConfigMap) {
	s.looked["configMaps"]++
	ns, object := cm.Metadata.Namespace, "ConfigMap/"+cm.Metadata.Name
	keys := make([]string, 0, len(cm.Data))
	for k := range cm.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := cm.Data[k]
		if varName.MatchString(k) && !strings.ContainsAny(strings.TrimRight(v, "\r\n"), "\r\n") {
			s.secrets("secret-in-configmap", ns, object, "", k, k+"="+v, secrets.Config, false)
			if debugMode(k, v) {
				s.add(protocol.SecurityFinding{Check: "debug-mode", Severity: Medium, Namespace: ns, Object: object, Detail: k + "=" + v})
			}
			continue
		}
		ctx := secrets.Config
		switch strings.ToLower(path.Ext(k)) {
		case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".html", ".htm", ".css", ".svg":
			ctx = secrets.Code
		}
		s.secrets("secret-in-configmap", ns, object, "", k, v, ctx, false)
	}
}

// Service is what the checks read of a Service.
type Service struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		Type        string   `json:"type"`
		ExternalIPs []string `json:"externalIPs"`
		Ports       []struct {
			Port     int32  `json:"port"`
			NodePort int32  `json:"nodePort"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
		LoadBalancerSourceRanges []string `json:"loadBalancerSourceRanges"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip"`
				Hostname string `json:"hostname"`
			} `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

// Services finds what is reachable from outside the cluster, and the
// externalIPs that can take traffic meant for others (CVE-2020-8554).
func (s *Scanner) Services(svcs []Service) {
	for _, svc := range svcs {
		s.looked["services"]++
		ns, object := svc.Metadata.Namespace, "Service/"+svc.Metadata.Name
		if len(svc.Spec.ExternalIPs) > 0 {
			s.add(protocol.SecurityFinding{Check: "external-ips", Severity: Medium, Namespace: ns, Object: object,
				Detail: strings.Join(svc.Spec.ExternalIPs, ", ")})
		}
		var where []string
		switch svc.Spec.Type {
		case "NodePort":
			for _, p := range svc.Spec.Ports {
				if p.NodePort > 0 {
					where = append(where, fmt.Sprintf("node port %d → %d/%s", p.NodePort, p.Port, protocolOr(p.Protocol)))
				}
			}
		case "LoadBalancer":
			var addrs []string
			for _, in := range svc.Status.LoadBalancer.Ingress {
				addrs = append(addrs, in.IP+in.Hostname)
			}
			var ports []string
			for _, p := range svc.Spec.Ports {
				ports = append(ports, fmt.Sprintf("%d/%s", p.Port, protocolOr(p.Protocol)))
			}
			w := "load balancer " + strings.Join(addrs, ", ")
			if len(addrs) == 0 {
				w = "load balancer (no address yet)"
			}
			where = append(where, w+" "+strings.Join(ports, ", "))
			if r := svc.Spec.LoadBalancerSourceRanges; len(r) > 0 {
				where = append(where, "only from "+strings.Join(r, ", "))
			}
		}
		if len(where) > 0 {
			s.add(protocol.SecurityFinding{Check: "exposed-service", Severity: Low, Namespace: ns, Object: object,
				Detail: strings.Join(where, "; ")})
		}
	}
}

// Ingress is what the checks read of an Ingress.
type Ingress struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		TLS []struct {
			Hosts []string `json:"hosts"`
		} `json:"tls"`
		Rules []struct {
			Host string `json:"host"`
		} `json:"rules"`
	} `json:"spec"`
}

// Ingresses finds the hosts served without TLS. The ingress controller may
// add it on its own (a default certificate, TLS ended in front of it), so
// this is the least severe.
func (s *Scanner) Ingresses(ings []Ingress) {
	for _, ing := range ings {
		s.looked["ingresses"]++
		var plain []string
		for _, r := range ing.Spec.Rules {
			covered := false
			for _, t := range ing.Spec.TLS {
				for _, h := range t.Hosts {
					if hostCovers(h, r.Host) {
						covered = true
					}
				}
				if len(t.Hosts) == 0 {
					covered = true // its certificate is for whatever is asked
				}
			}
			if !covered {
				h := r.Host
				if h == "" {
					h = "(any host)"
				}
				plain = append(plain, h)
			}
		}
		if len(ing.Spec.Rules) == 0 && len(ing.Spec.TLS) == 0 {
			plain = append(plain, "(any host)")
		}
		if len(plain) > 0 {
			s.add(protocol.SecurityFinding{Check: "ingress-without-tls", Severity: Low, Namespace: ing.Metadata.Namespace,
				Object: "Ingress/" + ing.Metadata.Name, Detail: strings.Join(plain, ", ")})
		}
	}
}

// hostCovers tells whether a TLS host (a wildcard, *.example.org, too)
// covers a rule's host.
func hostCovers(tls, host string) bool {
	tls, host = strings.ToLower(tls), strings.ToLower(host)
	if tls == host {
		return true
	}
	if rest, ok := strings.CutPrefix(tls, "*."); ok {
		if i := strings.IndexByte(host, '.'); i > 0 && host[i+1:] == rest {
			return true
		}
	}
	return false
}

// Namespace is a namespace's name and labels.
type Namespace struct {
	Metadata Meta `json:"metadata"`
}

// NetworkPolicies finds the namespaces that have pods but no
// NetworkPolicy: pods counts the pods of each namespace, policies its
// NetworkPolicies.
func (s *Scanner) NetworkPolicies(pods, policies map[string]int) {
	for _, n := range sortedKeys(pods) {
		if pods[n] > 0 && policies[n] == 0 && !System(n) {
			s.add(protocol.SecurityFinding{Check: "no-network-policy", Severity: Low, Namespace: n, Object: "Namespace/" + n})
		}
	}
}

// PodSecurity finds the namespaces that have pods and no Pod Security
// level that keeps privileged pods out, unless a policy engine (Kyverno,
// Gatekeeper, Kubewarden, OpenShift's constraints) decides instead.
func (s *Scanner) PodSecurity(nss []Namespace, pods map[string]int) {
	engine := ""
	for _, ns := range nss {
		switch n := ns.Metadata.Name; {
		case n == "kyverno", n == "kyverno-system", n == "gatekeeper-system", n == "kubewarden":
			engine = n
		case strings.HasPrefix(n, "openshift-"):
			engine = "OpenShift's security context constraints"
		}
	}
	if engine != "" {
		s.Skip("Pod Security levels: " + engine + " decides what pods may do")
		return
	}
	for _, ns := range nss {
		s.looked["namespaces"]++
		n := ns.Metadata.Name
		if pods[n] == 0 || System(n) {
			continue
		}
		switch level := ns.Metadata.Labels["pod-security.kubernetes.io/enforce"]; level {
		case "":
			s.add(protocol.SecurityFinding{Check: "no-pod-security", Severity: Low, Namespace: n, Object: "Namespace/" + n})
		case "privileged":
			s.add(protocol.SecurityFinding{Check: "no-pod-security", Severity: Low, Namespace: n, Object: "Namespace/" + n,
				Detail: "enforce: privileged"})
		}
	}
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
