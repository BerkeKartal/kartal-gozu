package posture

import (
	"fmt"
	"testing"
)

func detailsOf(s *Scanner, check string) []string {
	var out []string
	for _, f := range s.Report().Findings {
		if f.Check == check {
			out = append(out, f.Object+" "+f.Detail)
		}
	}
	return out
}

// An Ingress's TLS that names no hosts is for all of its: Traefik's, most
// often, or a certificate that says itself whom it is for.
func TestTLSWithoutHosts(t *testing.T) {
	s := New(Options{})
	s.Ingresses([]Ingress{
		decode[Ingress](t, `{"metadata": {"name": "a", "namespace": "shop"}, "spec": {"tls": [{"secretName": "shop-tls"}], "rules": [{"host": "shop.example.org"}]}}`),
		decode[Ingress](t, `{"metadata": {"name": "b", "namespace": "shop"}, "spec": {"rules": [{"host": "shop.example.org"}]}}`),
	})
	if got := detailsOf(s, "ingress-without-tls"); fmt.Sprint(got) != "[Ingress/b shop.example.org]" {
		t.Errorf("without TLS: %v", got)
	}
}

// Those that Kubernetes calls safe since 1.32 are none to tell of.
func TestLaterSafeSysctls(t *testing.T) {
	s := New(Options{})
	s.Pods([]Pod{decode[Pod](t, `{"metadata": {"name": "p", "namespace": "shop"}, "spec": {"securityContext": {"sysctls": [
		{"name": "net.ipv4.tcp_rmem", "value": "4096 87380 6291456"}, {"name": "net.ipv4.tcp_wmem", "value": "4096 16384 4194304"},
		{"name": "net.ipv4.tcp_notsent_lowat", "value": "16384"}, {"name": "net.ipv4.tcp_slow_start_after_idle", "value": "0"},
		{"name": "net.core.somaxconn", "value": "1024"}]}, "containers": [{"name": "c", "image": "x:1"}]}}`)}, nil, nil)
	if got := detailsOf(s, "unsafe-sysctl"); fmt.Sprint(got) != "[Pod/p net.core.somaxconn=1024]" {
		t.Errorf("unsafe: %v", got)
	}
}

// OpenShift's own roles for anonymous users are no mistake of anyone's,
// unless they were given more.
func TestOpenShiftsOwnRoles(t *testing.T) {
	bind := func(role string) RoleBinding {
		return decode[RoleBinding](t, `{"metadata": {"name": "`+role+`"}, "roleRef": {"kind": "ClusterRole", "name": "`+role+`"},
			"subjects": [{"kind": "Group", "name": "system:unauthenticated"}]}`)
	}
	webhook := `{"apiGroups": ["", "build.openshift.io"], "resources": ["buildconfigs/webhooks"], "verbs": ["get", "create"]}`
	rb := RBAC{
		ClusterRoles: []Role{
			decode[Role](t, `{"metadata": {"name": "system:webhook"}, "rules": [`+webhook+`]}`),
			decode[Role](t, `{"metadata": {"name": "system:oauth-token-deleter"}, "rules": [{"apiGroups": ["oauth.openshift.io"], "resources": ["oauthaccesstokens", "oauthauthorizetokens"], "verbs": ["delete"]}]}`),
		},
		ClusterRoleBindings: []RoleBinding{bind("system:webhook"), bind("system:oauth-token-deleter")},
	}
	s := New(Options{})
	s.Roles(rb)
	if got := detailsOf(s, "anonymous-access"); len(got) != 0 {
		t.Errorf("OpenShift's own: %v", got)
	}
	rb.ClusterRoles[0] = decode[Role](t, `{"metadata": {"name": "system:webhook"}, "rules": [`+webhook+`, {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["list"]}]}`)
	s = New(Options{})
	s.Roles(rb)
	if got := detailsOf(s, "anonymous-access"); len(got) != 1 {
		t.Errorf("given more: %v", got)
	}
}
