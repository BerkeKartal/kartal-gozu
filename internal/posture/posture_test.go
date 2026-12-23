package posture

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// join builds secrets at run time, so that no whole one sits in the source.
func join(parts ...string) string { return strings.Join(parts, "") }

// decode reads objects as the API server writes them.
func decode[T any](t *testing.T, js string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		t.Fatalf("decode: %v\n%s", err, js)
	}
	return v
}

// found lists findings as check/container/severity[/detail], sorted.
func found(rep protocol.SecurityReport, withDetail bool) []string {
	var out []string
	for _, f := range rep.Findings {
		s := f.Check + "/" + f.Container + "/" + f.Severity
		if withDetail {
			s += "/" + f.Detail
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func has(t *testing.T, rep protocol.SecurityReport, check, container, severity string) protocol.SecurityFinding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Check == check && f.Container == container && f.Severity == severity {
			return f
		}
	}
	t.Fatalf("no %s/%s/%s in %v", check, container, severity, found(rep, true))
	return protocol.SecurityFinding{}
}

// noRaw fails when a report holds a secret whole.
func noRaw(t *testing.T, rep protocol.SecurityReport, raws ...string) {
	t.Helper()
	b, _ := json.Marshal(rep)
	for _, r := range raws {
		if strings.Contains(string(b), r) {
			t.Fatalf("the report holds %q: %s", r, b)
		}
	}
}

func replica(name, hash, spec string) string {
	return `{"metadata": {"name": "` + name + `", "namespace": "shop", "labels": {"pod-template-hash": "` + hash + `"},
		"ownerReferences": [{"kind": "ReplicaSet", "name": "web-` + hash + `", "controller": true}]}, "spec": ` + spec + `}`
}

func TestLinuxPod(t *testing.T) {
	pw, tok := join("Qw3rty", "!9z"), join("k3Y-9f8a", "7s6d5!x")
	spec := `{"hostPID": true, "nodeName": "n1",
		"volumes": [{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}, {"name": "logs", "hostPath": {"path": "/var/log"}},
			{"name": "kube-api-access-x", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}],
		"containers": [{"name": "app", "image": "registry.example.org/shop/web",
			"securityContext": {"privileged": true, "runAsUser": 0, "capabilities": {"add": ["SYS_ADMIN", "NET_BIND_SERVICE", "CAP_NET_RAW"]}},
			"ports": [{"containerPort": 8080, "hostPort": 80}],
			"volumeMounts": [{"name": "sock", "mountPath": "/var/run/docker.sock"}, {"name": "logs", "mountPath": "/logs", "readOnly": true}],
			"env": [{"name": "DB_PASSWORD", "value": "` + pw + `"}, {"name": "ASPNETCORE_ENVIRONMENT", "value": "Development"},
				{"name": "DB_HOST", "value": "db"}, {"name": "TOKEN_FROM_SECRET", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}],
			"args": ["--api-token", "` + tok + `", "--port=8080"]}]}`
	pods := []Pod{decode[Pod](t, replica("web-abc-1", "abc", spec)), decode[Pod](t, replica("web-abc-2", "abc", spec))}
	s := New(Options{Key: []byte("k")})
	s.Pods(pods, nil, nil)
	rep := s.Report()
	want := []string{
		"capabilities/app/CRITICAL/SYS_ADMIN", "capabilities/app/MEDIUM/NET_RAW", "debug-mode/app/MEDIUM/ASPNETCORE_ENVIRONMENT=Development",
		"host-path//CRITICAL//var/run/docker.sock", "host-path//MEDIUM//var/log (read-only)", "host-pid//HIGH/", "host-port/app/MEDIUM/80/TCP",
		"latest-image/app/LOW/registry.example.org/shop/web", "privileged/app/CRITICAL/", "runs-as-root/app/HIGH/runAsUser: 0",
		"secret-in-args/app/HIGH/", "secret-in-env/app/HIGH/", "writable-filesystem/app/LOW/",
	}
	if got := found(rep, true); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, f := range rep.Findings {
		if f.Object != "Deployment/web" || f.Namespace != "shop" || f.System || f.Windows {
			t.Fatalf("%+v", f)
		}
	}
	if m := has(t, rep, "secret-in-env", "app", High); m.Key != "DB_PASSWORD" || m.Masked == "" || m.Fingerprint == "" {
		t.Fatalf("%+v", m)
	}
	if m := has(t, rep, "secret-in-args", "app", High); m.Key != "api-token" {
		t.Fatalf("%+v", m)
	}
	noRaw(t, rep, pw, tok)
	// The second replica is the first's copy: looked at, not checked again.
	if rep.Looked["pods"] != 2 || rep.Looked["workloads"] != 1 {
		t.Fatalf("looked %v", rep.Looked)
	}
	// The most severe first.
	if rep.Findings[0].Severity != Critical || rep.Findings[len(rep.Findings)-1].Severity != Low {
		t.Fatalf("order %v", found(rep, false))
	}
}

func TestHardenedPod(t *testing.T) {
	pod := decode[Pod](t, `{"metadata": {"name": "api-0", "namespace": "shop",
		"ownerReferences": [{"kind": "StatefulSet", "name": "api", "controller": true}]},
		"spec": {"securityContext": {"runAsNonRoot": true, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
		"containers": [{"name": "api", "image": "registry.example.org/shop/api:1.4.2",
			"securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
			"env": [{"name": "DB_USER", "valueFrom": {"secretKeyRef": {"name": "db", "key": "user"}}}, {"name": "ASPNETCORE_ENVIRONMENT", "value": "Production"}]},
		{"name": "sidecar", "image": "busybox@sha256:`+strings.Repeat("a", 64)+`",
			"securityContext": {"runAsUser": 1000, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["all"]}}}]}}`)
	s := New(Options{})
	s.Pods([]Pod{pod}, nil, nil)
	if rep := s.Report(); len(rep.Findings) != 0 {
		t.Fatalf("%v", found(rep, true))
	}
}

func TestWindowsPods(t *testing.T) {
	admin := decode[Pod](t, `{"metadata": {"name": "legacy", "namespace": "erp"},
		"spec": {"os": {"name": "windows"}, "securityContext": {"windowsOptions": {"runAsUserName": "ContainerAdministrator"}},
		"containers": [{"name": "iis", "image": "mcr.microsoft.com/dotnet/framework/aspnet:4.8",
			"env": [{"name": "ASPNETCORE_ENVIRONMENT", "value": "development"}]}],
		"volumes": [{"name": "docker", "hostPath": {"path": "\\\\.\\pipe\\docker_engine"}}]}}`)
	// No os field: the node tells.
	user := decode[Pod](t, `{"metadata": {"name": "worker", "namespace": "erp"},
		"spec": {"nodeName": "win1", "containers": [{"name": "w", "image": "mcr.microsoft.com/windows/nanoserver:ltsc2022",
			"securityContext": {"windowsOptions": {"runAsUserName": "ContainerUser"}}}]}}`)
	hostProcess := decode[Pod](t, `{"metadata": {"name": "agent", "namespace": "monitoring"},
		"spec": {"hostNetwork": true, "securityContext": {"windowsOptions": {"hostProcess": true, "runAsUserName": "NT AUTHORITY\\SYSTEM"}},
		"containers": [{"name": "a", "image": "example.org/agent:2"}]}}`)
	nodes := []Node{decode[Node](t, `{"metadata": {"name": "win1", "labels": {"kubernetes.io/os": "windows"}}}`)}
	s := New(Options{})
	s.Pods([]Pod{admin, user, hostProcess}, nil, nodes)
	rep := s.Report()
	want := []string{
		"debug-mode/iis/MEDIUM", "host-network//MEDIUM", "host-path//CRITICAL", "host-process//CRITICAL", "runs-as-administrator/iis/HIGH",
	}
	if got := found(rep, false); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, f := range rep.Findings {
		if !f.Windows {
			t.Fatalf("not Windows: %+v", f)
		}
	}
}

func TestHostPathRisk(t *testing.T) {
	for _, c := range []struct {
		path        string
		windows, ro bool
		want        string
	}{
		{"/", false, true, Critical}, {"/var", false, false, Critical}, {"/var/run", false, true, Critical},
		{"/run/containerd/containerd.sock", false, true, Critical}, {"/etc/ssl/certs", false, true, Critical},
		{"/var/lib/kubelet/pods", false, false, Critical}, {"/home/alice/.kube", false, true, Critical},
		{"/proc", false, true, High}, {"/sys/fs/cgroup", false, false, Critical}, {"/dev/kvm", false, false, Critical},
		{"/var/log", false, false, High}, {"/var/log/", false, true, Medium}, {"/data/app", false, false, High},
		{"/var/lib/kubelet/../kubelet", false, false, Critical}, {"/opt/../etc", false, true, Critical},
		{`C:\`, true, false, Critical}, {`c:`, true, false, Critical}, {`C:\Windows\System32`, true, true, Critical},
		{`\\.\pipe\containerd-containerd`, true, false, Critical}, {`C:\var\lib\kubelet\pods`, true, false, Critical},
		{`/var/lib/kubelet`, true, false, Critical}, {`C:\ProgramData\Docker`, true, false, Critical},
		{`C:\data`, true, false, High}, {`D:\logs`, true, true, Medium}, {`C:\inetpub\logs`, false, false, High},
	} {
		if got := hostPathRisk(c.path, c.windows, c.ro); got != c.want {
			t.Errorf("%s (windows %v, read-only %v): %s, want %s", c.path, c.windows, c.ro, got, c.want)
		}
	}
}

func TestCronJobs(t *testing.T) {
	ran := decode[Pod](t, `{"metadata": {"name": "backup-29120000-x1", "namespace": "ops",
		"ownerReferences": [{"kind": "Job", "name": "backup-29120000", "controller": true}]},
		"spec": {"containers": [{"name": "b", "image": "example.org/backup:1", "securityContext": {"privileged": true}}]}}`)
	jobs := []CronJob{
		decode[CronJob](t, `{"metadata": {"name": "backup", "namespace": "ops"}, "spec": {"jobTemplate": {"spec": {"template": {"spec":
			{"containers": [{"name": "b", "image": "example.org/backup:1"}]}}}}}}`),
		decode[CronJob](t, `{"metadata": {"name": "report", "namespace": "ops"}, "spec": {"jobTemplate": {"spec": {"template": {"spec":
			{"hostNetwork": true, "containers": [{"name": "r", "image": "example.org/report:1"}]}}}}}}`),
	}
	// A Job of its own, named like a CronJob's but not one of them.
	own := decode[Pod](t, `{"metadata": {"name": "backup-now-x", "namespace": "ops",
		"ownerReferences": [{"kind": "Job", "name": "backup-now", "controller": true}]},
		"spec": {"containers": [{"name": "b", "image": "example.org/backup:1", "securityContext": {"privileged": true}}]}}`)
	s := New(Options{})
	s.Pods([]Pod{ran, own}, jobs, nil)
	rep := s.Report()
	objects := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Check == "privileged" || f.Check == "host-network" {
			objects[f.Object] = true
		}
	}
	if fmt.Sprint(objects) != "map[CronJob/backup:true CronJob/report:true Job/backup-now:true]" {
		t.Fatalf("%v", objects)
	}
	if rep.Looked["workloads"] != 3 {
		t.Fatalf("looked %v", rep.Looked)
	}
}

func TestConfigMaps(t *testing.T) {
	pw, key, conn := join("Qw3rty", "!9z"), join("k3Y-9f8a", "7s6d5!x"), join("Sql", "!pass9")
	cm := decode[ConfigMap](t, `{"metadata": {"name": "web", "namespace": "shop"}, "data": {
		"DB_PASSWORD": "`+pw+`", "LOG_LEVEL": "info", "ASPNETCORE_ENVIRONMENT": "Development", "Jwt__Key": "`+key+`",
		"appsettings.json": "{\n  \"ConnectionStrings\": {\n    \"Default\": \"Server=db;User Id=sa;Password=`+conn+`\"\n  },\n  \"AllowedHosts\": \"*\"\n}\n",
		"app.js": "const password = document.getElementById('password').value;\nconst timeout = 5;\n",
		"hosts": "10.0.0.1 db\n10.0.0.2 cache\n"}}`)
	s := New(Options{Key: []byte("k")})
	s.ConfigMap(cm)
	rep := s.Report()
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.Check+" "+f.Key] = f.Severity
		if f.Object != "ConfigMap/web" || f.Namespace != "shop" {
			t.Fatalf("%+v", f)
		}
	}
	want := map[string]string{
		"secret-in-configmap DB_PASSWORD": High, "secret-in-configmap Jwt__Key": High, "debug-mode ": Medium,
		"secret-in-configmap appsettings.json: Server=db, User Id=sa": High,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	f := has(t, rep, "secret-in-configmap", "", High)
	for _, x := range rep.Findings {
		if strings.HasPrefix(x.Key, "appsettings.json") {
			f = x
		}
	}
	if f.Line != 3 || !strings.Contains(f.Excerpt, "Server=db;User Id=sa;Password=") {
		t.Fatalf("%+v", f)
	}
	noRaw(t, rep, pw, key, conn)
}

func TestServicesAndIngresses(t *testing.T) {
	svcs := []Service{
		decode[Service](t, `{"metadata": {"name": "web", "namespace": "shop"}, "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": 30080}]}}`),
		decode[Service](t, `{"metadata": {"name": "api", "namespace": "shop"}, "spec": {"type": "LoadBalancer", "ports": [{"port": 443, "protocol": "TCP"}],
			"loadBalancerSourceRanges": ["192.0.2.0/24"]}, "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.7"}]}}}`),
		decode[Service](t, `{"metadata": {"name": "db", "namespace": "shop"}, "spec": {"type": "ClusterIP", "externalIPs": ["198.51.100.9"], "ports": [{"port": 5432}]}}`),
		decode[Service](t, `{"metadata": {"name": "cache", "namespace": "shop"}, "spec": {"type": "ClusterIP", "ports": [{"port": 6379}]}}`),
	}
	ings := []Ingress{
		decode[Ingress](t, `{"metadata": {"name": "a", "namespace": "shop"}, "spec": {"tls": [{"hosts": ["*.example.org"]}],
			"rules": [{"host": "shop.example.org"}, {"host": "example.org"}, {"host": "a.b.example.org"}]}}`),
		decode[Ingress](t, `{"metadata": {"name": "b", "namespace": "shop"}, "spec": {"tls": [{"hosts": ["api.example.org"]}], "rules": [{"host": "API.example.org"}]}}`),
		decode[Ingress](t, `{"metadata": {"name": "c", "namespace": "shop"}, "spec": {"rules": [{"http": {}}]}}`),
	}
	s := New(Options{})
	s.Services(svcs)
	s.Ingresses(ings)
	rep := s.Report()
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Object+": "+f.Check+" "+f.Detail)
	}
	sort.Strings(got)
	want := []string{
		"Ingress/a: ingress-without-tls example.org, a.b.example.org",
		"Ingress/c: ingress-without-tls (any host)",
		"Service/api: exposed-service load balancer 203.0.113.7 443/TCP; only from 192.0.2.0/24",
		"Service/db: external-ips 198.51.100.9",
		"Service/web: exposed-service node port 30080 → 80/TCP",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestNamespaces(t *testing.T) {
	nss := []Namespace{
		decode[Namespace](t, `{"metadata": {"name": "shop"}}`),
		decode[Namespace](t, `{"metadata": {"name": "erp", "labels": {"pod-security.kubernetes.io/enforce": "baseline"}}}`),
		decode[Namespace](t, `{"metadata": {"name": "lab", "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}}`),
		decode[Namespace](t, `{"metadata": {"name": "empty"}}`),
		decode[Namespace](t, `{"metadata": {"name": "kube-system"}}`),
	}
	pods := map[string]int{"shop": 3, "erp": 2, "lab": 1, "kube-system": 9, "empty": 0}
	s := New(Options{})
	s.NetworkPolicies(pods, map[string]int{"erp": 2})
	s.PodSecurity(nss, pods)
	var got []string
	for _, f := range s.Report().Findings {
		got = append(got, f.Namespace+" "+f.Check+" "+f.Detail)
	}
	sort.Strings(got)
	want := []string{"lab no-network-policy ", "lab no-pod-security enforce: privileged", "shop no-network-policy ", "shop no-pod-security "}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %q", got)
	}
	// A policy engine decides instead.
	s = New(Options{})
	s.PodSecurity(append(nss, decode[Namespace](t, `{"metadata": {"name": "kyverno"}}`)), pods)
	if rep := s.Report(); len(rep.Findings) != 0 || len(rep.Skipped) != 1 {
		t.Fatalf("%v %v", found(rep, true), rep.Skipped)
	}
}

func TestRoles(t *testing.T) {
	token := `"volumes": [{"name": "kube-api-access-1", "projected": {"sources": [{"serviceAccountToken": {}}]}}]`
	pods := []Pod{
		decode[Pod](t, `{"metadata": {"name": "ci-0", "namespace": "ci", "ownerReferences": [{"kind": "StatefulSet", "name": "ci", "controller": true}]},
			"spec": {"serviceAccountName": "deployer", `+token+`, "containers": [{"name": "c", "image": "x:1"}]}}`),
		decode[Pod](t, `{"metadata": {"name": "web-1", "namespace": "shop"},
			"spec": {`+token+`, "containers": [{"name": "c", "image": "x:1"}]}}`),
		// Its service account can do everything, but it holds no token.
		decode[Pod](t, `{"metadata": {"name": "quiet", "namespace": "ci"},
			"spec": {"serviceAccountName": "deployer", "containers": [{"name": "c", "image": "x:1"}]}}`),
	}
	rb := RBAC{
		ClusterRoles: []Role{
			decode[Role](t, `{"metadata": {"name": "cluster-admin"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}`),
			decode[Role](t, `{"metadata": {"name": "secret-reader"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]}`),
			decode[Role](t, `{"metadata": {"name": "one-secret"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["tls"]}]}`),
			decode[Role](t, `{"metadata": {"name": "debugger"}, "rules": [{"apiGroups": [""], "resources": ["*/exec"], "verbs": ["create"]}]}`),
			decode[Role](t, `{"metadata": {"name": "system:public-info-viewer"}, "rules": [{"nonResourceURLs": ["/version"], "verbs": ["get"]}]}`),
			decode[Role](t, `{"metadata": {"name": "lister"}, "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["list"]}]}`),
			decode[Role](t, `{"metadata": {"name": "kubelet-proxy"}, "rules": [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]},
				{"apiGroups": [""], "resources": ["users", "groups"], "verbs": ["impersonate"]}]}`),
		},
		ClusterRoleBindings: []RoleBinding{
			decode[RoleBinding](t, `{"metadata": {"name": "cluster-admin"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": [{"kind": "Group", "name": "system:masters"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "ops-admin"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": [{"kind": "User", "name": "alice"}, {"kind": "ServiceAccount", "name": "deployer", "namespace": "ci"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "public"}, "roleRef": {"kind": "ClusterRole", "name": "system:public-info-viewer"},
				"subjects": [{"kind": "Group", "name": "system:unauthenticated"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "oops"}, "roleRef": {"kind": "ClusterRole", "name": "lister"},
				"subjects": [{"kind": "User", "name": "system:anonymous"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "tls"}, "roleRef": {"kind": "ClusterRole", "name": "one-secret"},
				"subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "shop"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "kubelet-proxy"}, "roleRef": {"kind": "ClusterRole", "name": "kubelet-proxy"},
				"subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "shop"}]}`),
		},
		RoleBindings: []RoleBinding{
			decode[RoleBinding](t, `{"metadata": {"name": "read", "namespace": "shop"}, "roleRef": {"kind": "ClusterRole", "name": "secret-reader"},
				"subjects": [{"kind": "ServiceAccount", "name": "default"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "debug", "namespace": "shop"}, "roleRef": {"kind": "ClusterRole", "name": "debugger"},
				"subjects": [{"kind": "ServiceAccount", "name": "default"}, {"kind": "Group", "name": "system:unauthenticated"}]}`),
			// Nodes and users are of no namespace: a RoleBinding gives
			// nothing of these.
			decode[RoleBinding](t, `{"metadata": {"name": "kubelet-proxy", "namespace": "shop"}, "roleRef": {"kind": "ClusterRole", "name": "kubelet-proxy"},
				"subjects": [{"kind": "ServiceAccount", "name": "default"}]}`),
		},
	}
	s := New(Options{})
	s.Pods(pods, nil, nil)
	s.Roles(rb)
	var got []string
	for _, f := range s.Report().Findings {
		if f.Check == "anonymous-access" || f.Check == "cluster-admin" || f.Check == "powerful-workload" {
			got = append(got, fmt.Sprintf("%s %s %s %s %s system=%v", f.Severity, f.Check, f.Namespace, f.Object, f.Detail, f.System))
		}
	}
	sort.Strings(got)
	want := []string{
		"CRITICAL anonymous-access shop RoleBinding/debug Group system:unauthenticated → ClusterRole/debugger (run commands in pods) system=false",
		"CRITICAL powerful-workload ci StatefulSet/ci service account deployer can do everything in every namespace (ClusterRoleBinding/ops-admin → ClusterRole/cluster-admin) system=false",
		"HIGH anonymous-access  ClusterRoleBinding/oops User system:anonymous → ClusterRole/lister system=false",
		"HIGH cluster-admin ci ClusterRoleBinding/ops-admin ServiceAccount ci/deployer → ClusterRole/cluster-admin system=false",
		"HIGH powerful-workload shop Pod/web-1 service account default can impersonate, reach nodes' kubelets in every namespace (ClusterRoleBinding/kubelet-proxy → ClusterRole/kubelet-proxy) system=false",
		"MEDIUM cluster-admin  ClusterRoleBinding/cluster-admin Group system:masters → ClusterRole/cluster-admin system=true",
		"MEDIUM cluster-admin  ClusterRoleBinding/ops-admin User alice → ClusterRole/cluster-admin system=false",
		"MEDIUM powerful-workload shop Pod/web-1 service account default can read Secrets in namespace shop (RoleBinding/read → ClusterRole/secret-reader) system=false",
		"MEDIUM powerful-workload shop Pod/web-1 service account default can run commands in pods in namespace shop (RoleBinding/debug → ClusterRole/debugger) system=false",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

// Without ClusterRoles to read, the ones every cluster has are known by
// name; once read, a role that is not there gives nothing.
func TestRolesUnread(t *testing.T) {
	pods := []Pod{decode[Pod](t, `{"metadata": {"name": "runner", "namespace": "ci"}, "spec": {"serviceAccountName": "runner",
		"volumes": [{"name": "t", "projected": {"sources": [{"serviceAccountToken": {}}]}}], "containers": [{"name": "c", "image": "x:1"}]}}`)}
	bindings := []RoleBinding{
		decode[RoleBinding](t, `{"metadata": {"name": "runner-edit", "namespace": "ci"}, "roleRef": {"kind": "ClusterRole", "name": "edit"},
			"subjects": [{"kind": "ServiceAccount", "name": "runner"}]}`),
		decode[RoleBinding](t, `{"metadata": {"name": "runner-view", "namespace": "ci"}, "roleRef": {"kind": "ClusterRole", "name": "view"},
			"subjects": [{"kind": "ServiceAccount", "name": "runner"}]}`),
	}
	powerful := func(rb RBAC) []string {
		s := New(Options{})
		s.Pods(pods, nil, nil)
		s.Roles(rb)
		var out []string
		for _, f := range s.Report().Findings {
			if f.Check == "powerful-workload" {
				out = append(out, f.Severity+" "+f.Object+" "+f.Detail)
			}
		}
		return out
	}
	got := powerful(RBAC{RoleBindings: bindings})
	want := "MEDIUM Pod/runner service account runner can read Secrets, run pods, run commands in pods, impersonate in namespace ci (RoleBinding/runner-edit → ClusterRole/edit)"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("%q", got)
	}
	viewer := decode[Role](t, `{"metadata": {"name": "view"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]}`)
	if got := powerful(RBAC{ClusterRoles: []Role{viewer}, RoleBindings: bindings}); len(got) != 0 {
		t.Fatalf("a ClusterRole that is not there was taken for the built-in one: %q", got)
	}
}

// Who may change what a workload runs may run anything, as who may make
// one; scaling it, or reading it, is not that.
func TestChangingAWorkloadRunsPods(t *testing.T) {
	has := func(group, resource, verb string) bool {
		for _, p := range powers {
			if p.name == "run pods" {
				return p.test([]PolicyRule{{APIGroups: []string{group}, Resources: []string{resource}, Verbs: []string{verb}}}, true)
			}
		}
		t.Fatal("no such power")
		return false
	}
	for _, c := range []struct {
		group, resource, verb string
		want                  bool
	}{
		{"apps", "deployments", "patch", true}, {"apps", "statefulsets", "update", true}, {"apps", "daemonsets", "patch", true},
		{"apps", "replicasets", "update", true}, {"batch", "cronjobs", "patch", true}, {"", "replicationcontrollers", "update", true},
		{"batch", "jobs", "create", true}, {"", "pods", "create", true},
		{"apps", "deployments/scale", "patch", false}, {"apps", "deployments", "get", false}, {"batch", "jobs", "patch", false}, {"", "pods", "patch", false},
	} {
		if got := has(c.group, c.resource, c.verb); got != c.want {
			t.Errorf("%s %s of %q: %v", c.verb, c.resource, c.group, got)
		}
	}
}

func TestCommandLine(t *testing.T) {
	got := commandLine([]string{"/app", "--db-password=a1", "-token", "b2"}, []string{"--verbose", "--name", "x", "-p", "8080"})
	want := "/app\n--db-password=a1\n-token\ntoken=b2\nb2\n--verbose\n--name\nx\n-p\n8080\n"
	if got != want {
		t.Fatalf("%q", got)
	}
}

// A secret in an option or an address is under the name of the variable
// it is in, and the variable's name is what an alert tells.
func TestSecretsInValues(t *testing.T) {
	pw, url := join("Hq7Lm3", "Np9Rt2"), join("Mn8Bv6", "Cx4Za2")
	p := decode[Pod](t, `{"metadata": {"name": "w", "namespace": "shop"}, "spec": {"containers": [{"name": "c", "image": "x:1",
		"command": ["java", "-Dspring.datasource.password=`+pw+`", "-jar", "app.jar"],
		"env": [{"name": "JAVA_OPTS", "value": "-Xmx512m -Dspring.datasource.password=`+pw+` -Dfile.encoding=UTF-8"},
			{"name": "DATABASE_URL", "value": "postgres://shop:`+url+`@db:5432/shop"}]}]}}`)
	s := New(Options{})
	s.Pods([]Pod{p}, nil, nil)
	rep := s.Report()
	keys := map[string]string{}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Check, "secret-in-") {
			keys[f.Check+" "+f.Key] = f.Title
		}
	}
	want := map[string]string{"secret-in-args spring.datasource.password": "Password", "secret-in-env JAVA_OPTS: spring.datasource.password": "Password",
		"secret-in-env DATABASE_URL: postgres://shop": "Password in an address"}
	if fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Fatalf("%v", keys)
	}
	noRaw(t, rep, pw, url)
}

// kubectl debug adds containers to a pod, not to its workload: a replica
// with one is checked, though its template was.
func TestEphemeralContainers(t *testing.T) {
	plain := `{"containers": [{"name": "app", "image": "x:1"}]}`
	debugged := `{"containers": [{"name": "app", "image": "x:1"}],
		"ephemeralContainers": [{"name": "debugger-x", "image": "busybox:1", "securityContext": {"privileged": true}}]}`
	s := New(Options{})
	s.Pods([]Pod{decode[Pod](t, replica("web-abc-1", "abc", plain)), decode[Pod](t, replica("web-abc-2", "abc", debugged))}, nil, nil)
	rep := s.Report()
	if f := has(t, rep, "privileged", "debugger-x", Critical); f.Object != "Deployment/web" {
		t.Fatalf("%+v", f)
	}
	if rep.Looked["pods"] != 2 || rep.Looked["workloads"] != 1 {
		t.Fatalf("looked %v", rep.Looked)
	}
}

// What is given to everyone signed in, or to every service account, is
// given to every workload's token: no one's own, and as bad as can be.
// A CronJob between runs holds its token too, unless it says it does not.
func TestBroadGroups(t *testing.T) {
	token := `"volumes": [{"name": "kube-api-access-1", "projected": {"sources": [{"serviceAccountToken": {}}]}}]`
	pods := []Pod{decode[Pod](t, `{"metadata": {"name": "web-1", "namespace": "shop"}, "spec": {`+token+`, "containers": [{"name": "c", "image": "x:1"}]}}`)}
	jobs := []CronJob{
		decode[CronJob](t, `{"metadata": {"name": "nightly", "namespace": "ops"}, "spec": {"jobTemplate": {"spec": {"template": {"spec":
			{"serviceAccountName": "runner", "containers": [{"name": "r", "image": "x:1"}]}}}}}}`),
		decode[CronJob](t, `{"metadata": {"name": "tokenless", "namespace": "ops"}, "spec": {"jobTemplate": {"spec": {"template": {"spec":
			{"serviceAccountName": "runner", "automountServiceAccountToken": false, "containers": [{"name": "r", "image": "x:1"}]}}}}}}`),
	}
	rb := RBAC{
		ClusterRoles: []Role{
			decode[Role](t, `{"metadata": {"name": "cluster-admin"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}`),
			decode[Role](t, `{"metadata": {"name": "secret-reader"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]}`),
			decode[Role](t, `{"metadata": {"name": "system:basic-user"}, "rules": [{"apiGroups": ["authorization.k8s.io"],
				"resources": ["selfsubjectaccessreviews"], "verbs": ["create"]}]}`),
		},
		ClusterRoleBindings: []RoleBinding{
			decode[RoleBinding](t, `{"metadata": {"name": "everyone"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": [{"kind": "Group", "name": "system:authenticated"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "basic"}, "roleRef": {"kind": "ClusterRole", "name": "system:basic-user"},
				"subjects": [{"kind": "Group", "name": "system:authenticated"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "runner"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": [{"kind": "User", "name": "system:serviceaccount:ops:runner"}]}`),
			decode[RoleBinding](t, `{"metadata": {"name": "nodes"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
				"subjects": [{"kind": "Group", "name": "system:serviceaccounts:kube-system"}]}`),
		},
		RoleBindings: []RoleBinding{
			decode[RoleBinding](t, `{"metadata": {"name": "all-sas", "namespace": "shop"}, "roleRef": {"kind": "ClusterRole", "name": "secret-reader"},
				"subjects": [{"kind": "Group", "name": "system:serviceaccounts:shop"}]}`),
		},
	}
	s := New(Options{})
	s.Pods(pods, nil, nil)
	s.Pods(nil, jobs, nil)
	s.Roles(rb)
	var got []string
	for _, f := range s.Report().Findings {
		if f.Check == "cluster-admin" || f.Check == "powerful-workload" {
			got = append(got, fmt.Sprintf("%s %s %s %s %s system=%v", f.Severity, f.Check, f.Namespace, f.Object, f.Detail, f.System))
		}
	}
	sort.Strings(got)
	want := []string{
		"CRITICAL cluster-admin  ClusterRoleBinding/everyone Group system:authenticated → ClusterRole/cluster-admin system=false",
		"CRITICAL powerful-workload ops CronJob/nightly service account runner can do everything in every namespace (ClusterRoleBinding/everyone → ClusterRole/cluster-admin, through Group system:authenticated) system=false",
		"CRITICAL powerful-workload ops CronJob/nightly service account runner can do everything in every namespace (ClusterRoleBinding/runner → ClusterRole/cluster-admin) system=false",
		"CRITICAL powerful-workload shop Pod/web-1 service account default can do everything in every namespace (ClusterRoleBinding/everyone → ClusterRole/cluster-admin, through Group system:authenticated) system=false",
		"HIGH cluster-admin kube-system ClusterRoleBinding/nodes Group system:serviceaccounts:kube-system → ClusterRole/cluster-admin system=true",
		"HIGH cluster-admin ops ClusterRoleBinding/runner User system:serviceaccount:ops:runner → ClusterRole/cluster-admin system=false",
		"MEDIUM powerful-workload shop Pod/web-1 service account default can read Secrets in namespace shop (RoleBinding/all-sas → ClusterRole/secret-reader, through Group system:serviceaccounts:shop) system=false",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestReportMax(t *testing.T) {
	s := New(Options{Max: 2})
	for i := range 5 {
		sev := Low
		if i == 3 {
			sev = Critical
		}
		s.add(protocol.SecurityFinding{Check: "latest-image", Severity: sev, Namespace: "kube-system", Object: fmt.Sprint("Pod/", i)})
	}
	s.add(protocol.SecurityFinding{Check: "latest-image", Severity: Low, Namespace: "shop", Object: "Pod/x"})
	rep := s.Report()
	if !rep.Truncated || len(rep.Findings) != 2 || rep.Findings[0].Object != "Pod/3" || rep.Findings[1].Namespace != "shop" ||
		!rep.Findings[0].System || rep.Findings[0].Title != Titles["latest-image"] {
		t.Fatalf("%+v", rep)
	}
	if !System("kube-system") || !System("cattle-system") || !System("openshift-monitoring") || System("shop") || System("") {
		t.Fatal("System")
	}
}

// A user name is no secret: the variables, options and ConfigMap keys that
// hold one are no finding.
func TestUserNames(t *testing.T) {
	p := decode[Pod](t, `{"metadata": {"name": "w", "namespace": "shop"}, "spec": {"containers": [{"name": "c", "image": "x:1",
		"args": ["--user", "app", "--username=admin"],
		"env": [{"name": "DB_USER", "value": "app"}, {"name": "POSTGRES_USER", "value": "postgres"}, {"name": "RUN_AS_USER", "value": "1000"}]}]}}`)
	cm := decode[ConfigMap](t, `{"metadata": {"name": "web", "namespace": "shop"}, "data": {"DB_USER": "app",
		"application.yaml": "spring:\n  datasource:\n    username: app\n"}}`)
	s := New(Options{})
	s.Pods([]Pod{p}, nil, nil)
	s.ConfigMap(cm)
	for _, f := range s.Report().Findings {
		if strings.HasPrefix(f.Check, "secret-in-") {
			t.Errorf("%+v", f)
		}
	}
}

// A finding's key is short enough to accept the finding by.
func TestLongKeys(t *testing.T) {
	pw := join("Hq7Lm3", "Np9Rt2")
	url := "jdbc:sqlserver://db.example.org:1433;databaseName=shop;" + strings.Repeat("applicationName=shop-web-frontend;", 12) + "password=" + pw
	p := decode[Pod](t, `{"metadata": {"name": "w", "namespace": "shop"}, "spec": {"containers": [{"name": "c", "image": "x:1",
		"env": [{"name": "SPRING_DATASOURCE_URL", "value": "`+url+`"}]}]}}`)
	s := New(Options{})
	s.Pods([]Pod{p}, nil, nil)
	n := 0
	for _, f := range s.Report().Findings {
		if f.Check != "secret-in-env" {
			continue
		}
		n++
		x := settings.Suppression{Cluster: "prod", Check: f.Check, Namespace: f.Namespace, Object: f.Object, Container: f.Container,
			Key: f.Key, Reason: "r"}
		if err := x.Validate(time.Now()); err != nil || !strings.HasPrefix(f.Key, "SPRING_DATASOURCE_URL: jdbc:sqlserver://") {
			t.Errorf("%q (%d bytes): %v", f.Key, len(f.Key), err)
		}
	}
	if n == 0 {
		t.Fatal("not found")
	}
}

// A variable or a setting set to the name of a Secret, of its namespace or
// as namespace/name, names it; given no names, the scan takes it for a
// secret, and a password that holds a Secret's name is one all the same.
func TestSecretNames(t *testing.T) {
	jwt := join("my-jwt-", "s3cret-2024")
	p := decode[Pod](t, `{"metadata": {"name": "w", "namespace": "shop"}, "spec": {"containers": [{"name": "c", "image": "x:1",
		"env": [{"name": "KARTAL_SETTINGS_SECRET", "value": "kartal-server-settings"}, {"name": "REGISTRY_SECRET", "value": "infra/regcred"},
			{"name": "JWT_SECRET", "value": "`+jwt+`"}, {"name": "DB_PASSWORD", "value": "kartal-server-settings-2024"}]}]}}`)
	cm := decode[ConfigMap](t, `{"metadata": {"name": "web", "namespace": "shop"}, "data": {"settings.yaml": "tls:\n  secret: shop-tls\n"}}`)
	keys := func(named bool) []string {
		s := New(Options{})
		if named {
			s.SecretNames("shop", []string{"kartal-server-settings", "shop-tls"})
			s.SecretNames("infra", []string{"regcred"})
		}
		s.Pods([]Pod{p}, nil, nil)
		s.ConfigMap(cm)
		var out []string
		for _, f := range s.Report().Findings {
			if strings.HasPrefix(f.Check, "secret-in-") {
				out = append(out, f.Key)
			}
		}
		slices.Sort(out)
		return out
	}
	if got := keys(true); !slices.Equal(got, []string{"DB_PASSWORD", "JWT_SECRET"}) {
		t.Errorf("with the names: %q", got)
	}
	if got := keys(false); len(got) != 5 {
		t.Errorf("without them: %q", got)
	}
}
