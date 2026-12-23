package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// securityAPI is an API server for security scans: lists by path, served
// ?limit= items at a time, single objects by path, and 403 for the paths
// forbid names. It notes every request.
type securityAPI struct {
	lists  map[string][]string
	gets   map[string]string
	forbid func(path string) bool
	busy   func(path string) bool

	mu    sync.Mutex
	asked []string // path?query
}

func (a *securityAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.asked = append(a.asked, r.URL.RequestURI())
	a.mu.Unlock()
	p := r.URL.Path
	status := func(code int, reason string) {
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"kind":"Status","status":"Failure","reason":%q,"message":%q}`, reason, strings.ToLower(reason)+": "+p)
	}
	if r.Method != http.MethodGet {
		status(http.StatusMethodNotAllowed, "MethodNotAllowed")
		return
	}
	if a.forbid != nil && a.forbid(p) {
		status(http.StatusForbidden, "Forbidden")
		return
	}
	if a.busy != nil && a.busy(p) {
		status(http.StatusInternalServerError, "InternalError")
		return
	}
	// Secrets are listed by their names alone, never with their data.
	if strings.HasSuffix(p, "/secrets") && !strings.Contains(r.Header.Get("Accept"), "as=PartialObjectMetadataList") {
		status(http.StatusNotAcceptable, "NotAcceptable")
		return
	}
	if obj, ok := a.gets[p]; ok {
		io.WriteString(w, obj)
		return
	}
	items, ok := a.lists[p]
	if !ok {
		status(http.StatusNotFound, "NotFound")
		return
	}
	from, _ := strconv.Atoi(r.URL.Query().Get("continue"))
	to := len(items)
	if limit, _ := strconv.Atoi(r.URL.Query().Get("limit")); limit > 0 {
		to = min(from+limit, len(items))
	}
	next := ""
	if to < len(items) {
		next = strconv.Itoa(to)
	}
	fmt.Fprintf(w, `{"metadata":{"continue":%q},"items":[%s]}`, next, strings.Join(items[from:to], ","))
}

// paths are the paths asked for, each once.
func (a *securityAPI) paths() []string {
	var out []string
	for _, q := range a.requests() {
		p, _, _ := strings.Cut(q, "?")
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func (a *securityAPI) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.asked)
}

// namespacedLists are the namespaced resources a scan lists.
var namespacedLists = [][2]string{
	{"/api/v1", "pods"}, {"/api/v1", "configmaps"}, {"/api/v1", "services"}, {"/apis/batch/v1", "cronjobs"},
	{"/apis/networking.k8s.io/v1", "ingresses"}, {"/apis/networking.k8s.io/v1", "networkpolicies"},
	{"/apis/rbac.authorization.k8s.io/v1", "roles"}, {"/apis/rbac.authorization.k8s.io/v1", "rolebindings"}, {"/api/v1", "secrets"},
}

type kubeLists map[string][]string

// add puts objects in the list of their namespace and in the cluster's.
func (l kubeLists) add(prefix, resource, ns string, objs ...string) {
	for _, o := range objs {
		l[prefix+"/"+resource] = append(l[prefix+"/"+resource], o)
		l[prefix+"/namespaces/"+ns+"/"+resource] = append(l[prefix+"/namespaces/"+ns+"/"+resource], o)
	}
}

// The secrets of the cluster below, never whole in a source file.
var (
	envPassword = "Pr0d-" + "S3cr3t!x9"
	dbPassword  = "Db" + "P4ss-7z!q"
)

// securityCluster is a shop with a Deployment of two replicas, a Windows
// pod, a CronJob's pod and settings with a connection string in them;
// kube-system with kube-proxy; and a namespace without pods.
func securityCluster() *securityAPI {
	nss := []string{"empty", "kube-system", "shop"}
	l := kubeLists{}
	for _, r := range namespacedLists {
		l[r[0]+"/"+r[1]] = nil
		for _, ns := range nss {
			l[r[0]+"/namespaces/"+ns+"/"+r[1]] = nil
		}
	}
	gets := map[string]string{}
	for _, ns := range nss {
		obj := `{"metadata": {"name": "` + ns + `", "labels": {"kubernetes.io/metadata.name": "` + ns + `"}}}`
		l["/api/v1/namespaces"] = append(l["/api/v1/namespaces"], obj)
		gets["/api/v1/namespaces/"+ns] = obj
	}
	l["/api/v1/nodes"] = []string{
		`{"metadata": {"name": "lin1", "labels": {"kubernetes.io/os": "linux"}}}`,
		`{"metadata": {"name": "win1", "labels": {"kubernetes.io/os": "windows"}}}`,
	}
	web := func(name string) string {
		return `{"metadata": {"name": "` + name + `", "namespace": "shop", "labels": {"app": "web", "pod-template-hash": "abc12"},
			"ownerReferences": [{"kind": "ReplicaSet", "name": "web-abc12", "controller": true}]},
			"spec": {"serviceAccountName": "web", "nodeName": "lin1",
				"volumes": [{"name": "kube-api-access-1", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}],
				"containers": [{"name": "app", "image": "shop/web:latest", "env": [{"name": "DB_PASSWORD", "value": "` + envPassword + `"},
					{"name": "SETTINGS_SECRET", "value": "web-settings"}],
					"securityContext": {"privileged": true}}]}}`
	}
	l.add("/api/v1", "pods", "shop", web("web-abc12-x1"), web("web-abc12-x2"),
		`{"metadata": {"name": "iis", "namespace": "shop"}, "spec": {"nodeName": "win1",
			"containers": [{"name": "site", "image": "mcr.microsoft.com/dotnet/aspnet:8.0",
				"env": [{"name": "ASPNETCORE_ENVIRONMENT", "value": "Development"}]}]}}`,
		`{"metadata": {"name": "backup-29000000-q7x2z", "namespace": "shop",
			"ownerReferences": [{"kind": "Job", "name": "backup-29000000", "controller": true}]},
			"spec": {"containers": [{"name": "dump", "image": "postgres:16"}]}}`)
	l.add("/api/v1", "pods", "kube-system",
		`{"metadata": {"name": "kube-proxy-7xk2p", "namespace": "kube-system", "labels": {"controller-revision-hash": "5f6d"},
			"ownerReferences": [{"kind": "DaemonSet", "name": "kube-proxy", "controller": true}]},
			"spec": {"hostNetwork": true, "nodeName": "lin1",
				"containers": [{"name": "kube-proxy", "image": "registry.k8s.io/kube-proxy:v1.31.0", "securityContext": {"privileged": true}}]}}`)
	l.add("/api/v1", "secrets", "shop", `{"metadata": {"name": "web-settings", "namespace": "shop"}}`)
	l.add("/api/v1", "configmaps", "shop", `{"metadata": {"name": "app-settings", "namespace": "shop"},
		"data": {"appsettings.json": "{\n  \"ConnectionStrings\": {\n    \"Shop\": \"Server=db;Database=shop;User Id=sa;Password=`+dbPassword+`;\"\n  }\n}\n"}}`)
	for i := range 10 {
		l.add("/api/v1", "configmaps", "shop", `{"metadata": {"name": "cm-`+strconv.Itoa(i)+`", "namespace": "shop"}, "data": {"LOG_LEVEL": "info"}}`)
	}
	l.add("/api/v1", "configmaps", "empty", `{"metadata": {"name": "kube-root-ca.crt", "namespace": "empty"},
		"data": {"ca.crt": "-----BEGIN CERTIFICATE-----\nMIIBdzCCAR2gAwIBAgIBADAKBggqhkjOPQQDAjAjMSEwHwYDVQQDDBhrM3Mtc2Vy\ndmVyLWNhQDE3MDAwMDAwMDAwHhcNMjMxMTE0MjIxMzIwWhcNMzMxMTExMjIxMzIw\n-----END CERTIFICATE-----\n"}}`)
	l.add("/api/v1", "services", "shop", `{"metadata": {"name": "web", "namespace": "shop"},
		"spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": 30080}]}}`)
	l.add("/apis/networking.k8s.io/v1", "ingresses", "shop", `{"metadata": {"name": "web", "namespace": "shop"},
		"spec": {"rules": [{"host": "shop.example.org"}]}}`)
	l["/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"] = []string{`{"metadata": {"name": "web-admin"},
		"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "shop"}]}`}
	l.add("/apis/rbac.authorization.k8s.io/v1", "rolebindings", "shop", `{"metadata": {"name": "web-edit", "namespace": "shop"},
		"roleRef": {"kind": "ClusterRole", "name": "edit"}, "subjects": [{"kind": "ServiceAccount", "name": "web"}]}`)
	return &securityAPI{lists: l, gets: gets}
}

func securityScan(t *testing.T, api *securityAPI, e *Executor) protocol.SecurityReport {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	e.Kube = kube.New(srv.URL, "token", false)
	res := run(t, e, protocol.Command{Type: protocol.CommandSecurityScan})
	if !res.OK {
		t.Fatalf("scan: %+v", res)
	}
	for _, raw := range []string{envPassword, dbPassword} {
		if strings.Contains(res.Output, raw) {
			t.Fatalf("the report holds a secret whole: %s", res.Output)
		}
	}
	var rep protocol.SecurityReport
	if err := json.Unmarshal([]byte(res.Output), &rep); err != nil {
		t.Fatal(err)
	}
	t.Logf("found:\n%s\nskipped: %q", strings.Join(findings(rep), "\n"), rep.Skipped)
	return rep
}

func findings(rep protocol.SecurityReport) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, fmt.Sprintf("%s %s %s %s %s", f.Severity, f.Check, f.Namespace, f.Object, f.Container))
	}
	return out
}

// finding is the report's one finding of check on object, or fails.
func finding(t *testing.T, rep protocol.SecurityReport, check, ns, object string) protocol.SecurityFinding {
	t.Helper()
	var got []protocol.SecurityFinding
	for _, f := range rep.Findings {
		if f.Check == check && f.Namespace == ns && f.Object == object {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d %s on %s/%s in\n%s", len(got), check, ns, object, strings.Join(findings(rep), "\n"))
	}
	return got[0]
}

func TestSecurityScan(t *testing.T) {
	api := securityCluster()
	api.forbid = func(p string) bool {
		return strings.HasSuffix(p, "/cronjobs") || p == "/apis/rbac.authorization.k8s.io/v1/clusterroles"
	}
	key := []byte("fingerprints of this cluster")
	rep := securityScan(t, api, &Executor{AllowSecurity: true, SecurityKey: key})

	// The two replicas are one workload, checked once.
	f := finding(t, rep, "privileged", "shop", "Deployment/web")
	if f.Container != "app" || f.System || f.Windows {
		t.Errorf("%+v", f)
	}
	f = finding(t, rep, "secret-in-env", "shop", "Deployment/web")
	if f.Fingerprint != secrets.FingerprintWith(key, envPassword) || f.Fingerprint == secrets.Fingerprint(envPassword) || f.Masked == "" {
		t.Errorf("the fingerprint is not keyed: %+v", f)
	}
	finding(t, rep, "latest-image", "shop", "Deployment/web")
	if f := finding(t, rep, "debug-mode", "shop", "Pod/iis"); !f.Windows {
		t.Errorf("the pod on the Windows node was not told Windows: %+v", f)
	}
	finding(t, rep, "secret-in-configmap", "shop", "ConfigMap/app-settings")
	finding(t, rep, "exposed-service", "shop", "Service/web")
	finding(t, rep, "ingress-without-tls", "shop", "Ingress/web")
	finding(t, rep, "no-network-policy", "shop", "Namespace/shop")
	finding(t, rep, "no-pod-security", "shop", "Namespace/shop")
	if f := finding(t, rep, "privileged", "kube-system", "DaemonSet/kube-proxy"); !f.System {
		t.Errorf("kube-proxy is the cluster's own: %+v", f)
	}
	if f := finding(t, rep, "cluster-admin", "shop", "ClusterRoleBinding/web-admin"); f.Severity != secrets.High {
		t.Errorf("%+v", f)
	}
	// cluster-admin is known by name, edit as the role every cluster has:
	// the agent may not read ClusterRoles here.
	var powers []string
	for _, f := range rep.Findings {
		if f.Check == "powerful-workload" {
			powers = append(powers, f.Severity+" "+f.Object+" "+f.Detail)
		}
	}
	slices.Sort(powers)
	want := []string{
		"CRITICAL Deployment/web service account web can do everything in every namespace (ClusterRoleBinding/web-admin → ClusterRole/cluster-admin)",
		"MEDIUM Deployment/web service account web can read Secrets, run pods, run commands in pods, impersonate in namespace shop (RoleBinding/web-edit → ClusterRole/edit)",
	}
	if !slices.Equal(powers, want) {
		t.Errorf("powerful workloads:\n%s", strings.Join(powers, "\n"))
	}
	for _, f := range rep.Findings {
		if f.Namespace == "empty" {
			t.Errorf("the CA certificate of a namespace without pods was taken for a secret: %+v", f)
		}
	}

	if rep.Looked["pods"] != 5 || rep.Looked["workloads"] != 4 || rep.Looked["configMaps"] != 12 || rep.Looked["namespaces"] != 3 {
		t.Errorf("looked at %v", rep.Looked)
	}
	for _, want := range []string{"CronJobs between runs: the agent may not read them",
		"ClusterRoles (apply deploy/agent/rbac-security.yaml): the agent may not read them"} {
		if !slices.Contains(rep.Skipped, want) {
			t.Errorf("%q not among the skipped: %q", want, rep.Skipped)
		}
	}
	if len(rep.Skipped) != 2 {
		t.Errorf("skipped %q", rep.Skipped)
	}

	// ConfigMaps come a few at a time: eleven in shop are two pages.
	var pages []string
	for _, q := range api.requests() {
		if p, query, _ := strings.Cut(q, "?"); p == "/api/v1/namespaces/shop/configmaps" {
			pages = append(pages, query)
		}
	}
	if !slices.Equal(pages, []string{"limit=8", "continue=8&limit=8"}) {
		t.Errorf("ConfigMaps of shop were read with %q", pages)
	}
}

// Limited to some namespaces, the agent asks for nothing beyond them.
func TestSecurityScanNamespaced(t *testing.T) {
	api := securityCluster()
	rep := securityScan(t, api, &Executor{AllowSecurity: true, Namespaces: []string{"shop"}})
	for _, p := range api.paths() {
		if p != "/api/v1/namespaces/shop" && !strings.Contains(p, "/namespaces/shop/") {
			t.Errorf("a scan of shop asked for %s", p)
		}
	}
	for _, f := range rep.Findings {
		if f.Namespace != "shop" {
			t.Errorf("found outside shop: %+v", f)
		}
	}
	finding(t, rep, "privileged", "shop", "Deployment/web")
	finding(t, rep, "no-pod-security", "shop", "Namespace/shop")
	if f := finding(t, rep, "powerful-workload", "shop", "Deployment/web"); !strings.Contains(f.Detail, "RoleBinding/web-edit → ClusterRole/edit") {
		t.Errorf("%+v", f)
	}
	want := []string{"ClusterRoles and their bindings: the agent sees only some namespaces: limited by KARTAL_NAMESPACES"}
	if !slices.Equal(rep.Skipped, want) {
		t.Errorf("skipped %q", rep.Skipped)
	}
}

// When the namespaces may not be listed, those of the pods are scanned.
func TestSecurityScanWithoutNamespaces(t *testing.T) {
	api := securityCluster()
	api.forbid = func(p string) bool { return p == "/api/v1/namespaces" }
	rep := securityScan(t, api, &Executor{AllowSecurity: true})
	finding(t, rep, "secret-in-configmap", "shop", "ConfigMap/app-settings")
	for _, f := range rep.Findings {
		if f.Check == "no-pod-security" {
			t.Errorf("Pod Security levels without the namespaces' labels: %+v", f)
		}
	}
	if rep.Looked["configMaps"] != 11 {
		t.Errorf("looked at %v", rep.Looked)
	}
	want := "namespaces: Pod Security levels, and the ConfigMaps of namespaces without pods: the agent may not read them"
	if !slices.Contains(rep.Skipped, want) {
		t.Errorf("skipped %q", rep.Skipped)
	}
}

// What the agent may not read at all is left out of every scan; what the
// API server did not give this time makes the report an incomplete one.
func TestSecurityScanIncomplete(t *testing.T) {
	for _, c := range []struct {
		name         string
		forbid, busy string
		incomplete   bool
		says         string
	}{
		{"all read", "", "", false, ""},
		{"never read", "/configmaps", "", false, "ConfigMaps: the agent may not read them"},
		{"not this time", "", "/configmaps", true, "ConfigMaps: "},
		{"not this time, the names of Secrets", "", "/secrets", true, "the Secrets' names"},
		{"not this time, who may do what", "", "/clusterrolebindings", true, "ClusterRoleBindings"},
	} {
		api := securityCluster()
		at := func(end string) func(string) bool {
			return func(p string) bool { return end != "" && strings.HasSuffix(p, end) }
		}
		api.forbid, api.busy = at(c.forbid), at(c.busy)
		rep := securityScan(t, api, &Executor{AllowSecurity: true})
		if rep.Incomplete != c.incomplete || c.says != "" && !strings.Contains(strings.Join(rep.Skipped, "\n"), c.says) {
			t.Errorf("%s: incomplete %v, skipped %q", c.name, rep.Incomplete, rep.Skipped)
		}
	}
}

func TestSecurityScanRefused(t *testing.T) {
	// Without pods there is nothing to scan.
	api := securityCluster()
	api.forbid = func(p string) bool { return strings.HasSuffix(p, "/pods") }
	srv := httptest.NewServer(api)
	defer srv.Close()
	kc := kube.New(srv.URL, "token", false)
	cmd := protocol.Command{Type: protocol.CommandSecurityScan}
	if res := run(t, &Executor{Kube: kc}, cmd); res.OK || !strings.Contains(res.Error, "KARTAL_SECURITY_SCAN") {
		t.Errorf("disabled: %+v", res)
	}
	if slices.Contains((&Executor{}).Capabilities(), protocol.CapabilitySecurity) ||
		!slices.Contains((&Executor{AllowSecurity: true}).Capabilities(), protocol.CapabilitySecurity) {
		t.Error("capabilities")
	}
	e := &Executor{Kube: kc, AllowSecurity: true}
	e.scanning.Store(true)
	if res := run(t, e, cmd); res.OK || !strings.Contains(res.Error, "running") {
		t.Errorf("a second scan at once: %+v", res)
	}
	e.scanning.Store(false)
	if res := run(t, e, cmd); res.OK || !strings.Contains(res.Error, "pods") {
		t.Errorf("pods forbidden: %+v", res)
	}
	if e.scanning.Load() {
		t.Error("a failed scan stays running")
	}
}

// The demo's fake API holds what a scan reads, a password in an
// appsettings.json among it: the demo shows a scan that found things, and
// skipped nothing.
func TestSecurityScanOfTheDemo(t *testing.T) {
	srv := httptest.NewServer(&fakekube.Server{Extra: 3, Network: true, SecurityScans: true})
	t.Cleanup(srv.Close)
	e := &Executor{Kube: kube.New(srv.URL, fakekube.Token, false), AllowSecurity: true, SecurityKey: []byte("key")}
	res := run(t, e, protocol.Command{Type: protocol.CommandSecurityScan})
	if !res.OK {
		t.Fatalf("scan: %+v", res)
	}
	if strings.Contains(res.Output, "Demo-0nly-Pa55") {
		t.Fatalf("the report holds the password whole: %s", res.Output)
	}
	var rep protocol.SecurityReport
	if err := json.Unmarshal([]byte(res.Output), &rep); err != nil {
		t.Fatal(err)
	}
	t.Logf("found:\n%s", strings.Join(findings(rep), "\n"))
	if len(rep.Skipped) != 0 {
		t.Errorf("skipped: %q", rep.Skipped)
	}
	if f := finding(t, rep, "secret-in-configmap", "demo", "ConfigMap/shop-settings"); f.Severity != secrets.High || !strings.HasPrefix(f.Key, "appsettings.json") || f.Line != 3 || f.Masked == "" {
		t.Errorf("the password: %+v", f)
	}
	if f := finding(t, rep, "cluster-admin", "demo", "ClusterRoleBinding/ci-deployer"); f.Severity != secrets.High || f.System {
		t.Errorf("the pipeline's account: %+v", f)
	}
	if rep.Looked["pods"] == 0 || rep.Looked["configMaps"] != 2 || rep.Looked["namespaces"] < 5 {
		t.Errorf("looked: %v", rep.Looked)
	}
}

// A variable set to the name of a Secret names it: the scan knows the
// Secrets' names, listed without their data. An agent that may not list
// them asks once, and takes the variable for a secret.
func TestSecurityScanSecretNames(t *testing.T) {
	named := func(rep protocol.SecurityReport) bool {
		for _, f := range rep.Findings {
			if f.Key == "SETTINGS_SECRET" {
				return true
			}
		}
		return false
	}
	api := securityCluster()
	// Set to namespace/name of a Secret of a namespace scanned later.
	kubeLists(api.lists).add("/api/v1", "configmaps", "empty", `{"metadata": {"name": "registry", "namespace": "empty"},
		"data": {"REGISTRY_SECRET": "shop/web-settings"}}`)
	rep := securityScan(t, api, &Executor{AllowSecurity: true})
	if named(rep) {
		t.Error("SETTINGS_SECRET=web-settings taken for a secret")
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Key, "REGISTRY_SECRET") {
			t.Errorf("REGISTRY_SECRET=shop/web-settings taken for a secret: %+v", f)
		}
	}
	api = securityCluster()
	api.forbid = func(p string) bool { return strings.HasSuffix(p, "/secrets") }
	rep = securityScan(t, api, &Executor{AllowSecurity: true})
	if !named(rep) {
		t.Error("without the Secrets' names, SETTINGS_SECRET is no finding")
	}
	n := 0
	for _, p := range api.paths() {
		if strings.HasSuffix(p, "/secrets") {
			n++
		}
	}
	if n != 1 || slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "Secret") }) {
		t.Errorf("asked for Secrets %d times, skipped %q", n, rep.Skipped)
	}
}
