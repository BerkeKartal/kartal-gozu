package fakekube

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// What security scans read beyond what the snapshots do, with
// Server.SecurityScans: the lists of each namespace, ConfigMaps whole, and
// the cluster's roles and bindings.

const rbacAPI = "/apis/rbac.authorization.k8s.io/v1"

var (
	// configShop keeps the password of a database in an ASP.NET Core
	// appsettings.json, as many apps do. It is made up, and put together so
	// that no scanner of this repository takes it for a real one.
	configShop = `{"kind":"ConfigMap","apiVersion":"v1",
		"metadata":{"name":"shop-settings","namespace":"demo","creationTimestamp":"2026-09-20T10:00:00Z"},
		"data":{"appsettings.json":"{\n  \"ConnectionStrings\": {\n    \"Db\": \"Server=db.demo;Database=shop;User Id=shop;Password=` +
		"Demo" + "-0nly-" + "Pa55" + `\"\n  },\n  \"Logging\": { \"LogLevel\": { \"Default\": \"Information\" } }\n}\n"}}`
	roleClusterAdmin = `{"metadata":{"name":"cluster-admin"},
		"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]},{"nonResourceURLs":["*"],"verbs":["*"]}]}`
	bindingMasters = `{"metadata":{"name":"cluster-admin"},
		"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},
		"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:masters"}]}`
	// A pipeline's account that was given everything, the easy way.
	bindingDeployer = `{"metadata":{"name":"ci-deployer"},
		"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},
		"subjects":[{"kind":"ServiceAccount","name":"deployer","namespace":"demo"}]}`
)

// configMaps are the ConfigMaps of the fixtures.
func (f *Server) configMaps() []string {
	if f.SecurityScans {
		return []string{configApp, configShop}
	}
	return []string{configApp}
}

// serveSecurity answers what only security scans ask for, and the
// ConfigMaps, which they read whole; it reports whether it did.
func (f *Server) serveSecurity(w http.ResponseWriter, p string, x extra, metaOnly bool) bool {
	if !f.SecurityScans {
		return false
	}
	switch p {
	case rbacAPI + "/clusterroles":
		io.WriteString(w, list(roleClusterAdmin))
		return true
	case rbacAPI + "/clusterrolebindings":
		io.WriteString(w, list(bindingMasters, bindingDeployer))
		return true
	case rbacAPI + "/roles", rbacAPI + "/rolebindings":
		io.WriteString(w, list())
		return true
	case "/apis/networking.k8s.io/v1/networkpolicies":
		var items []string
		for _, n := range x.namespaces {
			var o struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
			}
			if json.Unmarshal([]byte(n), &o) == nil {
				items = append(items, networkPolicies(o.Metadata.Name)...)
			}
		}
		io.WriteString(w, list(items...))
		return true
	case "/api/v1/configmaps":
		// Across the cluster, names only, as ever.
		if !metaOnly {
			writeStatus(w, http.StatusBadRequest, "BadRequest", "full objects requested where names were enough")
			return true
		}
		io.WriteString(w, list(metaOf(f.configMaps())...))
		return true
	}
	ns, resource, ok := namespacedList(p)
	// Other lists of the demo namespace are its own fixtures; the team
	// namespaces' pods have theirs.
	if !ok || (ns == "demo" && resource != "configmaps") {
		return false
	}
	var all []string
	switch resource {
	case "pods":
		all = f.collections(x)["/api/v1/pods"]
	case "cronjobs":
		all = f.collections(x)["/apis/batch/v1/cronjobs"]
	case "configmaps":
		all = f.configMaps()
	default:
		return false
	}
	items := inNamespace(all, ns)
	if resource == "configmaps" && metaOnly {
		items = metaOf(items)
	}
	io.WriteString(w, list(items...))
	return true
}

// namespacedList tells a list of a namespace's objects:
// /api/v1/namespaces/{ns}/{resource} or
// /apis/{group}/{version}/namespaces/{ns}/{resource}.
func namespacedList(p string) (ns, resource string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case len(parts) == 5 && parts[0] == "api" && parts[2] == "namespaces":
		return parts[3], parts[4], parts[3] != ""
	case len(parts) == 6 && parts[0] == "apis" && parts[3] == "namespaces":
		return parts[4], parts[5], parts[4] != ""
	}
	return "", "", false
}

// inNamespace keeps the objects of a namespace.
func inNamespace(items []string, ns string) []string {
	var out []string
	for _, it := range items {
		var o struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if json.Unmarshal([]byte(it), &o) == nil && o.Metadata.Namespace == ns {
			out = append(out, it)
		}
	}
	return out
}
