package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/posture"
)

var (
	errSecurityDisabled = errors.New("security scans are disabled on this agent (KARTAL_SECURITY_SCAN=false)")
	errSecurityRunning  = errors.New("a security scan is running on this agent already")
	errLimited          = errors.New("limited by KARTAL_NAMESPACES")
)

// configMapPage is how many ConfigMaps a security scan reads at once.
const configMapPage = 8

// securityScan checks how the cluster's workloads are set up for security
// (package posture) and returns what it finds. Only findings leave the
// cluster: secrets masked, their fingerprints keyed with SecurityKey.
//
// Pods, CronJobs and ConfigMaps are read a namespace at a time, so that a
// large cluster's never all sit in the agent's memory at once. What the
// agent may not read is left out and said in the report; only pods are a
// must.
func (e *Executor) securityScan(ctx context.Context) (string, error) {
	if !e.scanning.CompareAndSwap(false, true) {
		return "", errSecurityRunning
	}
	defer e.scanning.Store(false)
	start := e.now()
	s := posture.New(posture.Options{Key: e.SecurityKey})
	skip := func(what string, err error) {
		switch {
		case kube.IsForbidden(err):
			s.Skip(what + ": the agent may not read them")
		case kube.IsNotFound(err), errors.Is(err, errLimited):
			s.Skip(what + ": " + err.Error())
		default:
			// It may be read the next time: what is not found now was not
			// put right for that.
			s.Miss(what + ": " + err.Error())
		}
	}

	nss, names, err := e.securityNamespaces(ctx)
	if err != nil {
		what := "Pod Security levels (namespaces)"
		if names == nil {
			what = "namespaces: Pod Security levels, and the ConfigMaps of namespaces without pods"
		}
		skip(what, err)
	}
	if names == nil {
		// The namespaces could not be listed: those of the pods will do.
		metas, err := kube.ListMeta(ctx, e.Kube, "/api/v1/pods", 0)
		if err != nil {
			return "", fmt.Errorf("pods: %w", err)
		}
		for _, m := range metas {
			if !slices.Contains(names, m.Namespace) {
				names = append(names, m.Namespace)
			}
		}
		slices.Sort(names)
	}
	var nodes []posture.Node
	if len(e.Namespaces) == 0 {
		metas, err := kube.ListMeta(ctx, e.Kube, "/api/v1/nodes", 0)
		if err != nil {
			skip("nodes (Windows pods are told by their own settings)", err)
		}
		for _, m := range metas {
			nodes = append(nodes, posture.Node{Metadata: m})
		}
	}

	// The Secrets' names, not their contents (metadata only), of every
	// namespace before any is scanned: a variable set to one, or to
	// namespace/name of one in a namespace scanned later, names it and holds
	// no secret. An agent that may not list Secrets scans without them.
	secretsSkipped := false
	for _, ns := range names {
		metas, err := kube.ListMeta(ctx, e.Kube, "/api/v1/namespaces/"+kube.Seg(ns)+"/secrets", 0)
		if kube.IsForbidden(err) {
			break
		}
		if err != nil && !kube.IsNotFound(err) && !secretsSkipped {
			secretsSkipped = true
			skip("the Secrets' names (one that is named may be taken for a secret)", err)
		}
		secretNames := make([]string, 0, len(metas))
		for _, m := range metas {
			secretNames = append(secretNames, m.Name)
		}
		s.SecretNames(ns, secretNames)
	}

	pods := map[string]int{}
	cronJobsSkipped, configMapsSkipped := false, false
	for _, ns := range names {
		base := "/namespaces/" + kube.Seg(ns)
		ps, err := kube.ListAll[posture.Pod](ctx, e.Kube, "/api/v1"+base+"/pods", nil)
		if err != nil {
			return "", fmt.Errorf("pods of %s: %w", ns, err)
		}
		cjs, err := kube.ListAll[posture.CronJob](ctx, e.Kube, "/apis/batch/v1"+base+"/cronjobs", nil)
		if err != nil && !cronJobsSkipped {
			cronJobsSkipped = true
			skip("CronJobs between runs", err)
		}
		pods[ns] = len(ps)
		s.Pods(ps, cjs, nodes)
		// A ConfigMap holds up to 1 MiB: a few at a time, or a namespace
		// of dashboards would not fit in the agent's memory.
		err = kube.EachPage(ctx, e.Kube, "/api/v1"+base+"/configmaps", configMapPage, func(cms []posture.ConfigMap) error {
			for _, cm := range cms {
				s.ConfigMap(cm)
			}
			return ctx.Err()
		})
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if !configMapsSkipped {
				configMapsSkipped = true
				skip("ConfigMaps", err)
			}
		}
	}

	if svcs, err := listScoped[posture.Service](ctx, e, "/api/v1", "services", names); err != nil {
		skip("Services", err)
	} else {
		s.Services(svcs)
	}
	if ings, err := listScoped[posture.Ingress](ctx, e, "/apis/networking.k8s.io/v1", "ingresses", names); err != nil {
		skip("Ingresses", err)
	} else {
		s.Ingresses(ings)
	}
	if nps, err := listScoped[posture.Namespace](ctx, e, "/apis/networking.k8s.io/v1", "networkpolicies", names); err != nil {
		skip("NetworkPolicies", err)
	} else {
		policies := map[string]int{}
		for _, np := range nps {
			policies[np.Metadata.Namespace]++
		}
		s.NetworkPolicies(pods, policies)
	}
	if nss != nil {
		s.PodSecurity(nss, pods)
	}
	s.Roles(e.securityRoles(ctx, names, skip))

	rep := s.Report()
	rep.Millis = e.now().Sub(start).Milliseconds()
	return marshal(rep)
}

// securityNamespaces are the namespaces to scan: all, or those the agent
// is limited to. nss, with their labels, is nil when they could not be
// read; names are there all the same.
func (e *Executor) securityNamespaces(ctx context.Context) (nss []posture.Namespace, names []string, err error) {
	if len(e.Namespaces) == 0 {
		nss, err = kube.ListAll[posture.Namespace](ctx, e.Kube, "/api/v1/namespaces", nil)
		if err != nil {
			return nil, nil, err
		}
		for _, ns := range nss {
			names = append(names, ns.Metadata.Name)
		}
		slices.Sort(names)
		return nss, names, nil
	}
	names = slices.Clone(e.Namespaces)
	slices.Sort(names)
	for _, n := range names {
		var ns posture.Namespace
		if err := e.Kube.Get(ctx, "/api/v1/namespaces/"+kube.Seg(n), &ns); err != nil {
			return nil, names, err
		}
		nss = append(nss, ns)
	}
	return nss, names, nil
}

// securityRoles reads the roles and their bindings, those the agent may:
// a cluster's roles are read only with rbac-security.yaml applied.
func (e *Executor) securityRoles(ctx context.Context, names []string, skip func(string, error)) posture.RBAC {
	const rbac = "/apis/rbac.authorization.k8s.io/v1"
	var rb posture.RBAC
	var err error
	if len(e.Namespaces) == 0 {
		if rb.ClusterRoles, err = kube.ListAll[posture.Role](ctx, e.Kube, rbac+"/clusterroles", nil); err != nil {
			skip("ClusterRoles (apply deploy/agent/rbac-security.yaml)", err)
		}
		if rb.ClusterRoleBindings, err = kube.ListAll[posture.RoleBinding](ctx, e.Kube, rbac+"/clusterrolebindings", nil); err != nil {
			skip("ClusterRoleBindings (apply deploy/agent/rbac-security.yaml)", err)
		}
	} else {
		s := "ClusterRoles and their bindings: the agent sees only some namespaces"
		skip(s, errLimited)
	}
	if rb.Roles, err = listScoped[posture.Role](ctx, e, rbac, "roles", names); err != nil {
		skip("Roles", err)
	}
	if rb.RoleBindings, err = listScoped[posture.RoleBinding](ctx, e, rbac, "rolebindings", names); err != nil {
		skip("RoleBindings", err)
	}
	return rb
}

// listScoped lists a namespaced resource across the cluster, or in each of
// names when the agent is limited to some namespaces.
func listScoped[T any](ctx context.Context, e *Executor, prefix, resource string, names []string) ([]T, error) {
	if len(e.Namespaces) == 0 {
		return kube.ListAll[T](ctx, e.Kube, prefix+"/"+resource, nil)
	}
	var all []T
	for _, ns := range names {
		items, err := kube.ListAll[T](ctx, e.Kube, prefix+"/namespaces/"+kube.Seg(ns)+"/"+resource, nil)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
	}
	return all, nil
}
