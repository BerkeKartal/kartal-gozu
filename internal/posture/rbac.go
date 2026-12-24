package posture

import (
	"slices"
	"sort"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Role is a Role or a ClusterRole.
type Role struct {
	Metadata Meta         `json:"metadata"`
	Rules    []PolicyRule `json:"rules"`
}

type PolicyRule struct {
	Verbs         []string `json:"verbs"`
	APIGroups     []string `json:"apiGroups"`
	Resources     []string `json:"resources"`
	ResourceNames []string `json:"resourceNames"`
}

// RoleBinding is a RoleBinding or a ClusterRoleBinding.
type RoleBinding struct {
	Metadata Meta `json:"metadata"`
	RoleRef  struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []Subject `json:"subjects"`
}

type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// RBAC is the cluster's roles and their bindings. Cluster-wide ones are
// missing when the agent may read only some namespaces.
type RBAC struct {
	Roles, ClusterRoles               []Role
	RoleBindings, ClusterRoleBindings []RoleBinding
}

// everything is the power of cluster-admin, and of any role that allows
// every verb on every resource.
const everything = "do everything"

// The powers a role can give, the worst first. Each but the first is a
// way to the others: who runs pods runs them with any service account of
// their namespace, and reads its Secrets through them.
//
// test tells whether rules give the power; namespaced, whether they do
// through a RoleBinding, which gives nothing that is of no namespace:
// nodes, users and groups, changing ClusterRoles.
var powers = []struct {
	name string
	test func(rules []PolicyRule, namespaced bool) bool
}{
	{everything, func(r []PolicyRule, _ bool) bool { return allows(r, "*", "*", "*") }},
	{"read Secrets", func(r []PolicyRule, _ bool) bool { return allowsAny(r, "", "secrets", "get", "list", "watch") }},
	// Changing what a workload runs is running it; a Job's cannot be
	// changed.
	{"run pods", func(r []PolicyRule, _ bool) bool {
		return allowsAny(r, "", "pods", "create") || allowsAny(r, "batch", "jobs", "create") ||
			allowsAny(r, "apps", "deployments", "create", "update", "patch") ||
			allowsAny(r, "apps", "daemonsets", "create", "update", "patch") ||
			allowsAny(r, "apps", "statefulsets", "create", "update", "patch") ||
			allowsAny(r, "apps", "replicasets", "create", "update", "patch") ||
			allowsAny(r, "batch", "cronjobs", "create", "update", "patch") ||
			allowsAny(r, "", "replicationcontrollers", "create", "update", "patch")
	}},
	{"run commands in pods", func(r []PolicyRule, _ bool) bool {
		return allowsAny(r, "", "pods/exec", "create", "get") || allowsAny(r, "", "pods/attach", "create", "get")
	}},
	{"make service account tokens", func(r []PolicyRule, _ bool) bool { return allowsAny(r, "", "serviceaccounts/token", "create") }},
	{"impersonate", func(r []PolicyRule, namespaced bool) bool {
		return allowsAny(r, "", "serviceaccounts", "impersonate") ||
			(!namespaced && (allowsAny(r, "", "users", "impersonate") || allowsAny(r, "", "groups", "impersonate")))
	}},
	// Binding a role, or changing one, takes holding what it gives, unless
	// one may escalate or bind.
	{"give themselves roles", func(r []PolicyRule, namespaced bool) bool {
		const g = "rbac.authorization.k8s.io"
		return allowsAny(r, g, "roles", "escalate", "bind") || allowsAny(r, g, "clusterroles", "bind") ||
			(!namespaced && allowsAny(r, g, "clusterroles", "escalate"))
	}},
	{"reach nodes' kubelets", func(r []PolicyRule, namespaced bool) bool {
		return !namespaced && allowsAny(r, "", "nodes/proxy", "get", "create")
	}},
}

// builtIn are the powers of the roles that every cluster has for its
// users, for when the agent may not read ClusterRoles: edit and admin
// read Secrets and run pods, as any service account of the namespace.
var builtIn = map[string][]string{
	"admin": {"read Secrets", "run pods", "run commands in pods", "impersonate"},
	"edit":  {"read Secrets", "run pods", "run commands in pods", "impersonate"},
}

// allowsAny tells whether rules allow any of verbs on a resource of group
// (resource or resource/subresource) on every object, not only named ones.
func allowsAny(rules []PolicyRule, group, resource string, verbs ...string) bool {
	for _, v := range verbs {
		if allows(rules, group, resource, v) {
			return true
		}
	}
	return false
}

// allows applies the API server's matching: "*" matches all, */exec every
// resource's exec.
func allows(rules []PolicyRule, group, resource, verb string) bool {
	_, sub, _ := strings.Cut(resource, "/")
	for _, r := range rules {
		if len(r.ResourceNames) > 0 {
			continue
		}
		if !slices.Contains(r.Verbs, "*") && !slices.Contains(r.Verbs, verb) {
			continue
		}
		if !slices.Contains(r.APIGroups, "*") && !slices.Contains(r.APIGroups, group) {
			continue
		}
		for _, res := range r.Resources {
			if res == "*" || res == resource || (sub != "" && res == "*/"+sub) {
				return true
			}
		}
	}
	return false
}

// granted is what a binding gives: the role's powers, where.
type granted struct {
	binding string // Kind/name, with its namespace for a RoleBinding
	role    string
	powers  []string
	// namespace is where the powers hold; empty, everywhere.
	namespace string
	// group is the group they are given to, when not to the service
	// account itself.
	group string
}

// Roles checks who gets what from the cluster's roles: anonymous users,
// cluster-admin's holders, and the workloads that hold a service account's
// token (see Pods, which must come first) that can do much.
func (s *Scanner) Roles(rb RBAC) {
	roles := map[string][]PolicyRule{}
	for _, r := range rb.Roles {
		roles["Role/"+r.Metadata.Namespace+"/"+r.Metadata.Name] = r.Rules
	}
	for _, r := range rb.ClusterRoles {
		roles["ClusterRole/"+r.Metadata.Name] = r.Rules
	}
	// grants of each service account (namespace/name).
	grants := map[string][]granted{}
	check := func(b RoleBinding, cluster bool) {
		s.looked["roleBindings"]++
		ns := b.Metadata.Namespace
		ref := b.RoleRef.Kind + "/" + b.RoleRef.Name
		key := ref
		if b.RoleRef.Kind == "Role" {
			key = "Role/" + ns + "/" + b.RoleRef.Name
		}
		rules, known := roles[key]
		var ps []string
		for _, p := range powers {
			if p.test(rules, !cluster) {
				ps = append(ps, p.name)
			}
		}
		if !known && b.RoleRef.Kind == "ClusterRole" && len(rb.ClusterRoles) == 0 {
			ps = slices.Clone(builtIn[b.RoleRef.Name])
		}
		// cluster-admin's rules may not be readable; who does everything
		// needs no other power named.
		if (b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == "cluster-admin") || slices.Contains(ps, everything) {
			ps = []string{everything}
		}
		object := "RoleBinding/" + b.Metadata.Name
		where := ns
		if cluster {
			object, where = "ClusterRoleBinding/"+b.Metadata.Name, ""
		}
		for _, sub := range b.Subjects {
			who := subjectName(sub, ns)
			holders, everyone := tokenHolders(sub, ns)
			if anonymous(sub) && (len(ps) > 0 || (!known && !benignPublic[b.RoleRef.Name]) || readsAnything(b.RoleRef.Name, rules)) {
				severity := High
				if len(ps) > 0 {
					severity = Critical
				}
				s.add(protocol.SecurityFinding{Check: "anonymous-access", Severity: severity, Namespace: where, Object: object,
					Detail: who + " → " + ref + powerList(ps)})
			}
			if cluster && slices.Contains(ps, everything) {
				// Given to service accounts, it is any pod's of theirs; to
				// everyone, any pod's at all.
				severity, in := Medium, ""
				switch {
				case everyone:
					severity = Critical
				case holders != "":
					severity = High
					in, _, _ = strings.Cut(holders, "/")
				}
				s.add(protocol.SecurityFinding{Check: "cluster-admin", Severity: severity, Namespace: in,
					Object: object, Detail: who + " → " + ref, System: systemSubject(sub, ns)})
			}
			if holders != "" && len(ps) > 0 {
				g := granted{binding: object, role: ref, powers: ps, namespace: where}
				if sub.Kind == "Group" {
					g.group = sub.Name
				}
				grants[holders] = append(grants[holders], g)
			}
		}
	}
	for _, b := range rb.ClusterRoleBindings {
		check(b, true)
	}
	for _, b := range rb.RoleBindings {
		check(b, false)
	}
	// The workloads whose pods hold a token that can do much: given to
	// their service account, to those of their namespace, or to all.
	keys := make([]string, 0, len(s.tokens))
	for k := range s.tokens {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ns, _, _ := strings.Cut(k, "/")
		gs := slices.Concat(grants[k], grants[ns+"/*"], grants["*"])
		for _, w := range s.tokens[k] {
			for _, g := range gs {
				severity := Medium
				switch {
				case g.namespace == "" && slices.Contains(g.powers, everything):
					severity = Critical
				case g.namespace == "":
					severity = High
				case slices.Contains(g.powers, everything):
					severity = High
				}
				scope := "in every namespace"
				if g.namespace != "" {
					scope = "in namespace " + g.namespace
				}
				through := ""
				if g.group != "" {
					through = ", through Group " + g.group
				}
				s.add(protocol.SecurityFinding{Check: "powerful-workload", Severity: severity, Namespace: w.namespace,
					Object: w.object, Detail: "service account " + strings.TrimPrefix(k, w.namespace+"/") + " can " +
						strings.Join(g.powers, ", ") + " " + scope + " (" + g.binding + " → " + g.role + through + ")", Windows: w.windows})
			}
		}
	}
}

// The roles that Kubernetes and OpenShift give anonymous users themselves:
// the API server's version and health, and asking what one may do.
var benignPublic = map[string]bool{
	"system:public-info-viewer": true, "system:discovery": true, "system:basic-user": true,
	"system:openshift:public-info-viewer": true, "system:scope-impersonation": true, "system:oauth-token-deleter": true,
	"system:webhook": true,
}

// ownPublic are the resources that OpenShift's roles for anonymous users
// name: the addresses that start a build, which hold a secret of their own,
// and ending one's own token.
var ownPublic = map[string][]string{
	"system:webhook":             {"buildconfigs/webhooks"},
	"system:oauth-token-deleter": {"oauthaccesstokens", "oauthauthorizetokens"},
}

// readsAnything tells rules of a role that let anyone read objects, the
// reviews of access that everyone may ask for aside.
func readsAnything(role string, rules []PolicyRule) bool {
	for _, r := range rules {
		if own := ownPublic[role]; own != nil && !slices.ContainsFunc(r.Resources, func(res string) bool { return !slices.Contains(own, res) }) {
			continue
		}
		for _, g := range r.APIGroups {
			if g == "authorization.k8s.io" || g == "authentication.k8s.io" {
				continue
			}
			if len(r.Resources) > 0 {
				return true
			}
		}
	}
	return false
}

func anonymous(s Subject) bool {
	return (s.Kind == "User" && s.Name == "system:anonymous") || (s.Kind == "Group" && s.Name == "system:unauthenticated")
}

func subjectNamespace(s Subject, bindingNS string) string {
	if s.Kind != "ServiceAccount" {
		return ""
	}
	if s.Namespace != "" {
		return s.Namespace
	}
	return bindingNS
}

func subjectName(s Subject, bindingNS string) string {
	if s.Kind == "ServiceAccount" {
		return "ServiceAccount " + subjectNamespace(s, bindingNS) + "/" + s.Name
	}
	return s.Kind + " " + s.Name
}

// tokenHolders tells whose tokens a subject is: namespace/name for a
// service account (a User system:serviceaccount:namespace:name too),
// namespace/* for the group of those of a namespace, * for every one
// (system:serviceaccounts, and system:authenticated, which everyone signed
// in is in); everyone says it is all of them.
func tokenHolders(s Subject, bindingNS string) (holders string, everyone bool) {
	switch {
	case s.Kind == "ServiceAccount":
		return subjectNamespace(s, bindingNS) + "/" + s.Name, false
	case s.Kind == "User":
		if rest, ok := strings.CutPrefix(s.Name, "system:serviceaccount:"); ok {
			if ns, name, ok := strings.Cut(rest, ":"); ok && ns != "" && name != "" {
				return ns + "/" + name, false
			}
		}
	case s.Kind == "Group" && (s.Name == "system:serviceaccounts" || s.Name == "system:authenticated"):
		return "*", true
	case s.Kind == "Group":
		if ns, ok := strings.CutPrefix(s.Name, "system:serviceaccounts:"); ok && ns != "" {
			return ns + "/*", false
		}
	}
	return "", false
}

// systemSubject tells the cluster's own: system:masters, system: users,
// and the service accounts of its namespaces. The groups of everyone, or
// of every service account, are no one's own.
func systemSubject(s Subject, bindingNS string) bool {
	switch holders, everyone := tokenHolders(s, bindingNS); {
	case everyone || anonymous(s):
		return false
	case holders != "":
		ns, _, _ := strings.Cut(holders, "/")
		return System(ns)
	}
	return strings.HasPrefix(s.Name, "system:")
}

func powerList(ps []string) string {
	if len(ps) == 0 {
		return ""
	}
	return " (" + strings.Join(ps, ", ") + ")"
}
