// Package posture looks at how a cluster's workloads are set up for
// security: what they may do to their nodes (privileged containers, the
// node's namespaces, files and ports, capabilities), whom they run as, what
// they keep in the open (passwords and tokens in environment variables,
// command lines and ConfigMaps), what is reachable from outside the
// cluster, and what the cluster's roles give to whom.
//
// It reads only what the Kubernetes API holds, so it works the same on any
// distribution, and it knows Windows pods, to which Linux's settings do
// not apply (and the other way round). Secrets it finds are masked and
// fingerprinted by package secrets: a report never holds one whole.
package posture

import (
	"sort"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// The severities, as package secrets and the image scanner say them.
const (
	Critical = secrets.Critical
	High     = secrets.High
	Medium   = secrets.Medium
	Low      = secrets.Low
)

// Titles says each check in a few words. The UI says them, why they matter
// and what to do in the reader's language, by the check's name; a check it
// does not know (an agent newer than the server) shows with this title.
var Titles = map[string]string{
	"privileged":               "Privileged container",
	"host-process":             "Windows HostProcess container",
	"host-pid":                 "Shares the node's process IDs (hostPID)",
	"host-ipc":                 "Shares the node's IPC (hostIPC)",
	"host-network":             "Uses the node's network (hostNetwork)",
	"host-path":                "Mounts a directory of the node (hostPath)",
	"host-port":                "Takes a port of the node (hostPort)",
	"capabilities":             "Dangerous capability added",
	"proc-mount":               "Unmasked /proc",
	"unsafe-sysctl":            "Unsafe kernel setting (sysctl)",
	"runs-as-root":             "Runs as root",
	"runs-as-administrator":    "Runs as ContainerAdministrator",
	"privilege-escalation":     "Privilege escalation allowed",
	"seccomp-unconfined":       "Seccomp turned off",
	"apparmor-unconfined":      "AppArmor turned off",
	"seccomp-not-set":          "No seccomp profile",
	"capabilities-not-dropped": "Capabilities not dropped",
	"writable-filesystem":      "Writable root filesystem",
	"latest-image":             "Image without a fixed version",
	"debug-mode":               "Development or debug mode",
	"secret-in-env":            "Secret in an environment variable",
	"secret-in-args":           "Secret in the command line",
	"secret-in-configmap":      "Secret in a ConfigMap",
	"external-ips":             "Service with externalIPs",
	"exposed-service":          "Reachable from outside the cluster",
	"ingress-without-tls":      "Ingress host without TLS",
	"no-network-policy":        "Namespace without a NetworkPolicy",
	"no-pod-security":          "Namespace without a Pod Security level",
	"anonymous-access":         "Role given to anonymous users",
	"cluster-admin":            "cluster-admin given",
	"powerful-workload":        "Workload with a powerful service account",
}

// Options tune a scan.
type Options struct {
	// Key keys the fingerprints of the secrets found (secrets.Options.Key):
	// without it, a fingerprint of a short password lets anyone who reads
	// the report find the password.
	Key []byte
	// Max is how many findings a report holds at most (5000 when zero):
	// past it, the least severe are left out.
	Max int
}

// Scanner gathers findings. A scan hands it the cluster's objects, kind by
// kind (ConfigMaps a namespace at a time, so that they need not all be in
// memory at once), and takes the Report.
type Scanner struct {
	opt      Options
	findings []protocol.SecurityFinding
	seen     map[string]bool
	looked   map[string]int
	skipped  []string
	missed   bool
	// tokens are the service accounts whose tokens pods mount, by
	// namespace/name, with the workloads that do; read by Roles.
	tokens map[string][]workloadRef
	// workloads seen, and pods skipped as copies of one seen already.
	workloads map[string]bool
	templates map[string]bool
	// secretNames are the names of the Secrets, by namespace.
	secretNames map[string]map[string]bool
}

// workloadRef is a workload that mounts a service account's token.
type workloadRef struct {
	namespace, object string
	windows           bool
}

// New returns a Scanner.
func New(opt Options) *Scanner {
	if opt.Max <= 0 {
		opt.Max = 5000
	}
	return &Scanner{opt: opt, seen: map[string]bool{}, looked: map[string]int{}, tokens: map[string][]workloadRef{},
		workloads: map[string]bool{}, templates: map[string]bool{}, secretNames: map[string]map[string]bool{}}
}

// Skip notes a check that could not run, and why.
func (s *Scanner) Skip(why string) { s.skipped = append(s.skipped, why) }

// Miss notes a check that could not run this time, though it may the next:
// the report says it does not tell all.
func (s *Scanner) Miss(why string) {
	s.missed = true
	s.Skip(why)
}

// SecretNames gives the names of a namespace's Secrets, before its pods
// and ConfigMaps: a variable or a setting set to one, or to
// namespace/name, names the Secret and holds no secret
// (KARTAL_SETTINGS_SECRET=kartal-server-settings, tlsSecret: shop-tls).
func (s *Scanner) SecretNames(ns string, names []string) {
	set := s.secretNames[ns]
	if set == nil {
		set = map[string]bool{}
		s.secretNames[ns] = set
	}
	for _, n := range names {
		set[n] = true
	}
}

// secretName tells a value that is the name of a Secret of ns, or
// namespace/name of one.
func (s *Scanner) secretName(ns string) func(string) bool {
	return func(v string) bool {
		if s.secretNames[ns][v] {
			return true
		}
		other, name, ok := strings.Cut(v, "/")
		return ok && s.secretNames[other][name]
	}
}

// add keeps a finding, once: the replicas of a workload find the same.
func (s *Scanner) add(f protocol.SecurityFinding) {
	if f.Title == "" {
		f.Title = Titles[f.Check]
	}
	f.System = f.System || System(f.Namespace)
	k := strings.Join([]string{f.Check, f.Namespace, f.Object, f.Container, f.Detail, f.Key, f.Fingerprint}, "\x00")
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.findings = append(s.findings, f)
}

// Report is what the scan found: the most severe first, then by where.
func (s *Scanner) Report() protocol.SecurityReport {
	fs := s.findings
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := secrets.Rank(a.Severity), secrets.Rank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.System != b.System {
			return !a.System
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Object != b.Object {
			return a.Object < b.Object
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		return a.Container < b.Container
	})
	rep := protocol.SecurityReport{Findings: fs, Looked: s.looked, Skipped: s.skipped, Incomplete: s.missed}
	if len(fs) > s.opt.Max {
		rep.Findings, rep.Truncated = fs[:s.opt.Max], true
	}
	if rep.Findings == nil {
		rep.Findings = []protocol.SecurityFinding{}
	}
	return rep
}

// System tells the namespaces of the cluster's own components, which
// often need what apps should not have (a network plugin is privileged):
// what is found there is shown apart.
func System(ns string) bool {
	switch {
	case ns == "":
		return false
	case strings.HasPrefix(ns, "kube-"), strings.HasSuffix(ns, "-system"), ns == "openshift", strings.HasPrefix(ns, "openshift-"):
		return true
	}
	switch ns {
	case "tigera-operator", "calico-apiserver", "local-path-storage", "rook-ceph", "kubevirt", "cdi":
		return true
	}
	return false
}

// Meta is an object's metadata with its annotations.
type Meta struct {
	kube.Meta
	Annotations map[string]string `json:"annotations"`
}
