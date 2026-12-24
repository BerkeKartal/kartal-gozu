package posture

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// Pod is what the checks read of a pod; the JSON decoder skips the rest.
type Pod struct {
	Metadata Meta    `json:"metadata"`
	Spec     PodSpec `json:"spec"`
}

// CronJob is what the checks read of a CronJob: its pods' template, for a
// CronJob none of whose pods is there between runs.
type CronJob struct {
	Metadata Meta `json:"metadata"`
	Spec     struct {
		JobTemplate struct {
			Spec struct {
				Template struct {
					Metadata Meta    `json:"metadata"`
					Spec     PodSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

// Node is a node's name and labels, which tell Windows nodes.
type Node struct {
	Metadata kube.Meta `json:"metadata"`
}

type PodSpec struct {
	NodeName           string `json:"nodeName"`
	HostNetwork        bool   `json:"hostNetwork"`
	HostPID            bool   `json:"hostPID"`
	HostIPC            bool   `json:"hostIPC"`
	ServiceAccountName string `json:"serviceAccountName"`
	// AutomountServiceAccountToken false keeps the token out of the pods.
	AutomountServiceAccountToken *bool                  `json:"automountServiceAccountToken"`
	OS                           *struct{ Name string } `json:"os"`
	NodeSelector                 map[string]string      `json:"nodeSelector"`
	Affinity                     *kube.Affinity         `json:"affinity"`
	SecurityContext              *SecurityContext       `json:"securityContext"`
	Containers                   []Container            `json:"containers"`
	InitContainers               []Container            `json:"initContainers"`
	// Ephemeral containers are those kubectl debug adds, privileged ones
	// among them.
	EphemeralContainers []Container `json:"ephemeralContainers"`
	Volumes             []Volume    `json:"volumes"`
}

type Container struct {
	Name    string   `json:"name"`
	Image   string   `json:"image"`
	Command []string `json:"command"`
	Args    []string `json:"args"`
	Env     []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"env"`
	Ports           []kube.ContainerPort `json:"ports"`
	VolumeMounts    []VolumeMount        `json:"volumeMounts"`
	SecurityContext *SecurityContext     `json:"securityContext"`
}

// SecurityContext holds a pod's or a container's settings; a container's
// win over its pod's. Sysctls are a pod's only, Privileged, Capabilities and
// the rest a container's only.
type SecurityContext struct {
	Privileged               *bool    `json:"privileged"`
	AllowPrivilegeEscalation *bool    `json:"allowPrivilegeEscalation"`
	RunAsUser                *int64   `json:"runAsUser"`
	RunAsNonRoot             *bool    `json:"runAsNonRoot"`
	ReadOnlyRootFilesystem   *bool    `json:"readOnlyRootFilesystem"`
	ProcMount                string   `json:"procMount"`
	SeccompProfile           *Profile `json:"seccompProfile"`
	AppArmorProfile          *Profile `json:"appArmorProfile"`
	Capabilities             *struct {
		Add  []string `json:"add"`
		Drop []string `json:"drop"`
	} `json:"capabilities"`
	WindowsOptions *struct {
		HostProcess   *bool  `json:"hostProcess"`
		RunAsUserName string `json:"runAsUserName"`
	} `json:"windowsOptions"`
	Sysctls []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"sysctls"`
}

// Profile is a seccomp or AppArmor profile: RuntimeDefault, Localhost or
// Unconfined.
type Profile struct {
	Type string `json:"type"`
}

type Volume struct {
	Name     string `json:"name"`
	HostPath *struct {
		Path string `json:"path"`
	} `json:"hostPath"`
	// Projected holds the token of the pod's service account, when it is
	// mounted (kube-api-access-*).
	Projected *struct {
		Sources []struct {
			ServiceAccountToken *struct{} `json:"serviceAccountToken"`
		} `json:"sources"`
	} `json:"projected"`
}

type VolumeMount struct {
	Name     string `json:"name"`
	ReadOnly bool   `json:"readOnly"`
}

// Pods checks the pods of a cluster, once for each workload and version of
// it; cronJobs are checked from their templates when none of their pods is
// there; nodes tell Windows nodes. A pod's findings are the workload's:
// Deployment/web, not web-7d9f-x2x8.
func (s *Scanner) Pods(pods []Pod, cronJobs []CronJob, nodes []Node) {
	windowsNodes := map[string]bool{}
	for _, n := range nodes {
		if n.Metadata.Labels["kubernetes.io/os"] == "windows" || n.Metadata.Labels["beta.kubernetes.io/os"] == "windows" {
			windowsNodes[n.Metadata.Name] = true
		}
	}
	jobsOf := map[string][]string{} // namespace: CronJob names
	for _, cj := range cronJobs {
		jobsOf[cj.Metadata.Namespace] = append(jobsOf[cj.Metadata.Namespace], cj.Metadata.Name)
	}
	ran := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		s.looked["pods"]++
		object := workloadOf(p.Metadata, jobsOf[p.Metadata.Namespace])
		ran[p.Metadata.Namespace+"/"+object] = true
		key := p.Metadata.Namespace + "/" + object
		if !s.workloads[key] {
			s.workloads[key] = true
			s.looked["workloads"]++
		}
		// The replicas of a version of a workload are alike: one is enough,
		// but for those kubectl debug added containers to, which are of the
		// pod alone.
		if h := p.Metadata.Labels["pod-template-hash"] + p.Metadata.Labels["controller-revision-hash"]; h != "" {
			seen := s.templates[key+"/"+h]
			s.templates[key+"/"+h] = true
			if seen && len(p.Spec.EphemeralContainers) == 0 {
				continue
			}
		}
		s.checkPod(p.Metadata, &p.Spec, object, windowsPod(&p.Spec, windowsNodes), false)
	}
	for i := range cronJobs {
		cj := &cronJobs[i]
		object := "CronJob/" + cj.Metadata.Name
		key := cj.Metadata.Namespace + "/" + object
		if ran[key] {
			continue
		}
		s.looked["workloads"]++
		t := &cj.Spec.JobTemplate.Spec.Template
		m := t.Metadata
		m.Namespace = cj.Metadata.Namespace
		s.checkPod(m, &t.Spec, object, windowsPod(&t.Spec, windowsNodes), true)
	}
}

// workloadOf names the workload a pod belongs to: its controller, a
// Deployment for a ReplicaSet's, a CronJob for a Job's, or the pod itself.
func workloadOf(m Meta, cronJobs []string) string {
	o := kube.Owner(m.Meta)
	if o == "" {
		return "Pod/" + m.Name
	}
	if job, ok := strings.CutPrefix(o, "Job/"); ok {
		// A CronJob's Jobs are named after it and the minute they were due,
		// or that they were started by hand (the agent's trigger).
		for _, cj := range cronJobs {
			rest, ok := strings.CutPrefix(job, cj+"-")
			digits := "0123456789"
			if by, hand := strings.CutPrefix(rest, "manual-"); hand {
				rest, digits = by, digits+"abcdefghijklmnopqrstuvwxyz"
			}
			if ok && rest != "" && strings.Trim(rest, digits) == "" {
				return "CronJob/" + cj
			}
		}
	}
	return o
}

// windowsPod tells a pod that runs on Windows: by what it says of itself,
// by the node it runs on, or by its HostProcess setting, which only
// Windows has.
func windowsPod(spec *PodSpec, windowsNodes map[string]bool) bool {
	if spec.OS != nil && spec.OS.Name != "" {
		return spec.OS.Name == "windows"
	}
	if spec.NodeSelector["kubernetes.io/os"] == "windows" || spec.NodeSelector["beta.kubernetes.io/os"] == "windows" {
		return true
	}
	if windowsNodes[spec.NodeName] {
		return true
	}
	if a := spec.Affinity; a != nil && a.NodeAffinity != nil && a.NodeAffinity.Required != nil {
		for _, term := range a.NodeAffinity.Required.Terms {
			for _, r := range term.MatchExpressions {
				if r.Key == "kubernetes.io/os" && r.Operator == "In" && len(r.Values) == 1 && r.Values[0] == "windows" {
					return true
				}
			}
		}
	}
	if hostProcess(spec.SecurityContext) {
		return true
	}
	for _, c := range spec.Containers {
		if hostProcess(c.SecurityContext) {
			return true
		}
	}
	return false
}

func hostProcess(sc *SecurityContext) bool {
	return sc != nil && sc.WindowsOptions != nil && sc.WindowsOptions.HostProcess != nil && *sc.WindowsOptions.HostProcess
}

func isTrue(b *bool) bool { return b != nil && *b }

// checkPod checks one pod, or a template, of the workload object.
func (s *Scanner) checkPod(m Meta, spec *PodSpec, object string, windows, template bool) {
	ns := m.Namespace
	add := func(check, severity, container, detail string) {
		s.add(protocol.SecurityFinding{Check: check, Severity: severity, Namespace: ns, Object: object, Container: container,
			Detail: detail, Windows: windows})
	}
	psc := spec.SecurityContext
	if psc == nil {
		psc = &SecurityContext{}
	}
	if spec.HostPID {
		add("host-pid", High, "", "")
	}
	if spec.HostIPC {
		add("host-ipc", High, "", "")
	}
	if spec.HostNetwork {
		add("host-network", Medium, "", "")
	}
	all := slices.Concat(spec.Containers, spec.InitContainers, spec.EphemeralContainers)
	for _, v := range spec.Volumes {
		if v.HostPath == nil {
			continue
		}
		ro, detail := readOnlyEverywhere(v.Name, all), v.HostPath.Path
		if ro {
			detail += " (read-only)"
		}
		add("host-path", hostPathRisk(v.HostPath.Path, windows, ro), "", detail)
	}
	if hostProcess(psc) {
		add("host-process", Critical, "", "")
	}
	if !windows {
		for _, sc := range psc.Sysctls {
			if !safeSysctls[sc.Name] {
				add("unsafe-sysctl", Medium, "", sc.Name+"="+sc.Value)
			}
		}
	}
	for i := range all {
		c := &all[i]
		csc := c.SecurityContext
		if csc == nil {
			csc = &SecurityContext{}
		}
		for _, p := range c.Ports {
			if p.HostPort > 0 {
				add("host-port", Medium, c.Name, fmt.Sprintf("%d/%s", p.HostPort, protocolOr(p.Protocol)))
			}
		}
		if latest(c.Image) {
			add("latest-image", Low, c.Name, c.Image)
		}
		if windows {
			s.checkWindows(add, c.Name, psc, csc)
		} else {
			s.checkLinux(add, m, c.Name, psc, csc)
		}
		s.checkSecrets(ns, object, windows, c)
	}
	for _, c := range spec.Containers {
		for _, e := range c.Env {
			if debugMode(e.Name, e.Value) {
				add("debug-mode", Medium, c.Name, e.Name+"="+e.Value)
			}
		}
	}
	// A pod's token is in its volumes; a template's is added to its pods
	// when they are made, unless it says not to (or its service account
	// does, which the scan does not read).
	if mountsToken(spec) || (template && (spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken)) {
		sa := spec.ServiceAccountName
		if sa == "" {
			sa = "default"
		}
		k := ns + "/" + sa
		ref := workloadRef{ns, object, windows}
		if !slices.Contains(s.tokens[k], ref) {
			s.tokens[k] = append(s.tokens[k], ref)
		}
	}
}

func protocolOr(p string) string {
	if p == "" {
		return "TCP"
	}
	return p
}

func (s *Scanner) checkWindows(add func(check, severity, container, detail string), container string, psc, csc *SecurityContext) {
	if hostProcess(csc) {
		add("host-process", Critical, container, "")
	}
	user := ""
	if psc.WindowsOptions != nil {
		user = psc.WindowsOptions.RunAsUserName
	}
	if csc.WindowsOptions != nil && csc.WindowsOptions.RunAsUserName != "" {
		user = csc.WindowsOptions.RunAsUserName
	}
	// HostProcess containers run as a node's account, which says itself.
	if strings.EqualFold(user, "ContainerAdministrator") && !hostProcess(csc) && !hostProcess(psc) {
		add("runs-as-administrator", High, container, "runAsUserName: "+user)
	}
}

func (s *Scanner) checkLinux(add func(check, severity, container, detail string), m Meta, container string, psc, csc *SecurityContext) {
	privileged := isTrue(csc.Privileged)
	if privileged {
		add("privileged", Critical, container, "")
	}
	if csc.Capabilities != nil {
		for _, c := range csc.Capabilities.Add {
			if severity, ok := capabilityRisk(c); ok {
				add("capabilities", severity, container, normalCap(c))
			}
		}
	}
	if csc.ProcMount == "Unmasked" {
		add("proc-mount", High, container, "")
	}
	if !privileged && (csc.AllowPrivilegeEscalation == nil || *csc.AllowPrivilegeEscalation) {
		add("privilege-escalation", Medium, container, "")
	}
	user, nonRoot := psc.RunAsUser, psc.RunAsNonRoot
	if csc.RunAsUser != nil {
		user = csc.RunAsUser
	}
	if csc.RunAsNonRoot != nil {
		nonRoot = csc.RunAsNonRoot
	}
	switch {
	case user != nil && *user == 0:
		add("runs-as-root", High, container, "runAsUser: 0")
	case user == nil && !isTrue(nonRoot):
		// The image may set a user of its own, which the API does not show.
		add("runs-as-root", Medium, container, "unless the image sets a user")
	}
	if !privileged {
		seccomp := profileOf(csc.SeccompProfile, psc.SeccompProfile, m.Annotations,
			"container.seccomp.security.alpha.kubernetes.io/"+container, "seccomp.security.alpha.kubernetes.io/pod")
		switch {
		case strings.EqualFold(seccomp, "Unconfined"):
			add("seccomp-unconfined", Medium, container, "")
		case seccomp == "":
			add("seccomp-not-set", Low, container, "")
		}
		apparmor := profileOf(csc.AppArmorProfile, psc.AppArmorProfile, m.Annotations,
			"container.apparmor.security.beta.kubernetes.io/"+container, "")
		if strings.EqualFold(apparmor, "Unconfined") {
			add("apparmor-unconfined", Medium, container, "")
		}
		if csc.Capabilities == nil || !slices.ContainsFunc(csc.Capabilities.Drop, func(c string) bool { return normalCap(c) == "ALL" }) {
			add("capabilities-not-dropped", Low, container, "")
		}
	}
	if !isTrue(csc.ReadOnlyRootFilesystem) {
		add("writable-filesystem", Low, container, "")
	}
}

// profileOf is the type of a container's seccomp or AppArmor profile: its
// own, its pod's, or one of the annotations that set them before the
// fields did ("unconfined", "runtime/default").
func profileOf(own, pod *Profile, ann map[string]string, containerKey, podKey string) string {
	switch {
	case own != nil && own.Type != "":
		return own.Type
	case ann[containerKey] != "":
		return ann[containerKey]
	case pod != nil && pod.Type != "":
		return pod.Type
	case podKey != "" && ann[podKey] != "":
		return ann[podKey]
	}
	return ""
}

func normalCap(c string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
}

// capabilityRisk tells how bad adding a capability is. Those that Pod
// Security's baseline level allows are none; those that hand over the node
// (all, SYS_ADMIN, loading modules, reading any file, tracing processes)
// are critical.
func capabilityRisk(c string) (string, bool) {
	switch normalCap(c) {
	case "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID",
		"SETPCAP", "SETUID", "SYS_CHROOT":
		return "", false
	case "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF":
		return Critical, true
	case "NET_ADMIN", "SYS_BOOT", "SYS_TIME", "PERFMON", "MAC_ADMIN", "MAC_OVERRIDE", "LINUX_IMMUTABLE", "SYSLOG", "AUDIT_CONTROL":
		return High, true
	}
	return Medium, true
}

// safeSysctls are those Kubernetes calls safe: they touch only the pod.
var safeSysctls = map[string]bool{
	"kernel.shm_rmid_forced": true, "net.ipv4.ip_local_port_range": true, "net.ipv4.ip_unprivileged_port_start": true,
	"net.ipv4.tcp_syncookies": true, "net.ipv4.ping_group_range": true, "net.ipv4.ip_local_reserved_ports": true,
	"net.ipv4.tcp_keepalive_time": true, "net.ipv4.tcp_fin_timeout": true, "net.ipv4.tcp_keepalive_intvl": true,
	"net.ipv4.tcp_keepalive_probes": true, "net.ipv4.tcp_rmem": true, "net.ipv4.tcp_wmem": true,
	"net.ipv4.tcp_slow_start_after_idle": true, "net.ipv4.tcp_notsent_lowat": true,
}

// What a hostPath volume can hand over. Whoever reads, or talks to, the
// first kind owns the node or the cluster: the container runtime's
// sockets, the credentials of the kubelet and of the cluster, the node's
// root and its users' homes. Whoever writes the second kind owns the node,
// and whoever reads it sees much of it: the kernel's views and devices,
// the containers' files.
var (
	linuxKeys = []string{
		"/", "/etc", "/root", "/home", "/var/lib/kubelet", "/etc/kubernetes", "/var/lib/rancher", "/etc/rancher",
		"/var/lib/etcd", "/var/run/docker.sock", "/run/docker.sock", "/var/run/containerd/containerd.sock",
		"/run/containerd/containerd.sock", "/var/run/crio/crio.sock", "/run/crio/crio.sock", "/var/run/cri-dockerd.sock",
		"/run/cri-dockerd.sock", "/run/k3s/containerd/containerd.sock", "/var/run/k3s/containerd/containerd.sock",
		"/run/podman/podman.sock", "/var/run/podman/podman.sock",
	}
	linuxInternals = []string{"/boot", "/dev", "/proc", "/sys", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers"}
	// Windows' drive and system folder, the kubelet's and the runtimes'
	// folders, and the runtimes' named pipes.
	windowsKeys = []string{
		`c:\`, `c:\windows`, `c:\var\lib\kubelet`, `c:\etc\kubernetes`, `c:\k`, `c:\programdata\docker`,
		`c:\programdata\containerd`, `\\.\pipe\docker_engine`, `\\.\pipe\containerd-containerd`,
	}
)

// hostPathRisk tells how bad mounting a directory of the node is: critical
// when it is, holds or is in one of the paths above (/var holds
// /var/lib/kubelet, /etc/ssl is in /etc), unless it is of the second kind
// and read-only; high otherwise, medium when read-only.
func hostPathRisk(p string, windows, readOnly bool) string {
	if windows || strings.Contains(p, `\`) || (len(p) >= 2 && p[1] == ':') {
		norm := strings.TrimRight(strings.ToLower(strings.ReplaceAll(p, "/", `\`)), `\`)
		if strings.HasPrefix(norm, `\`) && !strings.HasPrefix(norm, `\\`) {
			norm = "c:" + norm // on the system drive
		}
		if len(norm) <= 2 {
			norm = strings.TrimSuffix(norm, ":") + `:\`
		}
		if touches(norm, windowsKeys, `\`) {
			return Critical
		}
	} else {
		switch norm := path.Clean("/" + p); {
		case touches(norm, linuxKeys, "/"):
			return Critical
		case touches(norm, linuxInternals, "/"):
			if readOnly {
				return High
			}
			return Critical
		}
	}
	if readOnly {
		return Medium
	}
	return High
}

// touches tells whether a path is one of paths, holds one or is in one; a
// root ("/", c:\) holds them all, but nothing is in it as far as this goes.
func touches(p string, paths []string, sep string) bool {
	holder := strings.TrimSuffix(p, sep) + sep
	for _, c := range paths {
		switch {
		case p == c, strings.HasPrefix(c, holder):
			return true
		case !strings.HasSuffix(c, sep) && strings.HasPrefix(p, c+sep):
			return true
		}
	}
	return false
}

// readOnlyEverywhere tells a volume that every container mounting it
// mounts read-only.
func readOnlyEverywhere(name string, cs []Container) bool {
	mounted := false
	for _, c := range cs {
		for _, m := range c.VolumeMounts {
			if m.Name == name {
				if !m.ReadOnly {
					return false
				}
				mounted = true
			}
		}
	}
	return mounted
}

// latest tells an image that names no version: the tag latest, or none,
// and no digest.
func latest(image string) bool {
	if image == "" || strings.Contains(image, "@") {
		return false
	}
	name := image[strings.LastIndex(image, "/")+1:]
	i := strings.LastIndexByte(name, ':')
	return i < 0 || name[i+1:] == "latest"
}

// mountsToken tells a pod that holds its service account's token.
func mountsToken(spec *PodSpec) bool {
	for _, v := range spec.Volumes {
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if src.ServiceAccountToken != nil {
				return true
			}
		}
	}
	return false
}

// debugEnv are the variables that turn on frameworks' development modes,
// which show detailed errors (stack traces, settings, the code) to whoever
// causes an error: ASP.NET Core's developer exception page, Django's and
// Flask's debug pages, Laravel's Ignition.
var debugEnv = map[string]string{
	"ASPNETCORE_ENVIRONMENT": "development", "DOTNET_ENVIRONMENT": "development", "ASPNETCORE_DETAILEDERRORS": "true",
	"NODE_ENV": "development", "FLASK_DEBUG": "true", "FLASK_ENV": "development", "DJANGO_DEBUG": "true",
	"APP_DEBUG": "true", "RAILS_ENV": "development", "RACK_ENV": "development", "GIN_MODE": "debug",
}

func debugMode(name, value string) bool {
	want, ok := debugEnv[strings.ToUpper(name)]
	if !ok {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(value))
	if want == "true" {
		return v == "true" || v == "1" || v == "yes" || v == "on"
	}
	return v == want
}

// notFindings are package secrets' rules whose finds are no finding here:
// those that count what is everywhere in settings (addresses of the
// network, e-mail addresses), and user names, which are no secret.
var notFindings = map[string]bool{"private-addresses": true, "email-addresses": true, "phone-numbers": true, "user-name": true}

// maxKey is how long a finding's key may be, as long as an acceptance's
// (settings.Suppression): a JDBC address before its password can be longer.
const maxKey = 300

// checkSecrets looks for secrets in a container's environment variables and
// command line.
func (s *Scanner) checkSecrets(ns, object string, windows bool, c *Container) {
	for _, e := range c.Env {
		if e.Value == "" {
			continue // from a Secret or a ConfigMap (valueFrom), or empty
		}
		s.secrets("secret-in-env", ns, object, c.Name, e.Name, e.Name+"="+e.Value, secrets.Config, windows)
	}
	if text := commandLine(c.Command, c.Args); text != "" {
		s.secrets("secret-in-args", ns, object, c.Name, "", text, secrets.Config, windows)
	}
}

// secrets adds what package secrets finds in text as findings of check.
func (s *Scanner) secrets(check, ns, object, container, key, text string, ctx secrets.Context, windows bool) []secrets.Match {
	ms := secrets.Find(text, secrets.Options{Context: ctx, Key: s.opt.Key, Max: 50, Name: s.secretName(ns)})
	for _, m := range ms {
		if notFindings[m.Rule] {
			continue
		}
		// What is found in the value of a name (a variable, a ConfigMap's
		// key) is under that name: DATABASE_URL: postgres://shop.
		k := m.Key
		if k == "" {
			k = key
		} else if key != "" && k != key {
			k = key + ": " + k
		}
		f := protocol.SecurityFinding{Check: check, Severity: m.Severity, Title: m.Title, Namespace: ns, Object: object,
			Container: container, Key: cutKey(k), Masked: m.Masked, Fingerprint: m.Fingerprint, Windows: windows}
		if check == "secret-in-configmap" {
			f.Line, f.Excerpt = m.Line, m.Excerpt
		}
		s.add(f)
	}
	return ms
}

// cutKey cuts a key longer than maxKey bytes, at a character's start, and
// says it was cut.
func cutKey(k string) string {
	if len(k) <= maxKey {
		return k
	}
	const more = "…"
	end := maxKey - len(more)
	for end > 0 && !utf8.RuneStart(k[end]) {
		end--
	}
	return k[:end] + more
}

// commandLine writes a container's command and arguments one to a line,
// and those that set a name with the next one (--password x) once more as
// name=x, as package secrets reads settings; it reads --password=x as it is.
func commandLine(command, args []string) string {
	all := slices.Concat(command, args)
	var b strings.Builder
	for i, a := range all {
		b.WriteString(a)
		b.WriteByte('\n')
		name, ok := strings.CutPrefix(a, "-")
		if !ok {
			continue
		}
		name = strings.TrimPrefix(name, "-")
		if !strings.Contains(name, "=") && i+1 < len(all) && secrets.NameKind(name) != "" && !strings.HasPrefix(all[i+1], "-") {
			b.WriteString(name + "=" + all[i+1] + "\n")
		}
	}
	return b.String()
}

// varName is a name that can be an environment variable's, or a setting's:
// a key of a ConfigMap that holds one value rather than a file.
var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]{0,200}$`)
