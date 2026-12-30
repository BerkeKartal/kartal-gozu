// Package alert watches the snapshots for problems (a node not ready, a pod
// crash-looping, a workload short of replicas, an agent gone silent...) and
// notifies people through Teams, e-mail or a webhook.
//
// A problem must last a little while before anyone is told, so a rolling
// update does not page anybody. Everything that starts or ends together is
// sent as one message per cluster, not one message per pod.
package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Alert is one problem on one object.
type Alert struct {
	Cluster   string     `json:"cluster"`
	Kind      string     `json:"kind"` // what failed: NodeNotReady, PodFailing, ...
	Severity  string     `json:"severity"`
	Namespace string     `json:"namespace,omitempty"`
	Object    string     `json:"object"`
	Detail    string     `json:"detail"`
	Since     time.Time  `json:"since"`
	Notified  bool       `json:"notified"`
	Resolved  *time.Time `json:"resolved,omitempty"`
	// Silenced says a silence covers it now, so it is not notified.
	Silenced bool `json:"silenced,omitempty"`
	// Escalated is when a problem people were told of as a warning became
	// critical, until they are told of that too.
	Escalated *time.Time `json:"escalated,omitempty"`
	// restored says it was read from the alerts' file and nothing has
	// found it again since (keep.go).
	restored bool
}

func (a Alert) key() string {
	return a.Cluster + "\x00" + a.Kind + "\x00" + a.Namespace + "\x00" + a.Object
}

// Summary is a one-line description, as used in notifications.
func (a Alert) Summary() string {
	where := a.Object
	if a.Namespace != "" {
		where = a.Namespace + "/" + a.Object
	}
	return fmt.Sprintf("%s %s: %s", titles[a.Kind], where, a.Detail)
}

const (
	critical = "critical"
	warning  = "warning"
)

var titles = map[string]string{
	"AgentOffline":            "Agent offline",
	"NodeNotReady":            "Node not ready",
	"NodePressure":            "Node under pressure",
	"PodFailing":              "Pod failing",
	"WorkloadDegraded":        "Workload degraded",
	"JobFailed":               "Job failed",
	"VolumeClaimUnbound":      "Volume claim unbound",
	"VolumeFilling":           "Volume filling up",
	"NodeDiskFilling":         "Node disk filling up",
	"CertificateExpiring":     "Certificate expiring",
	"URLDown":                 "Address not answering",
	"MetricLimit":             "Metric past its limit",
	"LogLimit":                "Log lines past their limit",
	SLOBurn:                   "Error budget burning",
	RegistryUnreachable:       "Image registry unreachable",
	RegistryMetadata:          "Image registry cannot save its metadata",
	RegistryJobFailed:         "Image registry job failed",
	RegistryDamaged:           "Image registry blobs damaged",
	RegistryQuota:             "Image registry project near its quota",
	RegistryVulnerableRunning: "Vulnerable image running",
	RegistryStoreFull:         "Image registry blob store filling up",
	RegistryStoreProblem:      "Image registry blob store not answering",
	"RolloutStuck":            "Rollout stuck",
	AgentVersion:              "Agent version differs",
	SecurityFinding:           "Security finding",
	AppFinding:                "App scan finding",
	BackupFailed:              "Database backup failed",
	BackupLate:                "No recent database backup",
	ReplicaBehind:             "Database replica behind",
	ReplicaMissing:            "Database replica missing",
	DatabaseUnwatched:         "Database cannot be watched",
	RestoreFailed:             "Database backup does not restore",
}

// podFailing are the pod reasons worth telling someone about; a pod merely
// starting up or pending for a moment is not.
var podFailing = map[string]bool{
	"CrashLoopBackOff": true, "ImagePullBackOff": true, "ErrImagePull": true, "CreateContainerConfigError": true,
	"CreateContainerError": true, "InvalidImageName": true, "RunContainerError": true, "OOMKilled": true, "Error": true,
	"Evicted": true,
}

// Notification is what a Notifier sends: what started and what ended.
type Notification struct {
	Cluster  string
	Firing   []Alert
	Resolved []Alert
	URL      string
}

// Title is the subject line of a notification.
func (n Notification) Title() string {
	var parts []string
	if len(n.Firing) > 0 {
		parts = append(parts, fmt.Sprintf("%d new problem(s)", len(n.Firing)))
	}
	if len(n.Resolved) > 0 {
		parts = append(parts, fmt.Sprintf("%d resolved", len(n.Resolved)))
	}
	if n.Cluster == "" {
		// The server's own checks, of no cluster.
		return "Kartal Gözü: " + strings.Join(parts, ", ")
	}
	return "Kartal Gözü · " + n.Cluster + ": " + strings.Join(parts, ", ")
}

// Lines lists the alerts of a notification, at most limit of each kind.
func (n Notification) Lines(limit int) []string {
	var out []string
	add := func(prefix string, list []Alert) {
		for i, a := range list {
			if i == limit {
				out = append(out, fmt.Sprintf("%s … and %d more", prefix, len(list)-limit))
				break
			}
			out = append(out, prefix+" "+oneLine(a.Summary()))
		}
	}
	add("🔴", n.Firing)
	add("✅", n.Resolved)
	return out
}

// maxLine is how long a line of a notification may be, in characters: what
// went wrong is told at the start. Teams takes no card over 28 KB and a
// mail server no line over 998 bytes, and they would refuse all of it.
const maxLine = 300

// oneLine puts a text on one line, which is not too long.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxLine {
		return string(r[:maxLine]) + "…"
	}
	return s
}

type Notifier interface {
	Name() string
	Send(ctx context.Context, n Notification) error
}

// Switchable is a channel that can be set, changed or turned off while the
// server runs, as the e-mail settings made in the UI are.
type Switchable struct {
	name string
	mu   sync.RWMutex
	cur  Notifier
}

func NewSwitchable(name string) *Switchable { return &Switchable{name: name} }

// Set puts n behind the channel; nil turns it off.
func (s *Switchable) Set(n Notifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur = n
}

func (s *Switchable) Name() string { return s.name }

func (s *Switchable) Enabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur != nil
}

func (s *Switchable) Send(ctx context.Context, n Notification) error {
	s.mu.RLock()
	cur := s.cur
	s.mu.RUnlock()
	if cur == nil {
		return fmt.Errorf("the %s channel is turned off", s.name)
	}
	return cur.Send(ctx, n)
}

// enabled reports whether a channel is on; only a Switchable can be off.
func enabled(n Notifier) bool {
	if s, ok := n.(interface{ Enabled() bool }); ok {
		return s.Enabled()
	}
	return true
}

// Manager keeps the current alerts and sends notifications.
type Manager struct {
	// After is how long a problem must last before it is notified;
	// AfterCritical, when set, how long a critical one must: people want to
	// hear of a node that is gone sooner than of a disk filling up.
	After         time.Duration
	AfterCritical time.Duration
	Notifiers     []Notifier
	// Retry is how long a channel's sender waits before it sends a
	// notification that failed once more, each time; when the last try
	// fails too, the notification is given up. A relay or a webhook that
	// is away for a moment then loses nothing.
	Retry []time.Duration
	// PublicURL, when set, is linked from notifications.
	PublicURL string
	Log       *slog.Logger
	// VolumeWarning and VolumeCritical are how full a volume may get, in
	// percent; zero means 85 and 95.
	VolumeWarning, VolumeCritical float64
	// NodeDiskWarning and NodeDiskCritical are how full a node's disk may
	// get, in percent; zero means 80 and 90.
	NodeDiskWarning, NodeDiskCritical float64
	// CertificateWarning and CertificateCritical are how close a
	// certificate's expiry may come; zero means 14 days and 3 days.
	CertificateWarning, CertificateCritical time.Duration
	// Silenced, when set, tells whether a silence covers an alert at a
	// time. A covered problem is not notified while it is covered; one that
	// lasts past the silence is notified then, and one that ends within it
	// never is. A problem notified before keeps its "resolved" message.
	Silenced func(a Alert, now time.Time) bool

	mu     sync.Mutex
	active map[string]*Alert
	recent []Alert // newest last, at most keepRecent
	sent   []Delivery
	// path is the file the alerts are kept in, when they are (Restore);
	// changed says they are not as the file has them.
	path    string
	changed bool
	// saving is held by the one Save that writes the file.
	saving sync.Mutex
	// holdUntil is until when the restored alerts nothing found again are
	// kept (restoreHold).
	holdUntil time.Time
	// One queue and one sender per channel, so a problem's "resolved"
	// message never overtakes the message that announced it.
	start  sync.Once
	queues []chan Notification
	// unsent counts what the queues and their senders have yet to deliver;
	// stopping ends the senders' waits before another try (Drain).
	unsent   atomic.Int64
	stopping chan struct{}
	stop     sync.Once
}

// Delivery records one notification attempt, for the UI.
type Delivery struct {
	Time    time.Time `json:"time"`
	Channel string    `json:"channel"`
	Title   string    `json:"title"`
	Error   string    `json:"error,omitempty"`
}

const (
	keepRecent     = 200
	keepDeliveries = 50
	sendTimeout    = 20 * time.Second
)

func NewManager(after time.Duration, log *slog.Logger, notifiers ...Notifier) *Manager {
	return &Manager{After: after, Notifiers: notifiers, Log: log, active: map[string]*Alert{},
		Retry: []time.Duration{5 * time.Second, 30 * time.Second}, stopping: make(chan struct{})}
}

// Observe compares a cluster's snapshot with the alerts it had so far.
func (m *Manager) Observe(cluster string, snap *protocol.Snapshot, now time.Time) {
	found := map[string]Alert{}
	add := func(a Alert) {
		a.Cluster = cluster
		found[a.key()] = a
	}
	for _, n := range snap.Nodes {
		if !n.Ready {
			detail := "NotReady"
			if len(n.Pressure) > 0 {
				detail += " (" + strings.Join(n.Pressure, ", ") + ")"
			}
			add(Alert{Kind: "NodeNotReady", Severity: critical, Object: n.Name, Detail: detail})
		} else if len(n.Pressure) > 0 {
			// A ready node short of disk or memory evicts pods to cope.
			add(Alert{Kind: "NodePressure", Severity: warning, Object: n.Name, Detail: strings.Join(n.Pressure, ", ")})
		}
		// A disk filling up, before the kubelet starts evicting pods.
		warn, crit := m.NodeDiskLevels()
		if sev, detail := filling(n.Disk, warn, crit); sev != "" {
			add(Alert{Kind: "NodeDiskFilling", Severity: sev, Object: n.Name, Detail: detail})
		}
		if sev, detail := filling(n.ImageDisk, warn, crit); sev != "" {
			add(Alert{Kind: "NodeDiskFilling", Severity: sev, Object: n.Name + " (images)", Detail: detail})
		}
	}
	// The pods that run again after a crash, and what they are of.
	settling := map[string]bool{}
	for _, p := range snap.Pods {
		// A Job's finished pods are its history; the Job's own alert says
		// how it ended. Its running pods can still crash-loop. A pod that
		// its controller replaced is history too; NodePressure and
		// WorkloadDegraded tell what matters.
		if strings.HasPrefix(p.Owner, "Job/") && (p.Phase == "Failed" || p.Phase == "Succeeded") || p.Replaced() {
			continue
		}
		// An init container's trouble comes as "Init:CrashLoopBackOff" and
		// the like.
		reason := strings.TrimPrefix(p.Reason, "Init:")
		if at := p.LastTerminatedAt; at != nil && !p.Terminating && now.Sub(*at) < settle {
			settling[p.Namespace+"/"+p.Name], settling[p.Namespace+"/"+p.Owner] = true, true
		}
		// How a container ended that is not started again is the result of
		// a run, such as a CI job's: it is for who started it, or for its
		// Job, to tell of.
		if reason == "Error" && p.RunsOnce && (p.Owner == "" || strings.HasPrefix(p.Owner, "Job/")) {
			continue
		}
		if podFailing[reason] || (p.Phase == "Failed" && p.Owner != "") {
			detail := p.Reason
			if detail == "" {
				detail = p.Phase
			}
			if p.Restarts > 0 {
				detail += fmt.Sprintf(", %d restarts", p.Restarts)
			}
			add(Alert{Kind: "PodFailing", Severity: warning, Namespace: p.Namespace, Object: p.Name, Detail: detail})
		}
	}
	for _, w := range snap.Workloads {
		if w.Degraded() {
			sev := warning
			if w.Ready == 0 {
				sev = critical
			}
			add(Alert{Kind: "WorkloadDegraded", Severity: sev, Namespace: w.Namespace, Object: w.Kind + "/" + w.Name,
				Detail: fmt.Sprintf("%d of %d ready", w.Ready, w.Desired)})
		}
	}
	for _, j := range snap.Jobs {
		// Only a Job that gave up; one between retries has failed pods too.
		// A database's backup that failed has an alert of its own, which
		// says why and ends with the next good one.
		if j.HasFailed() && !j.OfDatabaseBackup() {
			add(Alert{Kind: "JobFailed", Severity: warning, Namespace: j.Namespace, Object: j.Name, Detail: fmt.Sprintf("%d failed", j.Failed)})
		}
	}
	for _, v := range snap.VolumeClaims {
		if v.Phase != "Bound" {
			add(Alert{Kind: "VolumeClaimUnbound", Severity: warning, Namespace: v.Namespace, Object: v.Name, Detail: v.Phase})
		}
		if sev, detail := m.volumeFilling(v); sev != "" {
			add(Alert{Kind: "VolumeFilling", Severity: sev, Namespace: v.Namespace, Object: v.Name, Detail: detail})
		}
	}
	for _, c := range snap.Certificates {
		if a, ok := m.CertificateAlert(c.NotAfter, now); ok {
			a.Namespace, a.Object = c.Namespace, c.Secret
			if c.Subject != "" {
				a.Detail = c.Subject + ": " + a.Detail
			}
			add(a)
		}
	}
	unsaid := unsaidBy(snap)
	// A crash loop runs for a while between two crashes: people who were
	// told of it are not told each time that it is over, and then again.
	loops := func(a *Alert) bool {
		return a.Notified && (a.Kind == "PodFailing" || a.Kind == "WorkloadDegraded") && settling[a.Namespace+"/"+a.Object]
	}
	m.update(cluster, found, func(a *Alert) bool { return !ownedElsewhere[a.Kind] && !unsaid(a) && !loops(a) }, true, now)
}

// settle is how long after its last crash a pod that runs is taken for well
// again. The kubelet waits up to five minutes before it starts a container
// again, and forgets its crashes after ten.
const settle = 10 * time.Minute

// unsaidBy tells which alerts a snapshot says nothing about: those of a
// list that could not be read this time, or of a disk whose kubelet did not
// answer. Such an alert stays as it was; taken for resolved, everyone would
// be told that all is well just when the API server is in trouble too.
func unsaidBy(snap *protocol.Snapshot) func(a *Alert) bool {
	noStats := snap.Missed("volume stats")
	// The kubelet of a node that is not ready is not even asked, and which
	// volumes are on it is not known. Without the nodes none is asked.
	allReady := !snap.Missed("nodes")
	disks := map[string]bool{}
	for _, n := range snap.Nodes {
		allReady = allReady && n.Ready
		if n.Disk == nil && (noStats || !n.Ready) {
			disks[n.Name], disks[n.Name+" (images)"] = true, true
		}
	}
	claims := map[string]bool{}
	for _, v := range snap.VolumeClaims {
		if v.CapacityBytes == 0 && (noStats || !allReady) {
			claims[v.Namespace+"/"+v.Name] = true
		}
	}
	return func(a *Alert) bool {
		switch a.Kind {
		case "NodeNotReady", "NodePressure":
			return snap.Missed("nodes")
		case "NodeDiskFilling":
			return disks[a.Object] || snap.Missed("nodes")
		case "PodFailing":
			return snap.MissedIn(a.Namespace, "pods")
		case "WorkloadDegraded":
			kind, _, _ := strings.Cut(a.Object, "/")
			return snap.MissedIn(a.Namespace, strings.ToLower(kind)+"s")
		case "JobFailed":
			return snap.MissedIn(a.Namespace, "jobs")
		case "VolumeClaimUnbound":
			return snap.MissedIn(a.Namespace, "persistentvolumeclaims")
		case "VolumeFilling":
			return claims[a.Namespace+"/"+a.Object] || snap.MissedIn(a.Namespace, "persistentvolumeclaims")
		case "CertificateExpiring":
			return snap.Missed("certificates")
		}
		return false
	}
}

// ownedElsewhere are the kinds of a cluster's alerts that something other
// than its snapshot finds.
var ownedElsewhere = map[string]bool{
	"AgentOffline": true, MetricLimit: true, RolloutStuck: true, AgentVersion: true, SecurityFinding: true, AppFinding: true,
	BackupFailed: true, BackupLate: true, RestoreFailed: true, ReplicaBehind: true, ReplicaMissing: true, DatabaseUnwatched: true,
}

// VolumeLevels are how full a volume may get, in percent, before it is a
// warning and before it is critical. A nil manager has the defaults.
func (m *Manager) VolumeLevels() (warn, crit float64) {
	warn, crit = 85, 95
	if m != nil && m.VolumeWarning > 0 {
		warn = m.VolumeWarning
	}
	if m != nil && m.VolumeCritical > 0 {
		crit = m.VolumeCritical
	}
	return warn, crit
}

// CertificateLevels are how close a certificate's expiry may come before
// it is a warning and before it is critical. A nil manager has the defaults.
func (m *Manager) CertificateLevels() (warn, crit time.Duration) {
	warn, crit = 14*24*time.Hour, 3*24*time.Hour
	if m != nil && m.CertificateWarning > 0 {
		warn = m.CertificateWarning
	}
	if m != nil && m.CertificateCritical > 0 {
		crit = m.CertificateCritical
	}
	return warn, crit
}

// NodeDiskLevels are how full a node's disk may get, in percent, before it
// is a warning and before it is critical. By default the kubelet starts
// evicting pods when the images' file system is 85% full and the root one
// 90%, so the warning comes first. A nil manager has the defaults.
func (m *Manager) NodeDiskLevels() (warn, crit float64) {
	warn, crit = 80, 90
	if m != nil && m.NodeDiskWarning > 0 {
		warn = m.NodeDiskWarning
	}
	if m != nil && m.NodeDiskCritical > 0 {
		crit = m.NodeDiskCritical
	}
	return warn, crit
}

// volumeFilling tells how bad a volume's fill level is.
func (m *Manager) volumeFilling(v protocol.VolumeClaim) (severity, detail string) {
	warn, crit := m.VolumeLevels()
	return filling(&protocol.Disk{UsedBytes: v.UsedBytes, CapacityBytes: v.CapacityBytes, InodesUsed: v.InodesUsed, Inodes: v.Inodes}, warn, crit)
}

// filling tells how bad a file system's fill level is: by space or, when
// that is worse, by inodes (many small files fill a disk too).
func filling(d *protocol.Disk, warn, crit float64) (severity, detail string) {
	if d == nil {
		return "", ""
	}
	var p float64
	if d.CapacityBytes > 0 {
		p = 100 * float64(d.UsedBytes) / float64(d.CapacityBytes)
		detail = fmt.Sprintf("%.0f%% full (%s of %s)", p, size(d.UsedBytes), size(d.CapacityBytes))
	}
	if d.Inodes > 0 {
		if q := 100 * float64(d.InodesUsed) / float64(d.Inodes); q > p {
			p, detail = q, fmt.Sprintf("%.0f%% of inodes used (%d of %d files)", q, d.InodesUsed, d.Inodes)
		}
	}
	switch {
	case p >= crit:
		return critical, detail
	case p >= warn:
		return warning, detail
	}
	return "", ""
}

// size writes bytes for people: 9.5 GiB.
func size(b int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	v, i := float64(b), 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 || v >= 10 {
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// CertificateAlert is the alert for a certificate that expires at notAfter,
// if it expires soon or has. The caller says which certificate it is.
func (m *Manager) CertificateAlert(notAfter, now time.Time) (Alert, bool) {
	if notAfter.IsZero() {
		return Alert{}, false
	}
	warn, crit := m.CertificateLevels()
	left := notAfter.Sub(now)
	a := Alert{Kind: "CertificateExpiring", Severity: warning}
	switch {
	case left <= 0:
		a.Severity, a.Detail = critical, "expired "+days(-left)+" ago"
	case left <= crit:
		a.Severity, a.Detail = critical, "expires in "+days(left)
	case left <= warn:
		a.Detail = "expires in " + days(left)
	default:
		return Alert{}, false
	}
	a.Detail += " (" + notAfter.UTC().Format("2006-01-02 15:04") + " UTC)"
	return a, true
}

// days writes a span in whole days, or hours under a day.
func days(d time.Duration) string {
	switch h := int(d.Hours()); {
	case h < 1:
		return "less than an hour"
	case h < 24:
		return fmt.Sprintf("%d hours", h)
	case h < 48:
		return "1 day"
	default:
		return fmt.Sprintf("%d days", h/24)
	}
}

// ObserveChecks replaces the alerts of the server's own address checks,
// which belong to no cluster.
func (m *Manager) ObserveChecks(alerts []Alert, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster = ""
		found[a.key()] = a
	}
	// The alerts of the log rules, the SLOs and the image registry belong to
	// no cluster either, and are not the checks'.
	m.update("", found, func(a *Alert) bool { return a.Kind != LogLimit && a.Kind != SLOBurn && !IsRegistry(a.Kind) }, false, now)
}

// LogLimit is the kind of alert for a log rule: more lines match it than
// it allows.
const LogLimit = "LogLimit"

// ObserveLogs replaces the alerts of the log rules, which belong to no
// cluster either. unsure names the rules that could not be counted: their
// alerts stay as they are, neither raised nor resolved.
func (m *Manager) ObserveLogs(alerts []Alert, unsure []string, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster, a.Kind = "", LogLimit
		found[a.key()] = a
	}
	m.update("", found, func(a *Alert) bool { return a.Kind == LogLimit && !slices.Contains(unsure, a.Object) }, false, now)
}

// SLOBurn is the kind of alert for an SLO whose error budget burns too
// fast.
const SLOBurn = "SLOBurn"

// ObserveSLOs replaces the alerts of the SLOs, which belong to no cluster
// either. unsure names the SLOs that could not be measured: their alerts
// stay as they are, neither raised nor resolved.
func (m *Manager) ObserveSLOs(alerts []Alert, unsure []string, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster, a.Kind = "", SLOBurn
		found[a.key()] = a
	}
	m.update("", found, func(a *Alert) bool { return a.Kind == SLOBurn && !slices.Contains(unsure, a.Object) }, false, now)
}

// MetricLimit is the kind of alert for a watched metric past its limit.
const MetricLimit = "MetricLimit"

// ObserveMetrics replaces a cluster's alerts about watched metrics.
func (m *Manager) ObserveMetrics(cluster string, alerts []Alert, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster, a.Kind = cluster, MetricLimit
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool { return a.Kind == MetricLimit }, false, now)
}

// RolloutStuck is the kind of alert for a new version that does not get
// out: its pods do not all run it and get ready.
const RolloutStuck = "RolloutStuck"

// ObserveRollouts replaces a cluster's alerts about stuck rollouts: by
// namespace and workload (joined by a NUL), what is wrong.
func (m *Manager) ObserveRollouts(cluster string, stuck map[string]string, now time.Time) {
	found := map[string]Alert{}
	for key, detail := range stuck {
		ns, object, _ := strings.Cut(key, "\x00")
		a := Alert{Cluster: cluster, Kind: RolloutStuck, Severity: warning, Namespace: ns, Object: object, Detail: detail}
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool { return a.Kind == RolloutStuck }, true, now)
}

// AgentVersion is the kind of alert for an agent built from another
// version than the server, which may lack what the server asks of it.
const AgentVersion = "AgentVersion"

// ObserveAgentVersion records whether a cluster's agent is of another
// version than the server: detail says how, and is empty when it is not.
func (m *Manager) ObserveAgentVersion(cluster, detail string, now time.Time) {
	found := map[string]Alert{}
	if detail != "" {
		a := Alert{Cluster: cluster, Kind: AgentVersion, Severity: warning, Object: cluster, Detail: detail}
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool { return a.Kind == AgentVersion }, true, now)
}

// SecurityFinding is the kind of alert for an object that a security
// scan found weak: a privileged container, a password in the open, a
// workload whose token can do everything, anonymous access.
const SecurityFinding = "SecurityFinding"

// ObserveSecurity replaces a cluster's alerts of security scans with those
// of its latest scan. seen tells the alerts of the objects it looked at; nil
// says that it saw all there is.
func (m *Manager) ObserveSecurity(cluster string, alerts []Alert, seen func(*Alert) bool, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster, a.Kind = cluster, SecurityFinding
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool { return a.Kind == SecurityFinding && (seen == nil || seen(a)) }, true, now)
}

// AppFinding is the kind of alert for a web app that an app scan found
// weak: its Object is App/ and the app's name.
const AppFinding = "AppFinding"

// ObserveApp replaces the alerts of an app's scans (object App/name) with
// those of its latest.
func (m *Manager) ObserveApp(cluster, object string, alerts []Alert, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster, a.Kind, a.Object = cluster, AppFinding, object
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool { return a.Kind == AppFinding && a.Object == object }, true, now)
}

// KeepApps ends the alerts of a cluster's app scans but those of the apps
// objects names: the others are no longer scanned.
func (m *Manager) KeepApps(cluster string, objects []string, now time.Time) {
	m.update(cluster, map[string]Alert{}, func(a *Alert) bool { return a.Kind == AppFinding && !slices.Contains(objects, a.Object) }, true, now)
}

// The kinds of the databases' alerts: a backup that failed, a last good
// backup that is too old, and one that could not be restored when it was
// tried.
const (
	BackupFailed  = "BackupFailed"
	BackupLate    = "BackupLate"
	RestoreFailed = "RestoreFailed"
)

// ObserveDatabases replaces a cluster's alerts about its databases, but
// those of the objects that unknown names: how their backups are is not
// known yet.
func (m *Manager) ObserveDatabases(cluster string, alerts []Alert, unknown []string, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster = cluster
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool {
		return (a.Kind == BackupFailed || a.Kind == BackupLate || a.Kind == RestoreFailed) && !slices.Contains(unknown, a.Object)
	}, true, now)
}

// The kinds of the alerts about databases' replicas: one that is too far
// behind, fewer than there should be, and a database that does not say.
const (
	ReplicaBehind     = "ReplicaBehind"
	ReplicaMissing    = "ReplicaMissing"
	DatabaseUnwatched = "DatabaseUnwatched"
)

// ObserveReplicas replaces a cluster's alerts about its databases'
// replicas, but those of the objects that unknown names: what they are like
// now could not be found out.
func (m *Manager) ObserveReplicas(cluster string, alerts []Alert, unknown []string, now time.Time) {
	found := map[string]Alert{}
	for _, a := range alerts {
		a.Cluster = cluster
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool {
		return (a.Kind == ReplicaBehind || a.Kind == ReplicaMissing || a.Kind == DatabaseUnwatched) && !slices.Contains(unknown, a.Object)
	}, true, now)
}

// The kinds of the image registry's alerts, which belong to no cluster.
const (
	RegistryUnreachable = "RegistryUnreachable"
	RegistryMetadata    = "RegistryMetadata"
	RegistryJobFailed   = "RegistryJobFailed"
	RegistryDamaged     = "RegistryDamaged"
	RegistryQuota       = "RegistryQuota"
	// RegistryVulnerableRunning is an image of the registry that some
	// workload runs, with critical vulnerabilities its project does not
	// allow; its Object is the repository: a new build with the same
	// vulnerabilities is no new problem.
	RegistryVulnerableRunning = "RegistryVulnerableRunning"
	// RegistryStoreFull is a blob store past 90% of its soft quota;
	// RegistryStoreProblem one that does not answer as it should.
	RegistryStoreFull    = "RegistryStoreFull"
	RegistryStoreProblem = "RegistryStoreProblem"
)

// IsRegistry tells whether an alert is the image registry's.
func IsRegistry(kind string) bool { return strings.HasPrefix(kind, "Registry") }

// ObserveRegistry replaces the image registry's alerts. While it cannot be
// reached, the others stay as they were.
func (m *Manager) ObserveRegistry(alerts []Alert, now time.Time) {
	found := map[string]Alert{}
	reached := true
	for _, a := range alerts {
		a.Cluster = ""
		found[a.key()] = a
		reached = reached && a.Kind != RegistryUnreachable
	}
	m.update("", found, func(a *Alert) bool { return IsRegistry(a.Kind) && (reached || a.Kind == RegistryUnreachable) }, false, now)
}

// AgentStatus records whether a cluster's agent is reporting.
func (m *Manager) AgentStatus(cluster string, online bool, lastSeen, now time.Time) {
	found := map[string]Alert{}
	if !online {
		a := Alert{Cluster: cluster, Kind: "AgentOffline", Severity: critical, Object: cluster,
			Detail: "no report since " + lastSeen.UTC().Format(time.RFC3339)}
		found[a.key()] = a
	}
	m.update(cluster, found, func(a *Alert) bool { return a.Kind == "AgentOffline" }, true, now)
}

// update replaces a cluster's alerts of the kinds owns selects with found,
// then sends what became due. complete says found is all there is to know,
// as a snapshot is; what looks at one thing after another (the address
// checks, the watches, the log rules, the SLOs) has not seen everything right after
// a restart, so the alerts read from the file that it has not found yet
// are kept a while (restoreHold) rather than called resolved.
func (m *Manager) update(cluster string, found map[string]Alert, owns func(*Alert) bool, complete bool, now time.Time) {
	m.mu.Lock()
	var resolved []Alert
	for k, a := range m.active {
		if a.Cluster != cluster || !owns(a) {
			continue
		}
		if _, still := found[k]; still {
			continue
		}
		if a.restored && !complete && now.Before(m.holdUntil) {
			continue
		}
		delete(m.active, k)
		m.changed = true
		t := now
		a.Resolved = &t
		m.remember(*a)
		if a.Notified {
			resolved = append(resolved, *a)
		}
	}
	for k, a := range found {
		if cur, ok := m.active[k]; ok {
			if cur.Detail != a.Detail || cur.Severity != a.Severity {
				// Whoever was told of a warning hears of it once more when
				// it becomes critical, unless it is over before the wait is.
				switch {
				case a.Severity != critical:
					cur.Escalated = nil
				case cur.Severity != critical && cur.Notified:
					t := now
					cur.Escalated = &t
				}
				cur.Detail, cur.Severity = a.Detail, a.Severity
				m.changed = true
			}
			cur.restored = false
			continue
		}
		a.Since = now
		m.active[k] = &a
		m.changed = true
	}
	// With no channel on, due problems wait: a channel turned on later (such
	// as e-mail set up in the UI) gets them with the next snapshot.
	listening := len(m.Channels()) > 0
	var firing []Alert
	for _, a := range m.active {
		if !listening || a.Cluster != cluster || m.silenced(*a, now) {
			continue
		}
		switch {
		case !a.Notified && now.Sub(a.Since) >= m.wait(a.Severity):
			a.Notified, a.Escalated = true, nil
			firing = append(firing, *a)
		case a.Escalated != nil && now.Sub(*a.Escalated) >= m.wait(critical):
			a.Escalated = nil
			x := *a
			x.Detail += " (now critical)"
			firing = append(firing, x)
		default:
			continue
		}
		m.changed = true
		m.remember(*a)
	}
	m.mu.Unlock()
	if len(firing)+len(resolved) > 0 {
		sortAlerts(firing)
		sortAlerts(resolved)
		m.notify(Notification{Cluster: cluster, Firing: firing, Resolved: resolved, URL: m.PublicURL})
	}
}

// wait is how long a problem of a severity must last before it is notified.
func (m *Manager) wait(severity string) time.Duration {
	if severity == critical && m.AfterCritical > 0 {
		return m.AfterCritical
	}
	return m.After
}

func (m *Manager) silenced(a Alert, now time.Time) bool {
	return m.Silenced != nil && m.Silenced(a, now)
}

func sortAlerts(list []Alert) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Severity != list[j].Severity {
			return list[i].Severity == critical
		}
		return list[i].key() < list[j].key()
	})
}

func (m *Manager) remember(a Alert) {
	m.recent = append(m.recent, a)
	if len(m.recent) > keepRecent {
		m.recent = m.recent[len(m.recent)-keepRecent:]
	}
}

// queueSize bounds what waits for a slow channel; beyond it, messages are
// dropped (and logged) rather than piling up.
const queueSize = 100

// notify hands the notification to each channel's sender, so a slow mail
// server never holds up an agent's report.
func (m *Manager) notify(n Notification) {
	m.start.Do(func() {
		for _, nt := range m.Notifiers {
			q := make(chan Notification, queueSize)
			m.queues = append(m.queues, q)
			go func() {
				for n := range q {
					_ = guard.Do(m.Log, "sending a notification", func() { m.deliver(nt, n) })
					m.unsent.Add(-1)
				}
			}()
		}
	})
	for i, q := range m.queues {
		if !enabled(m.Notifiers[i]) {
			continue
		}
		m.unsent.Add(1)
		select {
		case q <- n:
		default:
			m.unsent.Add(-1)
			if m.Log != nil {
				m.Log.Warn("notification dropped: channel is not keeping up", "channel", m.Notifiers[i].Name())
			}
		}
	}
}

// Drain waits up to so long for the notifications under way to be sent, for
// a program about to end: their problems are kept as ones people were told
// of, and nobody would tell them after the restart. One that failed is tried
// again at once rather than after its wait.
func (m *Manager) Drain(most time.Duration) {
	m.stop.Do(func() { close(m.stopping) })
	end := time.Now().Add(most)
	for m.unsent.Load() > 0 && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := m.unsent.Load(); n > 0 && m.Log != nil {
		m.Log.Warn("notifications could not be sent before the end", "count", n)
	}
}

func (m *Manager) deliver(nt Notifier, n Notification) {
	var err error
	for try := 0; ; try++ {
		if !enabled(nt) {
			return // turned off since the notification was queued
		}
		ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
		err = nt.Send(ctx, n)
		cancel()
		var notAll *notAllError
		if err == nil || try >= len(m.Retry) || errors.As(err, &notAll) {
			break
		}
		if m.Log != nil {
			m.Log.Warn("notification failed; it is sent again", "channel", nt.Name(), "in", m.Retry[try].String(), "err", err)
		}
		select {
		case <-time.After(m.Retry[try]):
		case <-m.stopping:
		}
	}
	d := Delivery{Time: time.Now().UTC(), Channel: nt.Name(), Title: n.Title()}
	if err != nil {
		d.Error = err.Error()
		if m.Log != nil {
			m.Log.Warn("notification failed", "channel", nt.Name(), "err", err)
		}
	}
	m.mu.Lock()
	m.sent = append(m.sent, d)
	if len(m.sent) > keepDeliveries {
		m.sent = m.sent[len(m.sent)-keepDeliveries:]
	}
	m.mu.Unlock()
}

// SampleNotification is what a test of a channel sends.
func SampleNotification(publicURL string) Notification {
	return Notification{Cluster: "test", URL: publicURL, Firing: []Alert{{
		Cluster: "test", Kind: "PodFailing", Severity: warning, Namespace: "kartal-gozu", Object: "test-notification",
		Detail: "this is a test notification; nothing is wrong", Since: time.Now().UTC(),
	}}}
}

// Channels names the channels that are on.
func (m *Manager) Channels() []string {
	out := []string{}
	for _, nt := range m.Notifiers {
		if enabled(nt) {
			out = append(out, nt.Name())
		}
	}
	return out
}

// Test sends a sample notification through every channel that is on, and
// waits.
func (m *Manager) Test(ctx context.Context) map[string]string {
	n := SampleNotification(m.PublicURL)
	out := map[string]string{}
	for _, nt := range m.Notifiers {
		if !enabled(nt) {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, sendTimeout)
		err := nt.Send(sctx, n)
		cancel()
		if err != nil {
			out[nt.Name()] = err.Error()
		} else {
			out[nt.Name()] = "ok"
		}
	}
	return out
}

// State is what the UI shows: current alerts, recent history, channels.
type State struct {
	Enabled    bool       `json:"enabled"`
	Active     []Alert    `json:"active"`
	Recent     []Alert    `json:"recent"`
	Channels   []string   `json:"channels"`
	Deliveries []Delivery `json:"deliveries"`
	After      string     `json:"after"`
	// AfterCritical is given when critical problems wait another time.
	AfterCritical string `json:"afterCritical,omitempty"`
}

func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := State{Enabled: true, Active: []Alert{}, Recent: []Alert{}, Channels: m.Channels(), Deliveries: []Delivery{}, After: m.After.String()}
	if m.AfterCritical > 0 && m.AfterCritical != m.After {
		st.AfterCritical = m.AfterCritical.String()
	}
	now := time.Now()
	for _, a := range m.active {
		x := *a
		x.Silenced = m.silenced(x, now)
		st.Active = append(st.Active, x)
	}
	sortAlerts(st.Active)
	for i := len(m.recent) - 1; i >= 0; i-- {
		st.Recent = append(st.Recent, m.recent[i])
	}
	for i := len(m.sent) - 1; i >= 0; i-- {
		st.Deliveries = append(st.Deliveries, m.sent[i])
	}
	return st
}

// ClustersWith are the clusters that have alerts of a kind.
func (m *Manager) ClustersWith(kind string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, a := range m.active {
		if a.Kind == kind && !slices.Contains(out, a.Cluster) {
			out = append(out, a.Cluster)
		}
	}
	return out
}

// ActiveCount is how many problems a cluster has right now, counting only
// those keep accepts (nil: all).
func (m *Manager) ActiveCount(cluster string, keep func(Alert) bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, a := range m.active {
		if a.Cluster == cluster && (keep == nil || keep(*a)) {
			n++
		}
	}
	return n
}
