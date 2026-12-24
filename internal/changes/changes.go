// Package changes notices what changed in each cluster between one snapshot
// and the next: a new image rolled out, replicas scaled, a workload created
// or deleted, a node cordoned or gone not ready. Put next to Kartal Gözü's
// own audit log, it answers "what changed?" when something breaks.
package changes

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Change is one thing that changed.
type Change struct {
	Time      time.Time `json:"time"`
	Cluster   string    `json:"cluster"`
	Namespace string    `json:"namespace,omitempty"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	// What is created, deleted, image, replicas, template, schedule,
	// cordoned, uncordoned, ready, not-ready, suspended, resumed, or, for
	// changes made through Kartal Gözü, the action.
	What string `json:"what"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// By names who made the change through Kartal Gözü.
	By string `json:"by,omitempty"`
}

// keep is how many changes are remembered.
const keep = 5000

// Log remembers the latest changes of every cluster, in memory.
type Log struct {
	mu    sync.Mutex
	last  map[string]*baseline
	items []Change // oldest first
}

// baseline is what the next snapshot is compared with, by part.
type baseline struct {
	workloads map[string][]protocol.Workload // by kind
	nodes     []protocol.Node
	cronJobs  []protocol.CronJob
	// never are the lists that no snapshot had yet.
	never protocol.Unread
}

func New() *Log { return &Log{last: map[string]*baseline{}} }

var workloadKinds = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

// lists names the list each kind of object comes in.
var lists = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets", "Node": "nodes", "CronJob": "cronjobs"}

// Observe compares a cluster's snapshot with what it had before. The first
// snapshot after a start only sets the baseline. A part the agent could not
// collect this time (its list failed) is not compared: its objects did not
// all disappear, and the part keeps its earlier baseline. One it could not
// collect until now sets its baseline then.
func (l *Log) Observe(cluster string, snap *protocol.Snapshot, now time.Time) {
	next := &baseline{workloads: map[string][]protocol.Workload{}}
	for _, w := range snap.Workloads {
		next.workloads[w.Kind] = append(next.workloads[w.Kind], w)
	}
	next.nodes, next.cronJobs, next.never = snap.Nodes, snap.CronJobs, snap.Errors

	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.last[cluster]
	if prev != nil {
		for kind, resource := range workloadKinds {
			next.workloads[kind] = read(prev.workloads[kind], next.workloads[kind],
				func(w protocol.Workload) bool { return snap.MissedIn(w.Namespace, resource) })
		}
		if snap.Missed("nodes") {
			next.nodes = prev.nodes
		}
		next.cronJobs = read(prev.cronJobs, next.cronJobs, func(c protocol.CronJob) bool { return snap.MissedIn(c.Namespace, "cronjobs") })
		next.never = next.never.Still(prev.never)
	}
	l.last[cluster] = next
	if prev == nil {
		return
	}
	add := func(c Change) {
		if c.What == "created" && prev.never.In(c.Namespace, lists[c.Kind]) {
			return // it may have been there all along
		}
		c.Time, c.Cluster = now.UTC(), cluster
		l.items = append(l.items, c)
	}
	for kind := range workloadKinds {
		diffWorkloads(prev.workloads[kind], next.workloads[kind], add)
	}
	diffNodes(prev.nodes, next.nodes, add)
	diffCronJobs(prev.cronJobs, next.cronJobs, add)
	if len(l.items) > keep {
		l.items = append([]Change(nil), l.items[len(l.items)-keep:]...)
	}
}

// read are what a snapshot lists, with what was known before of what it
// missed.
func read[T any](before, now []T, missed func(T) bool) []T {
	out := slices.DeleteFunc(slices.Clone(now), missed)
	for _, x := range before {
		if missed(x) {
			out = append(out, x)
		}
	}
	return out
}

// Recent returns the changes accept takes (nil: all), newest first, at most
// limit of them.
func (l *Log) Recent(accept func(Change) bool, limit int) []Change {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []Change{}
	for i := len(l.items) - 1; i >= 0 && len(out) < limit; i-- {
		if accept == nil || accept(l.items[i]) {
			out = append(out, l.items[i])
		}
	}
	return out
}

func images(w protocol.Workload) string {
	s := append([]string(nil), w.Images...)
	sort.Strings(s)
	return strings.Join(s, ", ")
}

func diffWorkloads(before, after []protocol.Workload, add func(Change)) {
	key := func(w protocol.Workload) string { return w.Namespace + "/" + w.Name }
	old := map[string]protocol.Workload{}
	for _, w := range before {
		old[key(w)] = w
	}
	for _, w := range after {
		c := Change{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name}
		p, ok := old[key(w)]
		delete(old, key(w))
		image, replicas := images(p) != images(w), p.Desired != w.Desired && w.Kind != "DaemonSet"
		if !ok {
			c.What, c.To = "created", images(w)
			add(c)
			continue
		}
		// One change of the object may be both.
		if replicas {
			c.What, c.From, c.To = "replicas", strconv.Itoa(int(p.Desired)), strconv.Itoa(int(w.Desired))
			add(c)
		}
		if image {
			c.What, c.From, c.To = "image", images(p), images(w)
			add(c)
		}
		if !image && !replicas && p.Generation != 0 && w.Generation > p.Generation {
			// The spec changed and neither images nor replicas did: the pod
			// template, such as a restart or a new setting.
			c.What = "template"
			add(c)
		}
	}
	for _, w := range old {
		add(Change{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, What: "deleted", From: images(w)})
	}
}

func diffNodes(before, after []protocol.Node, add func(Change)) {
	old := map[string]protocol.Node{}
	for _, n := range before {
		old[n.Name] = n
	}
	for _, n := range after {
		p, ok := old[n.Name]
		delete(old, n.Name)
		c := Change{Kind: "Node", Name: n.Name}
		if !ok {
			c.What = "created"
			add(c)
			continue
		}
		if p.Unschedulable != n.Unschedulable {
			c.What = map[bool]string{true: "cordoned", false: "uncordoned"}[n.Unschedulable]
			add(c)
		}
		if p.Ready != n.Ready {
			if c.What = "ready"; !n.Ready {
				c.What, c.To = "not-ready", strings.Join(n.Pressure, ", ")
			}
			add(c)
		}
	}
	for _, n := range old {
		add(Change{Kind: "Node", Name: n.Name, What: "deleted"})
	}
}

func diffCronJobs(before, after []protocol.CronJob, add func(Change)) {
	key := func(c protocol.CronJob) string { return c.Namespace + "/" + c.Name }
	old := map[string]protocol.CronJob{}
	for _, c := range before {
		old[key(c)] = c
	}
	for _, cj := range after {
		p, ok := old[key(cj)]
		delete(old, key(cj))
		c := Change{Namespace: cj.Namespace, Kind: "CronJob", Name: cj.Name}
		if !ok {
			c.What, c.To = "created", cj.Schedule
			add(c)
			continue
		}
		if p.Suspended != cj.Suspended {
			c.What = map[bool]string{true: "suspended", false: "resumed"}[cj.Suspended]
			add(c)
		}
		if p.Schedule != cj.Schedule {
			c.What, c.From, c.To = "schedule", p.Schedule, cj.Schedule
			add(c)
		}
	}
	for _, cj := range old {
		add(Change{Namespace: cj.Namespace, Kind: "CronJob", Name: cj.Name, What: "deleted"})
	}
}
