// Package rollout follows each new version of a workload from the snapshot
// that first shows it until all its pods run it and are ready: how long
// that took, or that it got stuck, and on what (an image that does not
// pull, pods that crash). Kept in memory, like the changes.
package rollout

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// StuckAfter is how long a rollout may take before it counts as stuck.
const StuckAfter = 10 * time.Minute

// keep is how many rollouts are remembered, of all clusters.
const keep = 2000

// Rollout is one new version of a workload making its way out.
type Rollout struct {
	ID        int64     `json:"id"`
	Cluster   string    `json:"cluster"`
	Namespace string    `json:"namespace"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Started   time.Time `json:"started"`
	// Cause is "image" (new images) or "template" (another change of the
	// pod template, such as a restart or a new setting).
	Cause string `json:"cause"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	// State is "progressing", "done", "stuck" (progressing for longer than
	// StuckAfter), "replaced" (another version came before it was done) or
	// "deleted".
	State    string     `json:"state"`
	Finished *time.Time `json:"finished,omitempty"`
	// Ready and Desired are the workload's replicas the last time it was
	// seen; Manual says its new pods wait for someone (see protocol.Workload).
	Ready   int32 `json:"ready"`
	Desired int32 `json:"desired"`
	// Outdated are those of the Ready of an earlier version.
	Outdated int32 `json:"outdated,omitempty"`
	Manual   bool  `json:"manual,omitempty"`
	// Problems are what its troubled pods say, such as ImagePullBackOff.
	Problems []string `json:"problems,omitempty"`
	// WasStuck says it was stuck before it finished.
	WasStuck bool `json:"wasStuck,omitempty"`

	// waited is when its pods last waited for someone, or when it started:
	// how long it has had to get done counts from then.
	waited time.Time
}

// Done reports whether nothing more will happen to the rollout.
func (r Rollout) Done() bool {
	return r.State == "done" || r.State == "replaced" || r.State == "deleted"
}

type seen struct {
	images     string
	generation int64
	desired    int32
	active     *Rollout
}

// Tracker follows the rollouts of every cluster.
type Tracker struct {
	mu    sync.Mutex
	last  map[string]map[string]*seen // cluster → Kind/namespace/name
	never map[string]protocol.Unread  // the lists no snapshot of a cluster had yet
	items []*Rollout                  // oldest first
	next  int64
}

func New() *Tracker {
	return &Tracker{last: map[string]map[string]*seen{}, never: map[string]protocol.Unread{}}
}

// lists names the list each kind of workload comes in.
var lists = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

func images(w protocol.Workload) string {
	s := append([]string(nil), w.Images...)
	sort.Strings(s)
	return strings.Join(s, ", ")
}

// Observe takes a cluster's snapshot: new versions start rollouts, and the
// rollouts under way move on. The first snapshot of a cluster is only the
// baseline, and so is the first that has a list. Workloads whose list failed
// this time are left as they were.
func (t *Tracker) Observe(cluster string, snap *protocol.Snapshot, now time.Time) {
	problems := map[string][]string{}
	for _, p := range snap.Pods {
		if p.Owner != "" && p.Troubled() && p.Reason != "" {
			key := p.Namespace + "/" + p.Owner
			r := p.Reason
			if !strings.Contains(r, "/") { // "Init:1/2": one of two init containers is done
				r = strings.TrimPrefix(r, "Init:")
			}
			if !contains(problems[key], r) {
				problems[key] = append(problems[key], r)
			}
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	prev, first := t.last[cluster], t.last[cluster] == nil
	never := t.never[cluster]
	if first {
		prev = map[string]*seen{}
		t.never[cluster] = snap.Errors
	} else {
		t.never[cluster] = protocol.Unread(snap.Errors).Still(never)
	}
	next := map[string]*seen{}
	for _, w := range snap.Workloads {
		key := w.Kind + "/" + w.Namespace + "/" + w.Name
		cur := &seen{images: images(w), generation: w.Generation, desired: w.Desired}
		p := prev[key]
		if p != nil {
			cur.active = p.active
		}
		next[key] = cur
		if first || p == nil && never.In(w.Namespace, lists[w.Kind]) {
			continue
		}
		cause := ""
		switch {
		case p == nil:
			// A new workload rolls out its first version.
			cause = "image"
		case p.images != cur.images:
			cause = "image"
		case p.generation != 0 && cur.generation > p.generation && p.desired == w.Desired && !w.RolledOut():
			// The spec changed without new images or replicas: a restart or
			// a setting, which new pods roll out.
			cause = "template"
		}
		if cause != "" {
			if a := cur.active; a != nil && !a.Done() {
				a.State, a.Finished = "replaced", &now
			}
			r := &Rollout{Cluster: cluster, Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Started: now.UTC(),
				Cause: cause, To: cur.images, State: "progressing"}
			if p != nil {
				r.From = p.images
			}
			t.next++
			r.ID = t.next
			t.items = append(t.items, r)
			cur.active = r
		}
		if a := cur.active; a != nil && !a.Done() {
			a.Ready, a.Desired, a.Outdated, a.Manual = w.Ready, w.Desired, w.Outdated, w.ManualRollout
			a.Problems = problems[w.Namespace+"/"+w.Kind+"/"+w.Name]
			if w.ManualRollout || a.waited.IsZero() {
				a.waited, a.State = now, "progressing"
			}
			switch {
			case w.RolledOut():
				done := now.UTC()
				a.State, a.Finished = "done", &done
			case now.Sub(a.waited) >= StuckAfter:
				// Time spent waiting for someone does not count.
				a.State, a.WasStuck = "stuck", true
			}
		}
	}
	for key, p := range prev {
		if _, ok := next[key]; ok {
			continue
		}
		kind, name, _ := strings.Cut(key, "/")
		namespace, _, _ := strings.Cut(name, "/")
		if snap.MissedIn(namespace, lists[kind]) {
			next[key] = p
			continue
		}
		if a := p.active; a != nil && !a.Done() {
			done := now.UTC()
			a.State, a.Finished = "deleted", &done
		}
	}
	t.last[cluster] = next
	if len(t.items) > keep {
		t.items = append([]*Rollout(nil), t.items[len(t.items)-keep:]...)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Recent returns the rollouts accept takes (nil: all), newest first, at most
// limit of them.
func (t *Tracker) Recent(accept func(Rollout) bool, limit int) []Rollout {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []Rollout{}
	for i := len(t.items) - 1; i >= 0 && len(out) < limit; i-- {
		r := *t.items[i]
		if accept == nil || accept(r) {
			out = append(out, r)
		}
	}
	return out
}

// Stuck returns a cluster's rollouts that are stuck now, as alert details:
// by workload, what is wrong.
func (t *Tracker) Stuck(cluster string, now time.Time) map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]string{}
	for _, r := range t.items {
		if r.Cluster != cluster || r.State != "stuck" {
			continue
		}
		detail := fmt.Sprintf("%d of %d ready after %s", r.Ready, r.Desired, now.Sub(r.Started).Round(time.Minute))
		if r.Outdated > 0 {
			detail += fmt.Sprintf(", %d of an earlier version", r.Outdated)
		}
		if len(r.Problems) > 0 {
			detail += ": " + strings.Join(r.Problems, ", ")
		}
		out[r.Namespace+"\x00"+r.Kind+"/"+r.Name] = detail
	}
	return out
}
