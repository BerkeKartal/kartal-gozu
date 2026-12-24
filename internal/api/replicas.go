package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// The replicas of the databases whose settings say what they should be
// like are looked at every few minutes, and there are alerts when they are
// not. Nothing is done about them, and no app's traffic goes through here:
// failing over is for what runs the database.

const (
	replicaLookEvery = 2 * time.Minute
	// replicaAtOnce is how many of a cluster's databases are asked at a
	// time.
	replicaAtOnce = 3
	// replicaMisses is at how many looks in a row a replica has to be
	// missing, or to say that it is behind itself, and replicaFails at how
	// many a database has to say nothing, before there is an alert: a pod
	// that starts anew does not bring one.
	replicaMisses = 2
	replicaFails  = 3
)

// replicaLooks is what the databases last said of their replicas, by
// cluster.
type replicaLooks struct {
	mu sync.Mutex
	of map[string]*replicaRound
}

type replicaRound struct {
	running bool
	asked   time.Time
	// quiet says that there is nothing to watch here, and no alert.
	quiet bool
	// of is by the database's ID.
	of map[string]*replicaLook
}

type replicaLook struct {
	// target is the database that was asked: one whose settings changed is
	// another.
	target protocol.DatabaseTarget
	// last is what it last said, at at; fails counts the looks since that
	// brought nothing, and err is why the last one did not.
	last  *protocol.DatabaseReplication
	at    time.Time
	fails int
	err   string
	// misses counts the looks in a row with too few replicas, and behind
	// names those that are too far behind.
	misses int
	behind []string
	// late counts the looks in a row at which a replica said that it is too
	// far behind itself.
	late int
}

var errReplicaAsked = errors.New("the Service leads to a replica, and only the primary knows how many there are: " +
	"give the primary's Service, or 0 for how many there should be")

// connected are the servers that follow one, by their names; one with the
// name of another, as PostgreSQL gives those that have none, by its
// address too. A backup being made with pg_basebackup is none.
func connected(v *protocol.DatabaseReplication) (names []string, at map[string]protocol.DatabaseReplica, copies int) {
	at = map[string]protocol.DatabaseReplica{}
	times := map[string]int{}
	for _, x := range v.Replicas {
		times[x.Name]++
	}
	for _, x := range v.Replicas {
		if x.State == "backup" {
			continue
		}
		name := x.Name
		if times[name] > 1 || name == "" {
			name = strings.TrimSpace(name + " " + x.Client)
		}
		if _, twice := at[name]; !twice {
			names = append(names, name)
		}
		at[name] = x
		// What a logical slot feeds has some of the data, what stores the
		// log none of it as tables: neither can stand in for the server.
		if !x.Logical && !x.WALOnly {
			copies++
		}
	}
	return names, at, copies
}

func watchesReplicas(d settings.Database) bool { return d.Replicas > 0 || d.LagSeconds > 0 }

// scheduleReplicas looks at the replicas of each cluster's databases when
// it is time to, in the background.
func (s *Server) scheduleReplicas(now time.Time) {
	m := s.cfg.Databases
	if m == nil || !m.Known() {
		return
	}
	on := s.moduleOn(ModuleDatabases)
	for _, ci := range s.st.Clusters() {
		var list []settings.Database
		if on {
			list = slices.DeleteFunc(m.List(ci.Name), func(d settings.Database) bool { return !watchesReplicas(d) })
		}
		online := ci.Snapshot != nil && s.status(ci) == statusOnline
		ready := online && capable(ci, protocol.CapabilityDatabases)
		s.replicas.mu.Lock()
		if s.replicas.of == nil {
			s.replicas.of = map[string]*replicaRound{}
		}
		r := s.replicas.of[ci.Name]
		if r == nil {
			r = &replicaRound{of: map[string]*replicaLook{}}
			s.replicas.of[ci.Name] = r
		}
		end, look, unable := false, false, false
		switch {
		case r.running:
		case len(list) == 0:
			end = !r.quiet
			r.quiet, r.asked = true, time.Time{}
			clear(r.of)
		case ready && !now.Before(r.asked.Add(replicaLookEvery)):
			look = true
			r.running, r.quiet, r.asked = true, false, now
		case online && !ready && !now.Before(r.asked.Add(replicaLookEvery)):
			// The agent was set up to look at them once, or never was: no
			// one would hear of a replica that is gone.
			unable = true
			r.quiet, r.asked = false, now
			for _, d := range list {
				r.took(d, nil, errNoDatabases, now)
			}
		}
		s.replicas.mu.Unlock()
		if end && s.cfg.Alerts != nil {
			s.cfg.Alerts.ObserveReplicas(ci.Name, nil, nil, now)
		}
		if unable {
			s.replicaAlerts(ci.Name, r, now)
		}
		if look {
			go func() {
				if err := guard.Do(s.log, "looking at the databases' replicas", func() { s.lookAtReplicas(ci.Name, r, list) }); err != nil {
					s.replicas.mu.Lock()
					defer s.replicas.mu.Unlock()
					r.running = false
				}
			}()
		}
	}
}

func (s *Server) lookAtReplicas(cluster string, r *replicaRound, list []settings.Database) {
	var wg sync.WaitGroup
	free := make(chan struct{}, replicaAtOnce)
	for _, d := range list {
		free <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-free; wg.Done() }()
			_ = guard.Do(s.log, "looking at a database's replicas", func() { s.lookAtReplica(r, d) })
		}()
	}
	wg.Wait()
	s.replicas.mu.Lock()
	r.running = false
	s.replicas.mu.Unlock()
	s.replicaAlerts(cluster, r, s.now())
}

// replicaAlerts raises alerts for what a cluster's databases last said of
// their replicas, and forgets the databases that are watched no more.
func (s *Server) replicaAlerts(cluster string, r *replicaRound, now time.Time) {
	s.replicas.mu.Lock()
	known := map[string]bool{}
	var alerts []alert.Alert
	var unknown []string
	for _, d := range s.cfg.Databases.List(cluster) {
		if l := r.of[d.ID]; l != nil && l.target == dbtarget.Target(d) && watchesReplicas(d) {
			known[d.ID] = true
			alerts = append(alerts, l.alerts(d)...)
			if l.fails > 0 {
				unknown = append(unknown, dbtarget.Object(d))
			}
		}
	}
	for id := range r.of {
		if !known[id] {
			delete(r.of, id)
		}
	}
	s.replicas.mu.Unlock()
	// The module may have been switched off meanwhile.
	if s.cfg.Alerts != nil && s.moduleOn(ModuleDatabases) {
		s.cfg.Alerts.ObserveReplicas(cluster, alerts, unknown, now)
	}
}

func (s *Server) lookAtReplica(r *replicaRound, d settings.Database) {
	res, err := s.askDatabase(context.Background(), d, protocol.DatabaseRequest{Op: protocol.DatabaseReplicationOp})
	v := &protocol.DatabaseReplication{}
	if err == nil {
		if err = json.Unmarshal([]byte(res.Output), v); err != nil {
			err = fmt.Errorf("the agent's answer cannot be read: %w", err)
		}
	}
	if err == nil && d.LagSeconds > 0 && !v.SeesAll && len(v.Replicas) > 0 {
		err = fmt.Errorf("the user %s may not see how far behind the replicas are: give it the role pg_monitor", d.User)
	}
	if _, _, copies := connected(v); err == nil && v.Replica && copies < d.Replicas {
		err = errReplicaAsked
	}
	s.replicas.mu.Lock()
	defer s.replicas.mu.Unlock()
	r.took(d, v, err, s.now())
}

// took takes in what a database said, or did not.
func (r *replicaRound) took(d settings.Database, v *protocol.DatabaseReplication, err error, now time.Time) {
	t := dbtarget.Target(d)
	l := r.of[d.ID]
	if l == nil || l.target != t {
		l = &replicaLook{target: t}
		r.of[d.ID] = l
	}
	if err != nil {
		l.fails++
		l.err = err.Error()
		return
	}
	l.fails, l.err, l.last, l.at = 0, "", v, now
	names, at, copies := connected(v)
	if copies < d.Replicas {
		l.misses++
	} else {
		l.misses = 0
	}
	// Once one is too far behind, it is until it is within half the limit:
	// one about at the limit does not come and go.
	was := l.behind
	l.behind = nil
	far := func(name string, lag *float64) {
		limit := float64(d.LagSeconds)
		if slices.Contains(was, name) {
			limit /= 2
		}
		if limit > 0 && lag != nil && *lag > limit {
			l.behind = append(l.behind, name)
		}
	}
	// A replica that has just got something and not yet applied it is as
	// far behind as what came before is old, which on a quiet server is
	// long: it has to say so twice.
	if v.ReplayLag != nil && *v.ReplayLag > float64(d.LagSeconds) {
		l.late++
	} else {
		l.late = 0
	}
	if l.late >= replicaMisses || slices.Contains(was, itself) {
		far(itself, v.ReplayLag)
	}
	for _, name := range names {
		far(name, at[name].Lag)
	}
}

// itself names a server that is a replica, among those that are too far
// behind.
const itself = "this server, which is a replica itself"

// alerts are what is wrong with a database's replicas. What they say stays
// as it is from one look to the next while the same is wrong.
func (l *replicaLook) alerts(d settings.Database) []alert.Alert {
	var out []alert.Alert
	add := func(kind, detail string) {
		if len(detail) > 500 {
			detail = strings.ToValidUTF8(detail[:500], "") + " …"
		}
		out = append(out, alert.Alert{Kind: kind, Severity: "warning", Namespace: d.Namespace, Object: dbtarget.Object(d), Detail: detail})
	}
	if l.fails >= replicaFails {
		add(alert.DatabaseUnwatched, l.err)
	}
	if l.fails > 0 || l.last == nil {
		return out
	}
	if len(l.behind) > 0 && d.LagSeconds > 0 {
		add(alert.ReplicaBehind, fmt.Sprintf("over the limit of %s: %s", inShort(time.Duration(d.LagSeconds)*time.Second), strings.Join(l.behind, ", ")))
	}
	if l.misses >= replicaMisses && d.Replicas > 0 {
		names, _, copies := connected(l.last)
		detail := fmt.Sprintf("%d of %d replicas are connected", copies, d.Replicas)
		if len(names) > 0 {
			detail += ": " + strings.Join(names, ", ")
		}
		add(alert.ReplicaMissing, detail)
	}
	return out
}

// replicaView is how the replicas of a database that are watched are.
type replicaView struct {
	At *time.Time `json:"at,omitempty"`
	// Count is how many are connected; Lag how far behind the one that is
	// the farthest is, in seconds, when known.
	Count int      `json:"count"`
	Lag   *float64 `json:"lag,omitempty"`
	// Problems are the kinds of the alerts there are, and Error why the
	// database could not be asked.
	Problems []string `json:"problems,omitempty"`
	Error    string   `json:"error,omitempty"`
}

func (s *Server) replicaView(d settings.Database) *replicaView {
	if !watchesReplicas(d) {
		return nil
	}
	s.replicas.mu.Lock()
	defer s.replicas.mu.Unlock()
	r := s.replicas.of[d.Cluster]
	if r == nil || r.of[d.ID] == nil || r.of[d.ID].target != dbtarget.Target(d) {
		return nil
	}
	l := r.of[d.ID]
	v := &replicaView{Error: l.err}
	for _, a := range l.alerts(d) {
		v.Problems = append(v.Problems, a.Kind)
	}
	if l.last != nil {
		at := l.at
		_, all, copies := connected(l.last)
		v.At, v.Count, v.Lag = &at, copies, l.last.ReplayLag
		for _, x := range all {
			if x.Lag != nil && (v.Lag == nil || *x.Lag > *v.Lag) {
				v.Lag = x.Lag
			}
		}
	}
	return v
}

// podAt names the pod of a namespace that has an address. Pods on their
// node's own network share its address, and are not told apart.
func podAt(snap *protocol.Snapshot, ns, ip string) string {
	name := ""
	if snap == nil || ip == "" {
		return ""
	}
	for _, p := range snap.Pods {
		if p.IP == ip && p.Namespace == ns {
			if name != "" {
				return ""
			}
			name = p.Name
		}
	}
	return name
}

// inShort is a duration without the zeros at its end: 5m, not 5m0s.
func inShort(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
