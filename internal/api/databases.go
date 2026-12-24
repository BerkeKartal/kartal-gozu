package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/pg"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// The databases module: PostgreSQL servers of the clusters that admins
// look at, and back up. The agents do both (internal/agent/databases.go,
// backups.go); the server keeps which databases there are, tells the
// agents, and raises alerts. No password passes through it. Statements
// and sessions tell much of an app and its people, so all of it is for the
// admins of the whole cluster.
func (s *Server) routeDatabases(mux *http.ServeMux) {
	const c = "/api/v1/clusters/{cluster}/databases"
	in := func(h http.HandlerFunc) http.HandlerFunc { return s.inCluster(auth.Admin, wholeCluster, h) }
	mux.HandleFunc("GET /api/v1/databases", s.require(auth.Admin, s.databaseList))
	mux.HandleFunc("POST "+c, in(s.addDatabase))
	mux.HandleFunc("GET "+c+"/{id}", in(s.databaseOne))
	mux.HandleFunc("PUT "+c+"/{id}", in(s.changeDatabase))
	mux.HandleFunc("DELETE "+c+"/{id}", in(s.removeDatabase))
	mux.HandleFunc("GET "+c+"/{id}/overview", in(s.databaseOverview))
	mux.HandleFunc("POST "+c+"/{id}/sessions/{pid}/{op}", in(s.databaseSession))
	mux.HandleFunc("POST "+c+"/{id}/query", in(s.databaseQuery))
	mux.HandleFunc("POST "+c+"/{id}/backup", in(s.databaseBackup))
	mux.HandleFunc("POST "+c+"/{id}/drill", in(s.databaseDrill))
	mux.HandleFunc("DELETE "+c+"/orphans/{id}", in(s.removeOrphan))
}

const (
	// backupLookEvery is how often the server asks each agent how the
	// backups are, and has the CronJobs made as they should be; sooner
	// while one runs, and after a change.
	backupLookEvery = 5 * time.Minute
	// backupLate is how old the last backup may be: a day, and the time
	// one may take.
	backupLate = 26 * time.Hour
	// drillAgain is how long after a restore that failed another is tried.
	drillAgain = 24 * time.Hour
	// backupBlind is how long the backups may not be looked at before that
	// is an alert itself: one that fails then is told by no one.
	backupBlind = time.Hour
	// backupWithin is how long an agent may take over all of a cluster's.
	backupWithin = 3 * time.Minute
	// databaseWithin is how long the server waits for one look or action.
	databaseWithin = 40 * time.Second
	maxAuditSQL    = 2000
)

var (
	errNoDatabases     = errors.New(`the agent of this cluster does not look at databases: set KARTAL_DATABASES to "true" in its deployment`)
	errNoConsole       = errors.New(`the agent of this cluster runs no statements: set KARTAL_DATABASE_CONSOLE to "true" in its deployment`)
	errNoBackups       = errors.New(`the agent of this cluster makes no backups: set KARTAL_DATABASE_BACKUPS to "true" in its deployment`)
	errNoDatabaseWrite = errors.New(`the agent of this cluster changes nothing: set KARTAL_ALLOW_WRITE to "true" in its deployment`)
	errConsoleOff      = errors.New("the console of this database is switched off in its settings")
	errNoPlan          = errors.New("this database has no bucket to back up to: set its backups up first")
	errNotReported     = errors.New("the agent of this cluster has not said yet what it can do: try again in a few seconds")
)

// backupLooks is what the agents last said of the backups, by cluster. A
// restart forgets it, and the next look brings it back: the CronJobs'
// history is where it is kept.
type backupLooks struct {
	mu sync.Mutex
	of map[string]*backupLook
	// wake has Watch look now, not at its next turn.
	wake chan struct{}
}

func (b *backupLooks) now() {
	select {
	case b.wake <- struct{}{}:
	default: // about to, or no one watches
	}
}

type backupLook struct {
	running bool
	// asked is when the last look began, and at when the last one that
	// worked ended.
	asked, at time.Time
	err       string
	// blind is since when no look worked, though the agent is there, and
	// why the last one did not.
	blind time.Time
	why   string
	// soon asks for another look at the next turn.
	soon bool
	// paused says the agent was told that the module is off.
	paused  bool
	states  map[string]protocol.BackupState
	orphans []protocol.BackupOrphan
	// last is when each database's last backup known of ended: the history
	// goes with a CronJob that is made anew.
	last map[string]time.Time
	// untried is of which databases a restore that is due cannot be tried.
	untried map[string]untried
}

// untried is since when a restore cannot be tried, and why not.
type untried struct {
	since time.Time
	why   string
}

func (b *backupLooks) get(cluster string) *backupLook {
	if b.of == nil {
		b.of = map[string]*backupLook{}
	}
	l := b.of[cluster]
	if l == nil {
		l = &backupLook{states: map[string]protocol.BackupState{}, last: map[string]time.Time{}}
		b.of[cluster] = l
	}
	return l
}

// lookSoon has a cluster's backups looked at now, or at the next turn when
// they are being looked at.
func (s *Server) lookSoon(cluster string) {
	s.backups.mu.Lock()
	defer s.backups.mu.Unlock()
	s.backups.get(cluster).soon = true
	s.backups.now()
}

// databasesSwitched takes note that the module was switched: off, the
// alerts of the databases end now, and the CronJobs are paused as soon as
// the agents hear of it; on, they go on.
func (s *Server) databasesSwitched(on bool) {
	now := s.now()
	for _, ci := range s.st.Clusters() {
		s.backups.mu.Lock()
		l := s.backups.get(ci.Name)
		l.soon, l.paused, l.blind = true, false, time.Time{}
		s.backups.mu.Unlock()
		if !on && s.cfg.Alerts != nil {
			s.cfg.Alerts.ObserveDatabases(ci.Name, nil, nil, now)
			s.cfg.Alerts.ObserveReplicas(ci.Name, nil, nil, now)
		}
	}
	s.backups.now()
}

// scheduleBackups looks at the backups of each cluster when it is time to,
// in the background, one look a cluster at a time.
func (s *Server) scheduleBackups(now time.Time) {
	m := s.cfg.Databases
	// Settings that could not be read say nothing of what there should be.
	if m == nil || !m.Known() {
		return
	}
	on := s.moduleOn(ModuleDatabases)
	for _, ci := range s.st.Clusters() {
		if ci.Snapshot == nil || s.status(ci) != statusOnline {
			continue
		}
		if !capable(ci, protocol.CapabilityBackups) {
			if on {
				s.notLooked(ci.Name, errNoBackups, now)
			}
			continue
		}
		plans := backupPlans(m.List(ci.Name), on)
		s.backups.mu.Lock()
		l := s.backups.get(ci.Name)
		every := backupLookEvery
		if l.busy() {
			every = 0
		}
		due := l.soon || !now.Before(l.asked.Add(every))
		switch {
		case l.running || !due:
			due = false
		case !on:
			// Told once that the module is off, an agent is left alone.
			due = len(plans) > 0 && !l.paused
		case len(plans) == 0 && len(l.states) == 0 && len(l.orphans) == 0 && !l.soon && !l.at.IsZero():
			// Nothing is backed up here; what is left over was looked for.
			due = false
		}
		if due {
			l.running, l.soon, l.asked = true, false, now
		}
		s.backups.mu.Unlock()
		if due {
			go func() {
				if err := guard.Do(s.log, "looking at the databases' backups", func() { s.lookAtBackups(ci.Name, plans, on) }); err != nil {
					s.backups.mu.Lock()
					defer s.backups.mu.Unlock()
					l := s.backups.get(ci.Name)
					l.running, l.err = false, err.Error()
				}
			}()
		}
	}
}

// notLooked takes note that a cluster's backups could not be looked at,
// which is an alert once it lasts: the agent is there, and yet no one would
// hear of a backup that fails.
func (s *Server) notLooked(cluster string, why error, now time.Time) {
	wanted := slices.ContainsFunc(s.cfg.Databases.List(cluster), func(d settings.Database) bool { return d.Backup.Enabled })
	s.backups.mu.Lock()
	l := s.backups.get(cluster)
	if !wanted {
		l.blind = time.Time{}
	} else if l.blind.IsZero() {
		l.blind = now
	}
	l.why = why.Error()
	lasts := l.isBlind(now)
	s.backups.mu.Unlock()
	if lasts {
		s.databaseAlerts(cluster)
	}
}

func (l *backupLook) isBlind(now time.Time) bool {
	return !l.blind.IsZero() && now.Sub(l.blind) >= backupBlind
}

// busy tells whether a backup or a restore runs.
func (l *backupLook) busy() bool {
	for _, st := range l.states {
		for _, r := range append(slices.Clone(st.Runs), st.Drills...) {
			if r.State == "running" {
				return true
			}
		}
	}
	return false
}

// backupPlans are what the agent is to make of a cluster's databases. One
// whose backups are off keeps its CronJob, paused, to be run by hand.
func backupPlans(list []settings.Database, on bool) []protocol.BackupPlan {
	plans := []protocol.BackupPlan{}
	for _, d := range list {
		if d.Backup.Bucket == "" {
			continue
		}
		p := dbtarget.Plan(d)
		p.Paused = !on || !d.Backup.Enabled
		plans = append(plans, p)
	}
	return plans
}

// lookAtBackups has the agent make a cluster's CronJobs as they should be
// and tell how the backups are.
func (s *Server) lookAtBackups(cluster string, plans []protocol.BackupPlan, on bool) {
	ctx, cancel := context.WithTimeout(context.Background(), backupWithin)
	defer cancel()
	res, err := s.askWithin(ctx, cluster, protocol.Command{Type: protocol.CommandBackup,
		Backup: &protocol.BackupRequest{Op: protocol.BackupSync, Plans: plans}}, backupWithin)
	var st protocol.BackupStatus
	if err == nil {
		if err = json.Unmarshal([]byte(res.Output), &st); err != nil {
			err = fmt.Errorf("the agent's answer cannot be read: %w", err)
		}
	}
	now := s.now()
	tried := map[string]bool{}
	for _, d := range s.cfg.Databases.List(cluster) {
		tried[d.ID] = on && d.Backup.Enabled && d.Backup.DrillDays > 0
	}
	s.backups.mu.Lock()
	l := s.backups.get(cluster)
	l.running = false
	// Of one that is not to be tried now there is nothing to say, nor should
	// it be tried again some day.
	maps.DeleteFunc(l.untried, func(id string, _ untried) bool { return !tried[id] })
	if l.soon {
		// Something changed while the agent answered.
		s.backups.now()
	}
	if err != nil {
		l.err = err.Error()
		s.backups.mu.Unlock()
		s.log.Warn("looking at the databases' backups", "cluster", cluster, "error", err)
		if on && s.moduleOn(ModuleDatabases) {
			s.notLooked(cluster, err, now)
		}
		return
	}
	l.err, l.at, l.paused, l.orphans, l.blind = "", now, !on, st.Orphans, time.Time{}
	l.states = map[string]protocol.BackupState{}
	for _, x := range st.Plans {
		l.states[x.ID] = x
		if r := newest(x.Runs, "done"); r != nil && r.Finished != nil && r.Finished.After(l.last[x.ID]) {
			l.last[x.ID] = *r.Finished
		}
		// Tried after all, by hand.
		if len(x.Drills) > 0 && x.Drills[0].Started.After(l.untried[x.ID].since) {
			delete(l.untried, x.ID)
		}
	}
	s.backups.mu.Unlock()
	// The module may have been switched off while the agent answered.
	if on && s.moduleOn(ModuleDatabases) {
		s.databaseAlerts(cluster)
		s.startDrill(cluster, now)
	}
}

// newest is the last of some results (which come newest first) in one of
// some states.
func newest(rs []protocol.BackupResult, states ...string) *protocol.BackupResult {
	for i := range rs {
		if slices.Contains(states, rs[i].State) {
			return &rs[i]
		}
	}
	return nil
}

// backupHealth is how a database's backups are, as alerts and the UI say.
type backupHealth struct {
	// last is when the last good backup ended, or zero.
	last time.Time
	late bool
	// problem is why the CronJob is not as it should be, failed why the
	// last backup failed, undone why the last restore did, and untried why
	// the next one does not even start.
	problem, failed, undone, untried string
}

func (s *Server) backupHealth(d settings.Database, now time.Time) (h backupHealth, st protocol.BackupState, known bool) {
	s.backups.mu.Lock()
	defer s.backups.mu.Unlock()
	l := s.backups.get(d.Cluster)
	st, known = l.states[d.ID]
	h.last, h.problem = l.last[d.ID], st.Error
	why := func(r *protocol.BackupResult) string {
		if r == nil || r.State != "failed" {
			return ""
		}
		if r.Detail == "" {
			return "the job failed"
		}
		return r.Detail
	}
	h.failed, h.undone = why(newest(st.Runs, "done", "failed")), why(newest(st.Drills, "done", "failed"))
	if u, ok := l.untried[d.ID]; ok && d.Backup.Enabled && d.Backup.DrillDays > 0 && now.Sub(u.since) >= backupBlind {
		h.untried = "a restore cannot be tried since " + u.since.UTC().Format("2006-01-02 15:04") + " UTC: " + u.why
	}
	if d.Backup.Enabled && known {
		since := d.Backup.Since
		if h.last.After(since) {
			since = h.last
		}
		h.late = now.Sub(since) > backupLate
	}
	return h, st, known
}

// databaseAlerts raises alerts for a cluster's backups: one that failed,
// one that is late, a restore that did not work, and that they can no
// longer be looked at. Of a database whose backups the agent has not told
// of yet, the alerts stay as they are.
func (s *Server) databaseAlerts(cluster string) {
	if s.cfg.Alerts == nil {
		return
	}
	now := s.now()
	s.backups.mu.Lock()
	unseen := ""
	if l := s.backups.get(cluster); l.isBlind(now) {
		unseen = "the backups cannot be looked at since " + l.blind.UTC().Format("2006-01-02 15:04") + " UTC: " + l.why
	}
	s.backups.mu.Unlock()
	var alerts []alert.Alert
	var unknown []string
	for _, d := range s.cfg.Databases.List(cluster) {
		if !d.Backup.Enabled {
			continue
		}
		h, _, known := s.backupHealth(d, now)
		add := func(kind, severity, detail string) {
			if len(detail) > 500 {
				detail = strings.ToValidUTF8(detail[:500], "") + " …"
			}
			alerts = append(alerts, alert.Alert{Kind: kind, Severity: severity, Namespace: d.Namespace, Object: dbtarget.Object(d), Detail: detail})
		}
		if !known {
			unknown = append(unknown, dbtarget.Object(d))
			if unseen != "" {
				add(alert.BackupLate, "warning", unseen)
			}
			continue
		}
		switch {
		case h.problem != "":
			add(alert.BackupFailed, "warning", h.problem)
		case h.failed != "":
			add(alert.BackupFailed, "warning", h.failed)
		}
		if h.late {
			detail := "no backup was ever made"
			if !h.last.IsZero() {
				// The time, not how long ago: the detail stays as it is
				// from one look to the next.
				detail = "the last backup is of " + h.last.UTC().Format("2006-01-02 15:04") + " UTC"
			}
			if unseen != "" {
				detail += " as far as is known; " + unseen
			}
			add(alert.BackupLate, "critical", detail)
		} else if unseen != "" {
			add(alert.BackupLate, "warning", unseen)
		}
		switch {
		case h.undone != "":
			add(alert.RestoreFailed, "critical", h.undone)
		case h.untried != "":
			add(alert.RestoreFailed, "warning", h.untried)
		}
	}
	s.cfg.Alerts.ObserveDatabases(cluster, alerts, unknown, now)
}

// startDrill has the latest backup of one database restored to try it,
// when it is time to: one a cluster at a time, as it takes a node's disk
// and memory.
func (s *Server) startDrill(cluster string, now time.Time) {
	for _, d := range s.cfg.Databases.List(cluster) {
		if !s.drillDue(d, now) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), databaseWithin)
		_, err := s.askBackup(ctx, d, protocol.BackupDrill)
		cancel()
		s.noteUntried(d, err, now)
		if err != nil {
			s.log.Warn("trying a restore", "cluster", cluster, "database", d.Name, "error", err)
			continue
		}
		s.log.Info("trying a restore", "cluster", cluster, "database", d.Name)
		s.lookSoon(cluster)
		return
	}
}

// noteUntried takes note of whether a restore that is due could be
// started: when that lasts, it is an alert, as no one would hear otherwise
// that the backups are not tried any more.
func (s *Server) noteUntried(d settings.Database, err error, now time.Time) {
	s.backups.mu.Lock()
	defer s.backups.mu.Unlock()
	l := s.backups.get(d.Cluster)
	if err == nil {
		delete(l.untried, d.ID)
		return
	}
	u, ok := l.untried[d.ID]
	if !ok {
		u.since = now
	}
	u.why = err.Error()
	if l.untried == nil {
		l.untried = map[string]untried{}
	}
	l.untried[d.ID] = u
}

func (s *Server) drillDue(d settings.Database, now time.Time) bool {
	if !d.Backup.Enabled || d.Backup.DrillDays <= 0 {
		return false
	}
	s.backups.mu.Lock()
	defer s.backups.mu.Unlock()
	l := s.backups.get(d.Cluster)
	if l.busy() {
		return false
	}
	st := l.states[d.ID]
	if st.Error != "" || newest(st.Runs, "done") == nil {
		return false
	}
	if len(st.Drills) == 0 {
		return true
	}
	wait := time.Duration(d.Backup.DrillDays) * 24 * time.Hour
	if st.Drills[0].State == "failed" {
		wait = min(wait, drillAgain)
	}
	return !now.Before(st.Drills[0].Started.Add(wait))
}

// ---------------------------------------------------------------- views

type databaseView struct {
	settings.Database
	Address string `json:"address"`
	// LastBackup is the last good one, LastRun the last one of all, and
	// LastDrill the last restore that was tried.
	LastBackup *protocol.BackupResult `json:"lastBackup,omitempty"`
	LastRun    *protocol.BackupResult `json:"lastRun,omitempty"`
	LastDrill  *protocol.BackupResult `json:"lastDrill,omitempty"`
	// Late says the last good backup is too old, Problem why the CronJob
	// could not be made, and Untried why a restore that is due does not
	// start.
	Late    bool   `json:"late,omitempty"`
	Problem string `json:"problem,omitempty"`
	Untried string `json:"untried,omitempty"`
	// Known says the agent told of its backups since the server started.
	Known  bool                    `json:"known"`
	Runs   []protocol.BackupResult `json:"runs,omitempty"`
	Drills []protocol.BackupResult `json:"drills,omitempty"`
	// Replication is how its replicas are, when they are watched and were
	// looked at.
	Replication *replicaView `json:"replication,omitempty"`
}

func (s *Server) databaseView(d settings.Database, history bool) databaseView {
	h, st, known := s.backupHealth(d, s.now())
	v := databaseView{Database: d, Address: dbtarget.Address(d), Late: h.late, Problem: h.problem, Untried: h.untried, Known: known,
		LastBackup: newest(st.Runs, "done"), LastDrill: newest(st.Drills, "done", "failed", "running"), Replication: s.replicaView(d)}
	if len(st.Runs) > 0 {
		v.LastRun = &st.Runs[0]
	}
	if history {
		v.Runs, v.Drills = st.Runs, st.Drills
	}
	return v
}

type databaseCluster struct {
	Name   string `json:"name"`
	Online bool   `json:"online"`
	// Capable says the agent looks at databases, Console that it runs
	// statements, Backups that it makes backups, and Write that it ends
	// sessions.
	Capable bool `json:"capable"`
	Console bool `json:"console"`
	Backups bool `json:"backups"`
	Write   bool `json:"write"`
	// Looked is when the backups were last looked at, and Error why the
	// last look failed.
	Looked  *time.Time              `json:"looked,omitempty"`
	Error   string                  `json:"error,omitempty"`
	Orphans []protocol.BackupOrphan `json:"orphans,omitempty"`
}

type databasesView struct {
	Clusters  []databaseCluster `json:"clusters"`
	Databases []databaseView    `json:"databases"`
	// Found are the PostgreSQL servers that run in the clusters, added or not.
	Found []foundDatabase `json:"found"`
	Where string          `json:"where"`
}

func (s *Server) databaseList(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	v := databasesView{Clusters: []databaseCluster{}, Databases: []databaseView{}, Found: []foundDatabase{}, Where: s.cfg.Databases.Where()}
	outer := s.outerBackups(r.Context())
	for _, ci := range s.st.Clusters() {
		if u.RoleIn(ci.Name, "") < auth.Admin {
			continue
		}
		c := databaseCluster{Name: ci.Name, Online: s.status(ci) == statusOnline, Capable: capable(ci, protocol.CapabilityDatabases),
			Console: capable(ci, protocol.CapabilityConsole), Backups: capable(ci, protocol.CapabilityBackups), Write: capable(ci, protocol.CapabilityWrite)}
		s.backups.mu.Lock()
		l := s.backups.get(ci.Name)
		c.Error, c.Orphans = l.err, l.orphans
		if !l.at.IsZero() {
			at := l.at.UTC()
			c.Looked = &at
		}
		s.backups.mu.Unlock()
		v.Clusters = append(v.Clusters, c)
		added := s.cfg.Databases.List(ci.Name)
		for _, d := range added {
			v.Databases = append(v.Databases, s.databaseView(d, false))
		}
		v.Found = append(v.Found, foundDatabases(ci, added, outer[ci.Name])...)
	}
	writeJSON(w, http.StatusOK, v)
}

// theDatabase finds the database of a request, by its ID or its name.
func (s *Server) theDatabase(w http.ResponseWriter, r *http.Request) (settings.Database, bool) {
	cluster, id := r.PathValue("cluster"), r.PathValue("id")
	for _, d := range s.cfg.Databases.List(cluster) {
		if d.ID == id || d.Name == id {
			return d, true
		}
	}
	writeError(w, http.StatusNotFound, dbtarget.ErrNotFound.Error())
	return settings.Database{}, false
}

func (s *Server) databaseOne(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.theDatabase(w, r); ok {
		writeJSON(w, http.StatusOK, s.databaseView(d, true))
	}
}

// ---------------------------------------------------------------- changes

const databaseFields = `{"name", "namespace", "service", "port", "database", "user", "secret", "passwordKey", "tls", "console", "replicas", "lagSeconds", ` +
	`"backup": {"enabled", "hour", "minute", "timeZone", "keepDays", "maxGB", "drillDays", "endpoint", "region", "bucket", "prefix", "pathStyle", "secret"}}`

func databaseError(w http.ResponseWriter, err error) bool {
	var invalid *settings.InvalidError
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, dbtarget.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "the databases could not be saved: "+err.Error())
	}
	return true
}

// databaseDetail says what a database is, for the audit log.
func databaseDetail(d settings.Database) string {
	out := dbtarget.Address(d) + ", Secret " + d.Secret
	if b := d.Backup; b.Enabled {
		out += fmt.Sprintf(", backed up at %02d:%02d %s to %s, kept %d days", b.Hour, b.Minute, b.TimeZone, b.Bucket, b.KeepDays)
	}
	if d.Console {
		out += ", with the console"
	}
	return out
}

func (s *Server) addDatabase(w http.ResponseWriter, r *http.Request) {
	var d settings.Database
	if !readJSON(w, r, &d, databaseFields) {
		return
	}
	d.Cluster = r.PathValue("cluster")
	if _, ok := s.st.Cluster(d.Cluster); !ok {
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := s.cfg.Databases.Add(ctx, d, userOf(r).Name)
	if !errors.As(err, new(*settings.InvalidError)) {
		s.noteSecurity(r, "add-database", saved.Name, databaseDetail(saved), err)
	}
	if !databaseError(w, err) {
		s.lookSoon(d.Cluster)
		writeJSON(w, http.StatusCreated, s.databaseView(saved, false))
	}
}

func (s *Server) changeDatabase(w http.ResponseWriter, r *http.Request) {
	var d settings.Database
	if !readJSON(w, r, &d, databaseFields) {
		return
	}
	was, ok := s.theDatabase(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := s.cfg.Databases.Change(ctx, was.Cluster, was.ID, d, userOf(r).Name)
	if err == nil || !errors.As(err, new(*settings.InvalidError)) && !errors.Is(err, dbtarget.ErrNotFound) {
		s.noteSecurity(r, "change-database", saved.Name, databaseDetail(saved), err)
	}
	if databaseError(w, err) {
		return
	}
	s.lookSoon(was.Cluster)
	s.databaseAlerts(was.Cluster)
	writeJSON(w, http.StatusOK, s.databaseView(saved, false))
}

// removeDatabase forgets a database, and has its CronJob deleted first: if
// that fails, nothing is removed. While the agent is away the CronJob
// stays, and is told of as left over once the agent is back. The backups
// themselves stay in the bucket.
func (s *Server) removeDatabase(w http.ResponseWriter, r *http.Request) {
	d, ok := s.theDatabase(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), databaseWithin+5*time.Second)
	defer cancel()
	msg := "removed the database " + d.Name
	if ci, _ := s.st.Cluster(d.Cluster); d.Backup.Bucket != "" {
		online := s.status(ci) == statusOnline
		if online && ci.Snapshot == nil {
			writeError(w, http.StatusServiceUnavailable, errNotReported.Error())
			return
		}
		if online && capable(ci, protocol.CapabilityBackups) {
			if _, err := s.askWithin(ctx, d.Cluster, protocol.Command{Type: protocol.CommandBackup,
				Backup: &protocol.BackupRequest{Op: protocol.BackupRemove, ID: d.ID}}, databaseWithin); err != nil {
				s.noteSecurity(r, "remove-database", d.Name, databaseDetail(d), err)
				writeError(w, http.StatusBadGateway, "nothing was removed, as its CronJob could not be deleted: "+err.Error())
				return
			}
		} else {
			msg += "; its CronJob, if it has one, is still in the cluster, as the agent could not be asked to delete it"
		}
	}
	gone, err := s.cfg.Databases.Remove(ctx, d.Cluster, d.ID)
	if !errors.Is(err, dbtarget.ErrNotFound) {
		s.noteSecurity(r, "remove-database", d.Name, databaseDetail(d), err)
	}
	if databaseError(w, err) {
		return
	}
	s.backups.mu.Lock()
	l := s.backups.get(d.Cluster)
	delete(l.states, gone.ID)
	delete(l.last, gone.ID)
	l.soon = true
	s.backups.now()
	s.backups.mu.Unlock()
	s.databaseAlerts(d.Cluster)
	writeJSON(w, http.StatusOK, map[string]string{"message": msg})
}

// removeOrphan deletes the CronJob of a database that the server does not
// have.
func (s *Server) removeOrphan(w http.ResponseWriter, r *http.Request) {
	cluster, id := r.PathValue("cluster"), r.PathValue("id")
	if _, ok := s.cfg.Databases.Get(cluster, id); ok {
		writeError(w, http.StatusConflict, "that CronJob is of a database that is still here: remove the database")
		return
	}
	s.backups.mu.Lock()
	l := s.backups.get(cluster)
	i := slices.IndexFunc(l.orphans, func(o protocol.BackupOrphan) bool { return o.ID == id })
	var o protocol.BackupOrphan
	if i >= 0 {
		o = l.orphans[i]
	}
	s.backups.mu.Unlock()
	if i < 0 {
		writeError(w, http.StatusNotFound, "no such CronJob is left over")
		return
	}
	_, err := s.askWithin(r.Context(), cluster, protocol.Command{Type: protocol.CommandBackup,
		Backup: &protocol.BackupRequest{Op: protocol.BackupRemove, ID: id}}, databaseWithin)
	s.noteSecurity(r, "remove-backup-cronjob", o.Namespace+"/"+o.CronJob, "", err)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.backups.mu.Lock()
	l.orphans = slices.DeleteFunc(slices.Clone(l.orphans), func(o protocol.BackupOrphan) bool { return o.ID == id })
	l.soon = true
	s.backups.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"message": "deleted the CronJob " + o.Namespace + "/" + o.CronJob})
}

// ---------------------------------------------------------------- asking the agent

// can answers for what a cluster's agent is not set up to do.
func (s *Server) can(w http.ResponseWriter, cluster, what string, otherwise error) bool {
	ci, ok := s.st.Cluster(cluster)
	switch {
	case !ok:
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
	case s.status(ci) != statusOnline:
		writeError(w, http.StatusServiceUnavailable, errAgentOffline.Error())
	case ci.Snapshot == nil:
		writeError(w, http.StatusServiceUnavailable, errNotReported.Error())
	case !capable(ci, what):
		writeError(w, http.StatusConflict, otherwise.Error())
	default:
		return true
	}
	return false
}

func (s *Server) askDatabase(ctx context.Context, d settings.Database, req protocol.DatabaseRequest) (protocol.Result, error) {
	req.DatabaseTarget = dbtarget.Target(d)
	return s.askWithin(ctx, d.Cluster, protocol.Command{Type: protocol.CommandDatabase, Database: &req}, databaseWithin)
}

func (s *Server) askBackup(ctx context.Context, d settings.Database, op string) (protocol.Result, error) {
	p := dbtarget.Plan(d)
	p.Paused = !d.Backup.Enabled
	return s.askWithin(ctx, d.Cluster, protocol.Command{Type: protocol.CommandBackup,
		Backup: &protocol.BackupRequest{Op: op, Plans: []protocol.BackupPlan{p}}}, databaseWithin)
}

// databaseOverview asks how a server is doing. With ?mask=true the
// statements that sessions run come without the values in them, which may
// be people's.
func (s *Server) databaseOverview(w http.ResponseWriter, r *http.Request) {
	d, ok := s.theDatabase(w, r)
	if !ok || !s.can(w, d.Cluster, protocol.CapabilityDatabases, errNoDatabases) {
		return
	}
	res, err := s.askDatabase(r.Context(), d, protocol.DatabaseRequest{Op: protocol.DatabaseOverviewOp})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	var v protocol.DatabaseOverview
	if err := json.Unmarshal([]byte(res.Output), &v); err != nil {
		writeError(w, http.StatusBadGateway, "the agent's answer cannot be read: "+err.Error())
		return
	}
	if ci, ok := s.st.Cluster(d.Cluster); ok {
		v.Pod = podAt(ci.Snapshot, d.Namespace, v.Address)
		for i := range v.Replicas {
			v.Replicas[i].Pod = podAt(ci.Snapshot, d.Namespace, v.Replicas[i].Client)
		}
	}
	if r.URL.Query().Get("mask") != "true" {
		writeJSON(w, http.StatusOK, v)
		return
	}
	for i := range v.Sessions {
		v.Sessions[i].Query = pg.MaskSQL(v.Sessions[i].Query)
	}
	for i := range v.Statements {
		v.Statements[i].Query = pg.MaskSQL(v.Statements[i].Query)
	}
	writeJSON(w, http.StatusOK, v)
}

// databaseSession ends the statement a session runs, or the session.
func (s *Server) databaseSession(w http.ResponseWriter, r *http.Request) {
	op := r.PathValue("op")
	if op != protocol.DatabaseCancel && op != protocol.DatabaseTerminate {
		writeError(w, http.StatusNotFound, "no such route")
		return
	}
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil || pid < 1 {
		writeError(w, http.StatusBadRequest, "the session is named by its PID")
		return
	}
	var body struct {
		Started string `json:"started"`
	}
	if !readJSON(w, r, &body, `{"started": "..."}`) {
		return
	}
	d, ok := s.theDatabase(w, r)
	if !ok || !s.can(w, d.Cluster, protocol.CapabilityDatabases, errNoDatabases) || !s.can(w, d.Cluster, protocol.CapabilityWrite, errNoDatabaseWrite) {
		return
	}
	res, err := s.askDatabase(r.Context(), d, protocol.DatabaseRequest{Op: op, PID: pid, Started: body.Started})
	detail := res.Output
	if err != nil {
		detail = fmt.Sprintf("session %d", pid)
	}
	s.noteSecurity(r, op+"-session", d.Name, detail, err)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": res.Output})
}

// databaseQuery runs a statement that reads, where the database's settings
// and its agent let the console.
func (s *Server) databaseQuery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SQL string `json:"sql"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || strings.TrimSpace(body.SQL) == "" {
		writeError(w, http.StatusBadRequest, `body must be {"sql": "..."}`)
		return
	}
	d, ok := s.theDatabase(w, r)
	if !ok {
		return
	}
	if !d.Console {
		writeError(w, http.StatusConflict, errConsoleOff.Error())
		return
	}
	if !s.can(w, d.Cluster, protocol.CapabilityConsole, errNoConsole) {
		return
	}
	res, err := s.askDatabase(r.Context(), d, protocol.DatabaseRequest{Op: protocol.DatabaseQuery, SQL: body.SQL})
	// The audit log is the operators' to read, who may not see what is in
	// the database: it gets neither the statement's values nor what the
	// server says is wrong with them.
	said := strings.TrimSpace(pg.MaskSQL(body.SQL))
	if len(said) > maxAuditSQL {
		said = strings.ToValidUTF8(said[:maxAuditSQL], "") + " …"
	}
	var failed error
	if err != nil {
		failed = errors.New("the statement failed")
	}
	s.noteSecurity(r, "database-query", d.Name, said, failed)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, r, res.Output)
}

func (s *Server) databaseBackup(w http.ResponseWriter, r *http.Request) {
	s.backupNow(w, r, protocol.BackupRun, "backup-database")
}

func (s *Server) databaseDrill(w http.ResponseWriter, r *http.Request) {
	s.backupNow(w, r, protocol.BackupDrill, "try-restore")
}

func (s *Server) backupNow(w http.ResponseWriter, r *http.Request, op, action string) {
	d, ok := s.theDatabase(w, r)
	if !ok {
		return
	}
	if d.Backup.Bucket == "" {
		writeError(w, http.StatusConflict, errNoPlan.Error())
		return
	}
	if !s.can(w, d.Cluster, protocol.CapabilityBackups, errNoBackups) {
		return
	}
	res, err := s.askBackup(r.Context(), d, op)
	s.noteSecurity(r, action, d.Name, dbtarget.Address(d), err)
	s.lookSoon(d.Cluster)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"message": res.Output})
}
