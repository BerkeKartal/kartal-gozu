package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/appscan"
	"github.com/BerkeKartal/kartal-gozu/internal/apptarget"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// routeAppScan adds app scans, which the agents run (package appscan): of
// the web apps admins name, from the outside, as anyone and as the users
// whose tokens they give. What they find tells where an app is weak, and
// the apps' tokens are kept, so all of it is for the admins of the whole
// cluster.
func (s *Server) routeAppScan(mux *http.ServeMux) {
	const c = "/api/v1/clusters/{cluster}/appscan"
	mux.HandleFunc("GET "+c, s.inCluster(auth.Admin, wholeCluster, s.appScanView))
	mux.HandleFunc("POST "+c+"/targets", s.inCluster(auth.Admin, wholeCluster, s.addAppTarget))
	mux.HandleFunc("GET "+c+"/targets/{id}", s.inCluster(auth.Admin, wholeCluster, s.appTargetView))
	mux.HandleFunc("PUT "+c+"/targets/{id}", s.inCluster(auth.Admin, wholeCluster, s.changeAppTarget))
	mux.HandleFunc("DELETE "+c+"/targets/{id}", s.inCluster(auth.Admin, wholeCluster, s.removeAppTarget))
	mux.HandleFunc("POST "+c+"/targets/{id}/scan", s.inCluster(auth.Admin, wholeCluster, s.appScanStart))
}

const (
	// appScanTimeout is how long the server waits for an app scan's
	// report: the agent ends one by 12 minutes.
	appScanTimeout = 15 * time.Minute
	// maxAppFindings bounds the findings the list of apps shows of each.
	maxAppFindings = 2000
)

var (
	errNoAppScans    = errors.New(`the agent of this cluster does not scan apps: set KARTAL_APP_SCAN to "true" in its deployment`)
	errAppRunning    = errors.New("an app of this cluster is being scanned already; one at a time")
	errNoAppTargets  = errors.New("app scans are not available on this server")
	errAppTargetGone = errors.New("no such app")
	errAppMoved      = errors.New("the app's address changed while it was scanned: scan it again")
)

// appScans holds the latest scan of each app, in memory: a restart
// forgets them, and the schedule scans again.
type appScans struct {
	mu sync.Mutex
	of map[string]*appScanState // by the app's ID
	// running is the app each cluster's agent scans now.
	running map[string]string
	// alerted is when each cluster's alerts were raised last.
	alerted map[string]time.Time
}

type appScanState struct {
	running   bool
	started   time.Time
	by        string
	scheduled bool
	err       string
	report    *protocol.AppScanReport
	finished  time.Time
	reportBy  string
	// reportScheduled says the schedule asked for the report.
	reportScheduled bool
}

func appScanCapable(ci store.ClusterInfo) (capable, known bool) {
	if ci.Snapshot == nil {
		return false, false
	}
	return slices.Contains(ci.Snapshot.Capabilities, protocol.CapabilityAppScan), true
}

// startAppScan starts a scan of an app in the background, asked by a user,
// or by the schedule when by is empty.
func (s *Server) startAppScan(t settings.AppTarget, by string) error {
	ci, ok := s.st.Cluster(t.Cluster)
	if !ok {
		return store.ErrUnknownCluster
	}
	if capable, _ := appScanCapable(ci); !capable {
		return errNoAppScans
	}
	if s.status(ci) != statusOnline {
		return errAgentOffline
	}
	s.apps.mu.Lock()
	if s.apps.running[t.Cluster] != "" {
		s.apps.mu.Unlock()
		return errAppRunning
	}
	st := s.apps.of[t.ID]
	if st == nil {
		st = &appScanState{}
		s.apps.of[t.ID] = st
	}
	s.apps.running[t.Cluster] = t.ID
	st.running, st.started, st.by, st.scheduled = true, s.now(), by, by == ""
	s.apps.mu.Unlock()
	go func() {
		if err := guard.Do(s.log, "an app scan", func() { s.runAppScan(t, by) }); err != nil {
			s.apps.mu.Lock()
			defer s.apps.mu.Unlock()
			st.running, st.err = false, err.Error()
			if s.apps.running[t.Cluster] == t.ID {
				delete(s.apps.running, t.Cluster)
			}
		}
	}()
	return nil
}

// runAppScan asks the agent to scan an app and keeps what it reports.
func (s *Server) runAppScan(t settings.AppTarget, by string) {
	ctx, cancel := context.WithTimeout(context.Background(), appScanTimeout)
	defer cancel()
	req := apptarget.Request(t)
	res, err := s.askWithin(ctx, t.Cluster, protocol.Command{Type: protocol.CommandAppScan, AppScan: &req}, appScanTimeout)
	var rep protocol.AppScanReport
	if err == nil {
		if err = json.Unmarshal([]byte(res.Output), &rep); err != nil {
			err = fmt.Errorf("the agent's report cannot be read: %w", err)
		}
	}
	// The app may have been removed, or moved, meanwhile: the report would
	// tell of what is no longer there.
	still, moved := true, false
	var cur settings.AppTarget
	if m := s.cfg.AppTargets; m != nil {
		cur, still = m.Get(t.Cluster, t.ID)
		moved = still && apptarget.Address(cur) != apptarget.Address(t)
	}
	s.apps.mu.Lock()
	st := s.apps.of[t.ID]
	switch {
	case !still:
		delete(s.apps.of, t.ID)
	case moved:
		// Nor does an earlier scan, of where it was before.
		st.err, st.report, st.finished = errAppMoved.Error(), nil, time.Time{}
	case err != nil:
		st.err = err.Error()
	default:
		st.err, st.report, st.finished, st.reportBy, st.reportScheduled = "", &rep, s.now(), by, by == ""
	}
	s.apps.mu.Unlock()
	if !still || moved {
		s.log.Info("app scan dropped: the app was removed or moved meanwhile", "cluster", t.Cluster, "app", t.Name, "by", by)
		if moved {
			s.endAppAlert(cur)
		}
	} else if err != nil {
		s.log.Warn("app scan failed", "cluster", t.Cluster, "app", t.Name, "by", by, "error", err)
	} else {
		s.log.Info("app scan", "cluster", t.Cluster, "app", t.Name, "by", by, "findings", len(rep.Findings), "requests", rep.Requests, "millis", rep.Millis)
		s.appAlerts(t.Cluster)
	}
	s.apps.mu.Lock()
	st.running = false
	if s.apps.running[t.Cluster] == t.ID {
		delete(s.apps.running, t.Cluster)
	}
	s.apps.mu.Unlock()
}

// appAsSecurity is an app's finding as suppressions see it: in the app's
// namespace (none for an address), at App/name/path, under its key.
// What is of all of the app is at App/name/, so that App/name/* covers
// everything of it.
func appAsSecurity(t settings.AppTarget, f protocol.AppFinding) protocol.SecurityFinding {
	p, _, _ := strings.Cut(f.Path, "?")
	if p == "" {
		p = "/"
	}
	return protocol.SecurityFinding{Check: f.Check, Severity: f.Severity, Namespace: t.Namespace, Object: apptarget.Object(t, p), Key: f.Key}
}

// appAlerts raises an alert for each app of a cluster whose latest scan
// found what is severe enough (SecurityAlert, high by default) and not
// accepted; the alerts of apps no longer scanned end.
func (s *Server) appAlerts(cluster string) {
	if s.cfg.Alerts == nil || s.cfg.AppTargets == nil {
		return
	}
	least := s.alertRank()
	now := s.now()
	targets := s.cfg.AppTargets.List(cluster)
	s.apps.mu.Lock()
	s.apps.alerted[cluster] = now
	s.apps.mu.Unlock()
	for _, t := range targets {
		s.apps.mu.Lock()
		var rep *protocol.AppScanReport
		if st := s.apps.of[t.ID]; st != nil {
			rep = st.report
		}
		s.apps.mu.Unlock()
		if rep == nil {
			continue
		}
		var what []string
		for _, f := range rep.Findings {
			if least == 0 || secrets.Rank(f.Severity) < least || s.suppressedBy(cluster, appAsSecurity(t, f), now) != "" {
				continue
			}
			w := appscan.Titles[f.Check]
			if f.Check == "app-secret" || f.Check == "app-personal-data" {
				w += ": " + f.Title
			}
			// Without the query: alerts go to chats and mails, and an
			// address's query may hold a key.
			if p, _, _ := strings.Cut(f.Path, "?"); p != "" {
				w += " (" + p + ")"
			}
			if !slices.Contains(what, w) && len(what) < 10 {
				what = append(what, w)
			}
		}
		var alerts []alert.Alert
		if len(what) > 0 {
			alerts = []alert.Alert{{Severity: "warning", Namespace: t.Namespace, Object: apptarget.Object(t, ""), Detail: strings.Join(what, "; ")}}
		}
		s.cfg.Alerts.ObserveApp(cluster, apptarget.Object(t, ""), alerts, now)
	}
	// The alerts of apps removed or renamed end.
	kept := make([]string, len(targets))
	for i, t := range targets {
		kept[i] = apptarget.Object(t, "")
	}
	s.cfg.Alerts.KeepApps(cluster, kept, now)
}

// scheduleApps starts the scans of apps that are due, one per call: each
// app every EveryHours, and securityRetry after one failed. What waited the
// longest goes first: a cluster's scans may take longer than there is time
// for, and the last ones would never have a turn.
func (s *Server) scheduleApps(now time.Time) {
	if s.cfg.AppTargets == nil {
		return
	}
	for _, ci := range s.st.Clusters() {
		capable, known := appScanCapable(ci)
		if s.cfg.Alerts != nil && known && !capable &&
			s.cfg.Alerts.ActiveCount(ci.Name, func(a alert.Alert) bool { return a.Kind == alert.AppFinding }) > 0 {
			s.cfg.Alerts.KeepApps(ci.Name, nil, now)
		}
		if capable && s.cfg.Suppressions != nil {
			s.apps.mu.Lock()
			since := s.apps.alerted[ci.Name]
			s.apps.mu.Unlock()
			if !since.IsZero() && s.cfg.Suppressions.LapsedBetween(ci.Name, since, now) {
				s.appAlerts(ci.Name)
			}
		}
	}
	targets := s.cfg.AppTargets.List("")
	s.apps.mu.Lock()
	last := map[string]time.Time{}
	for id, st := range s.apps.of {
		last[id] = st.started
	}
	s.apps.mu.Unlock()
	slices.SortStableFunc(targets, func(a, b settings.AppTarget) int { return last[a.ID].Compare(last[b.ID]) })
	for _, t := range targets {
		if t.EveryHours <= 0 {
			continue
		}
		ci, ok := s.st.Cluster(t.Cluster)
		if !ok {
			continue
		}
		if capable, _ := appScanCapable(ci); !capable || s.status(ci) != statusOnline {
			continue
		}
		every := time.Duration(t.EveryHours) * time.Hour
		s.apps.mu.Lock()
		st := s.apps.of[t.ID]
		due := st == nil
		if st != nil && !st.running {
			wait := every
			if st.err != "" {
				wait = min(every, securityRetry)
			}
			due = !now.Before(st.started.Add(wait))
		}
		busy := s.apps.running[t.Cluster] != ""
		s.apps.mu.Unlock()
		if due && !busy && s.startAppScan(t, "") == nil {
			return
		}
	}
}

// appFinding is a finding as the UI shows it, with the suppression that
// accepts it.
type appFinding struct {
	protocol.AppFinding
	// Object is how suppressions name where it is (App/name/path).
	Object     string `json:"object"`
	Suppressed string `json:"suppressed,omitempty"`
}

type appTargetState struct {
	apptarget.View
	Address   string     `json:"address"`
	Running   bool       `json:"running"`
	Started   *time.Time `json:"started,omitempty"`
	StartedBy string     `json:"startedBy,omitempty"`
	Scheduled bool       `json:"scheduled,omitempty"`
	Error     string     `json:"error,omitempty"`
	// Scanned is when the report was made; ScannedBy asked for it, or the
	// schedule did (ScannedScheduled).
	Scanned          *time.Time `json:"scanned,omitempty"`
	ScannedBy        string     `json:"scannedBy,omitempty"`
	ScannedScheduled bool       `json:"scannedScheduled,omitempty"`
	// Counts are the findings not accepted, by severity.
	Counts    map[string]int `json:"counts"`
	Requests  int            `json:"requests,omitempty"`
	Pages     int            `json:"pages,omitempty"`
	Millis    int64          `json:"millis,omitempty"`
	Skipped   []string       `json:"skipped,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	Findings  []appFinding   `json:"findings,omitempty"`
	Omitted   int            `json:"omitted,omitempty"`
}

type appScanView struct {
	Cluster string `json:"cluster"`
	// Capable says the cluster's agent scans apps (KARTAL_APP_SCAN).
	Capable bool `json:"capable"`
	// Running is the ID of the app being scanned, if one is.
	Running string           `json:"running,omitempty"`
	Targets []appTargetState `json:"targets"`
	// Suppressions are the cluster's in force of app checks; Where says
	// where the apps and they are kept (empty: in memory).
	Suppressions []settings.Suppression `json:"suppressions"`
	Where        string                 `json:"where"`
}

// targetState is what the UI shows of an app; with findings, they too.
func (s *Server) targetState(t settings.AppTarget, findings bool) appTargetState {
	v := appTargetState{View: apptarget.ViewOf(t), Address: apptarget.Address(t), Counts: map[string]int{}}
	s.apps.mu.Lock()
	st := s.apps.of[t.ID]
	var rep *protocol.AppScanReport
	if st != nil {
		v.Running, v.StartedBy, v.Scheduled, v.Error = st.running, st.by, st.scheduled, st.err
		at := st.started.UTC()
		v.Started = &at
		if rep = st.report; rep != nil {
			f := st.finished.UTC()
			v.Scanned, v.ScannedBy, v.ScannedScheduled = &f, st.reportBy, st.reportScheduled
		}
	}
	s.apps.mu.Unlock()
	if rep == nil {
		return v
	}
	v.Requests, v.Pages, v.Millis, v.Skipped, v.Truncated = rep.Requests, rep.Pages, rep.Millis, rep.Skipped, rep.Truncated
	now := s.now()
	for _, f := range rep.Findings {
		sf := appAsSecurity(t, f)
		x := appFinding{AppFinding: f, Object: sf.Object, Suppressed: s.suppressedBy(t.Cluster, sf, now)}
		if x.Suppressed == "" {
			v.Counts[f.Severity]++
		}
		if findings {
			v.Findings = append(v.Findings, x)
		}
	}
	return v
}

func (s *Server) appTargets(w http.ResponseWriter) *apptarget.Manager {
	if s.cfg.AppTargets == nil {
		writeError(w, http.StatusNotFound, errNoAppTargets.Error())
	}
	return s.cfg.AppTargets
}

// appScanView lists a cluster's apps, the state of their scans, and the
// findings when ?findings=true, narrowed as for security scans (?app= one
// app by name or ID, ?severity=, ?check=, ?accepted=false, ?limit= each).
func (s *Server) appScanView(w http.ResponseWriter, r *http.Request) {
	m := s.appTargets(w)
	if m == nil {
		return
	}
	cluster := r.PathValue("cluster")
	ci, ok := s.st.Cluster(cluster)
	if !ok {
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
		return
	}
	q := r.URL.Query()
	v := appScanView{Cluster: cluster, Targets: []appTargetState{}, Suppressions: []settings.Suppression{}, Where: m.Where()}
	v.Capable, _ = appScanCapable(ci)
	s.apps.mu.Lock()
	v.Running = s.apps.running[cluster]
	s.apps.mu.Unlock()
	if sm := s.cfg.Suppressions; sm != nil {
		for _, x := range sm.List(cluster) {
			if _, ok := appscan.Titles[x.Check]; ok {
				v.Suppressions = append(v.Suppressions, x)
			}
		}
	}
	app := q.Get("app")
	for _, t := range m.List(cluster) {
		if app != "" && app != t.Name && app != t.ID {
			continue
		}
		ts := s.targetState(t, q.Get("findings") == "true")
		if err := narrowAppFindings(&ts, q); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		v.Targets = append(v.Targets, ts)
	}
	writeJSON(w, http.StatusOK, v)
}

// narrowAppFindings keeps the findings a query asks for (narrowFindings).
func narrowAppFindings(v *appTargetState, q url.Values) error {
	least := 0
	if sev := q.Get("severity"); sev != "" {
		if least = secrets.Rank(sev); least == 0 {
			return fmt.Errorf("severity must be CRITICAL, HIGH, MEDIUM or LOW, not %q", sev)
		}
	}
	limit := maxAppFindings
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > maxFindingsLimit {
			return fmt.Errorf("limit must be a number from 1 to %d, not %q", maxFindingsLimit, l)
		}
		limit = n
	}
	check, noAccepted := q.Get("check"), q.Get("accepted") == "false"
	kept := v.Findings[:0:0]
	for _, f := range v.Findings {
		if secrets.Rank(f.Severity) < least || (check != "" && f.Check != check) || (noAccepted && f.Suppressed != "") {
			continue
		}
		kept = append(kept, f)
	}
	if len(kept) > limit {
		v.Omitted, kept = len(kept)-limit, kept[:limit]
	}
	v.Findings = kept
	return nil
}

func (s *Server) appTargetView(w http.ResponseWriter, r *http.Request) {
	m := s.appTargets(w)
	if m == nil {
		return
	}
	t, ok := m.Get(r.PathValue("cluster"), r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, errAppTargetGone.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.targetState(t, true))
}

const appTargetFields = `{"name", "kind", "url", "namespace", "object", "port", "https", "paths", "exclude", ` +
	`"identities": [{"name", "header", "value"}], "active", "maxRequests", "perSecond", "everyHours"}`

// appTargetError answers for a change that failed; it reports whether
// one did.
func appTargetError(w http.ResponseWriter, err error) bool {
	var invalid *settings.InvalidError
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, apptarget.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "the apps could not be saved: "+err.Error())
	}
	return true
}

// appDetail says what an app is, for the audit log: where it is, as whom
// it is scanned and whether actively; never the tokens.
func appDetail(t settings.AppTarget) string {
	d := apptarget.Address(t)
	if len(t.Identities) > 0 {
		names := make([]string, len(t.Identities))
		for i, id := range t.Identities {
			names[i] = id.Name
		}
		d += ", as " + strings.Join(names, ", ")
	}
	if t.Active {
		d += ", with the active checks"
	}
	return d
}

func (s *Server) addAppTarget(w http.ResponseWriter, r *http.Request) {
	m := s.appTargets(w)
	var t settings.AppTarget
	if m == nil || !readAppTarget(w, r, &t) {
		return
	}
	t.Cluster = r.PathValue("cluster")
	if _, ok := s.st.Cluster(t.Cluster); !ok {
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := m.Add(ctx, t, userOf(r).Name)
	if !errors.As(err, new(*settings.InvalidError)) {
		s.noteSecurity(r, "add-app", saved.Name, appDetail(saved), err)
	}
	if !appTargetError(w, err) {
		writeJSON(w, http.StatusCreated, s.targetState(saved, false))
	}
}

func (s *Server) changeAppTarget(w http.ResponseWriter, r *http.Request) {
	m := s.appTargets(w)
	var t settings.AppTarget
	if m == nil || !readAppTarget(w, r, &t) {
		return
	}
	cluster, id := r.PathValue("cluster"), r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, was, err := m.Change(ctx, cluster, id, t, userOf(r).Name)
	if err == nil || !errors.As(err, new(*settings.InvalidError)) && !errors.Is(err, apptarget.ErrNotFound) {
		s.noteSecurity(r, "change-app", saved.Name, appDetail(saved), err)
	}
	if appTargetError(w, err) {
		return
	}
	// What was accepted of it under its old name is of it still.
	if was.Name != saved.Name && s.cfg.Suppressions != nil {
		if _, err := s.cfg.Suppressions.Rename(ctx, cluster, apptarget.Object(was, ""), apptarget.Object(saved, ""), isAppCheck); err != nil {
			s.log.Warn("the acceptances of a renamed app could not be moved", "cluster", cluster, "from", was.Name, "to", saved.Name, "error", err)
		}
	}
	// A scan of where it was before tells nothing of where it is now.
	if !apptargetSamePlace(was, saved) {
		s.forgetAppScan(id)
		s.endAppAlert(saved)
	}
	s.appAlerts(cluster)
	writeJSON(w, http.StatusOK, s.targetState(saved, false))
}

// isAppCheck says a check is one of the app scan's.
func isAppCheck(check string) bool {
	_, ok := appscan.Titles[check]
	return ok
}

func apptargetSamePlace(a, b settings.AppTarget) bool {
	return apptarget.Address(a) == apptarget.Address(b)
}

// endAppAlert ends the alert of an app, raised by a scan of where it was
// before it moved: appAlerts leaves the apps it knows no scan of alone, so
// that the alerts restored after a restart stay until the next scan.
func (s *Server) endAppAlert(t settings.AppTarget) {
	if s.cfg.Alerts != nil {
		s.cfg.Alerts.ObserveApp(t.Cluster, apptarget.Object(t, ""), nil, s.now())
	}
}

// forgetAppScan drops the latest scan of an app, unless one runs.
func (s *Server) forgetAppScan(id string) {
	s.apps.mu.Lock()
	defer s.apps.mu.Unlock()
	if st := s.apps.of[id]; st != nil && !st.running {
		delete(s.apps.of, id)
	}
}

func (s *Server) removeAppTarget(w http.ResponseWriter, r *http.Request) {
	m := s.appTargets(w)
	if m == nil {
		return
	}
	cluster := r.PathValue("cluster")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	gone, err := m.Remove(ctx, cluster, r.PathValue("id"))
	if !errors.Is(err, apptarget.ErrNotFound) {
		s.noteSecurity(r, "remove-app", gone.Name, appDetail(gone), err)
	}
	if appTargetError(w, err) {
		return
	}
	s.forgetAppScan(gone.ID)
	s.appAlerts(cluster)
	writeJSON(w, http.StatusOK, map[string]string{"message": "removed the app " + gone.Name})
}

func (s *Server) appScanStart(w http.ResponseWriter, r *http.Request) {
	m := s.appTargets(w)
	if m == nil {
		return
	}
	t, ok := m.Get(r.PathValue("cluster"), r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, errAppTargetGone.Error())
		return
	}
	err := s.startAppScan(t, userOf(r).Name)
	switch {
	case errors.Is(err, store.ErrUnknownCluster):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errNoAppScans), errors.Is(err, errAppRunning):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errAgentOffline):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		s.noteSecurity(r, protocol.CommandAppScan, t.Name, appDetail(t), nil)
		writeJSON(w, http.StatusAccepted, s.targetState(t, false))
	}
}

// readAppTarget reads an app from a request's body: up to 256 KiB, as one
// at its largest holds about 120 (paths of 500 bytes to start at and to
// leave out, five users' tokens of 8 KiB).
func readAppTarget(w http.ResponseWriter, r *http.Request, t *settings.AppTarget) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(t); err != nil {
		writeError(w, http.StatusBadRequest, "body must be "+appTargetFields)
		return false
	}
	return true
}
