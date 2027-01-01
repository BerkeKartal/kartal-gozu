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
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/posture"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
	"github.com/BerkeKartal/kartal-gozu/internal/suppress"
)

// routeSecurity adds security scans, which the agents run (package
// posture): how a cluster's workloads are set up, the secrets they keep in
// the open, who may do what. What they find tells where a cluster is weak,
// so all of it is for the admins of the whole cluster.
func (s *Server) routeSecurity(mux *http.ServeMux) {
	const c = "/api/v1/clusters/{cluster}/security"
	mux.HandleFunc("GET "+c, s.inCluster(auth.Admin, wholeCluster, s.securityView))
	mux.HandleFunc("POST "+c+"/scan", s.inCluster(auth.Admin, wholeCluster, s.securityStart))
	mux.HandleFunc("POST "+c+"/suppressions", s.inCluster(auth.Admin, wholeCluster, s.addSuppression))
	mux.HandleFunc("DELETE "+c+"/suppressions/{id}", s.inCluster(auth.Admin, wholeCluster, s.removeSuppression))
}

const (
	// securityScanTimeout is how long the server waits for a scan's report:
	// a large cluster's take a while.
	securityScanTimeout = 15 * time.Minute
	// securityRetry is how soon the schedule tries a scan that failed again.
	securityRetry = time.Hour
)

var (
	errNoSecurityScans = errors.New(`the agent of this cluster does not run security scans: set KARTAL_SECURITY_SCAN to "true" in its deployment`)
	errSecurityRunning = errors.New("a security scan of this cluster is running already")
	errAgentOffline    = errors.New("the agent of this cluster is not connected")
)

// securityScans holds the latest security scan of each cluster, in
// memory: a restart forgets them, and the schedule scans again soon after.
type securityScans struct {
	mu sync.Mutex
	of map[string]*securityState
}

type securityState struct {
	running bool
	// started, by and scheduled are of the running scan, or the last one.
	started   time.Time
	by        string
	scheduled bool
	// err is why the last scan failed, if it did.
	err string
	// report is of the last scan that succeeded, finished then; reportBy
	// asked for it, or the schedule did.
	report          *protocol.SecurityReport
	finished        time.Time
	reportBy        string
	reportScheduled bool
}

// securityCapable tells whether a cluster's agent runs security scans, as
// its latest snapshot says; known is false before there is one.
func securityCapable(ci store.ClusterInfo) (capable, known bool) {
	if ci.Snapshot == nil {
		return false, false
	}
	return slices.Contains(ci.Snapshot.Capabilities, protocol.CapabilitySecurity), true
}

// startSecurityScan starts a scan of a cluster in the background, asked by
// a user, or by the schedule when by is empty.
func (s *Server) startSecurityScan(cluster, by string) error {
	ci, ok := s.st.Cluster(cluster)
	if !ok {
		return store.ErrUnknownCluster
	}
	if capable, _ := securityCapable(ci); !capable {
		return errNoSecurityScans
	}
	if s.status(ci) != statusOnline {
		return errAgentOffline
	}
	s.security.mu.Lock()
	st := s.security.of[cluster]
	if st == nil {
		st = &securityState{}
		s.security.of[cluster] = st
	}
	if st.running {
		s.security.mu.Unlock()
		return errSecurityRunning
	}
	st.running, st.started, st.by, st.scheduled = true, s.now(), by, by == ""
	s.security.mu.Unlock()
	go func() {
		if err := guard.Do(s.log, "a security scan", func() { s.runSecurityScan(cluster, by) }); err != nil {
			s.security.mu.Lock()
			defer s.security.mu.Unlock()
			st.running, st.err = false, err.Error()
		}
	}()
	return nil
}

// runSecurityScan asks the agent for a scan and keeps what it reports.
func (s *Server) runSecurityScan(cluster, by string) {
	ctx, cancel := context.WithTimeout(context.Background(), securityScanTimeout)
	defer cancel()
	res, err := s.askWithin(ctx, cluster, protocol.Command{Type: protocol.CommandSecurityScan}, securityScanTimeout)
	var rep protocol.SecurityReport
	if err == nil {
		if err = json.Unmarshal([]byte(res.Output), &rep); err != nil {
			err = fmt.Errorf("the agent's report cannot be read: %w", err)
		}
	}
	s.security.mu.Lock()
	st := s.security.of[cluster]
	if err != nil {
		st.err = err.Error()
	} else {
		st.err, st.report, st.finished, st.reportBy, st.reportScheduled = "", &rep, s.now(), by, by == ""
	}
	s.security.mu.Unlock()
	if err != nil {
		s.log.Warn("security scan failed", "cluster", cluster, "by", by, "error", err)
	} else {
		s.log.Info("security scan", "cluster", cluster, "by", by, "findings", len(rep.Findings), "millis", rep.Millis)
		s.securityAlerts(cluster)
	}
	// Done once its alerts are raised: whoever waits for the scan, a page
	// or a test, then finds them.
	s.security.mu.Lock()
	st.running = false
	s.security.mu.Unlock()
}

// suppressedBy is the suppression that accepts a finding, or "".
func (s *Server) suppressedBy(cluster string, f protocol.SecurityFinding, now time.Time) string {
	if s.cfg.Suppressions == nil {
		return ""
	}
	return s.cfg.Suppressions.Covering(cluster, f, now)
}

// alertRank is the least rank of the findings that raise alerts (as
// secrets.Rank), or 0 for none.
func (s *Server) alertRank() int {
	switch s.cfg.SecurityAlert {
	case "":
		return secrets.Rank(secrets.High)
	case "off":
		return 0
	}
	return secrets.Rank(s.cfg.SecurityAlert)
}

// securityAlerts raises an alert for each object that the latest scan of a
// cluster found weak enough (SecurityAlert, high by default), unless the
// cluster's own (System), accepted (suppressed) or gone since. A scan that
// could not look at everything leaves the alerts of what it says nothing of.
func (s *Server) securityAlerts(cluster string) {
	if s.cfg.Alerts == nil {
		return
	}
	least := s.alertRank()
	now := s.now()
	s.security.mu.Lock()
	var rep *protocol.SecurityReport
	if st := s.security.of[cluster]; st != nil && st.report != nil {
		rep = st.report
	}
	s.security.mu.Unlock()
	if rep == nil {
		return
	}
	ci, _ := s.st.Cluster(cluster)
	gone := goneFrom(ci.Snapshot)
	type place struct{ namespace, object string }
	var order []place
	found := map[place][]string{}
	told := map[place]bool{}
	for _, f := range rep.Findings {
		p := place{f.Namespace, f.Object}
		told[p] = true
		if least == 0 || secrets.Rank(f.Severity) < least || f.System || s.suppressedBy(cluster, f, now) != "" || gone(f.Namespace, f.Object) {
			continue
		}
		if _, ok := found[p]; !ok {
			order = append(order, p)
		}
		if what := securityWhat(f); !slices.Contains(found[p], what) {
			found[p] = append(found[p], what)
		}
	}
	alerts := make([]alert.Alert, 0, len(order))
	for _, p := range order {
		alerts = append(alerts, alert.Alert{Severity: "warning", Namespace: p.namespace, Object: p.object, Detail: strings.Join(found[p], "; ")})
	}
	var seen func(*alert.Alert) bool
	if rep.Incomplete {
		seen = func(a *alert.Alert) bool { return told[place{a.Namespace, a.Object}] }
	}
	s.cfg.Alerts.ObserveSecurity(cluster, alerts, seen, now)
}

// goneFrom tells which objects a cluster's latest snapshot no longer has,
// though it read their list whole: a pod of a CI job lives for minutes.
func goneFrom(snap *protocol.Snapshot) func(namespace, object string) bool {
	if snap == nil {
		return func(string, string) bool { return false }
	}
	lists := map[string]string{"Pod": "pods", "Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets",
		"Job": "jobs", "CronJob": "cronjobs"}
	there := map[[2]string]bool{}
	for _, p := range snap.Pods {
		there[[2]string{p.Namespace, "Pod/" + p.Name}] = true
	}
	for _, w := range snap.Workloads {
		there[[2]string{w.Namespace, w.Kind + "/" + w.Name}] = true
	}
	for _, j := range snap.Jobs {
		there[[2]string{j.Namespace, "Job/" + j.Name}] = true
	}
	for _, c := range snap.CronJobs {
		there[[2]string{c.Namespace, "CronJob/" + c.Name}] = true
	}
	return func(namespace, object string) bool {
		kind, _, _ := strings.Cut(object, "/")
		list, known := lists[kind]
		return known && !there[[2]string{namespace, object}] && !snap.MissedIn(namespace, list)
	}
}

// securityWhat says what a finding is in a line, without its secret:
// "Secret in an environment variable: AWS access key (AWS_KEY)".
func securityWhat(f protocol.SecurityFinding) string {
	what := posture.Titles[f.Check]
	if what == "" {
		what = f.Title
	} else if f.Title != "" && f.Title != what {
		what += ": " + f.Title
	}
	switch key := alertKey(f.Key); {
	case key != "":
		what += " (" + key + ")"
	case f.Container != "":
		what += " (" + f.Container + ")"
	}
	return what
}

// alertKey is what of a finding's key an alert tells: the name of the
// variable, or the ConfigMap's key, and not what follows it of a connection
// string ("appsettings.json: Server=db, User Id=shop"), its server and user:
// alerts go to everyone who may see the namespace, and to the channels,
// while the findings are for the admins of the cluster alone.
func alertKey(k string) string {
	name, _, _ := strings.Cut(k, ": ")
	if strings.ContainsAny(name, "=,; ") {
		return ""
	}
	return name
}

// scheduleSecurity starts the scans that are due: of each cluster whose
// agent runs them, every SecurityScanEvery, and securityRetry after one
// failed. One starts per call, so that the clusters take turns. The alerts
// of a cluster whose agent no longer runs scans end, and so do those of
// objects that are gone, rather than with the next scan, a day later; those
// of findings whose suppression lapsed are raised again.
func (s *Server) scheduleSecurity(now time.Time) {
	every := s.cfg.SecurityScanEvery
	started := false
	for _, ci := range s.st.Clusters() {
		capable, known := securityCapable(ci)
		if known && !capable && s.cfg.Alerts != nil &&
			s.cfg.Alerts.ActiveCount(ci.Name, func(a alert.Alert) bool { return a.Kind == alert.SecurityFinding }) > 0 {
			s.cfg.Alerts.ObserveSecurity(ci.Name, nil, nil, now)
		}
		if capable {
			s.securityAlerts(ci.Name)
		}
		if started || every <= 0 || !capable || s.status(ci) != statusOnline {
			continue
		}
		s.security.mu.Lock()
		st := s.security.of[ci.Name]
		due := st == nil
		if st != nil && !st.running {
			wait := every
			if st.err != "" {
				wait = min(every, securityRetry)
			}
			due = !now.Before(st.started.Add(wait))
		}
		s.security.mu.Unlock()
		if due {
			started = s.startSecurityScan(ci.Name, "") == nil
		}
	}
}

// securityFinding is a finding as the UI shows it: with the suppression
// that accepts it.
type securityFinding struct {
	protocol.SecurityFinding
	Suppressed string `json:"suppressed,omitempty"`
}

type securityView struct {
	Cluster string `json:"cluster"`
	// Capable says the cluster's agent runs scans (KARTAL_SECURITY_SCAN).
	Capable bool `json:"capable"`
	// Running, Started, By and Scheduled are of the running scan, or of
	// the last one; Error is why that one failed.
	Running   bool       `json:"running"`
	Started   *time.Time `json:"started,omitempty"`
	By        string     `json:"by,omitempty"`
	Scheduled bool       `json:"scheduled,omitempty"`
	Error     string     `json:"error,omitempty"`
	// Scanned is when the report was made; ScannedBy asked for it, or the
	// schedule (ScannedScheduled).
	Scanned          *time.Time `json:"scanned,omitempty"`
	ScannedBy        string     `json:"scannedBy,omitempty"`
	ScannedScheduled bool       `json:"scannedScheduled,omitempty"`
	// Every is how often the server scans by itself, in seconds; 0 never.
	Every    int64             `json:"every"`
	Findings []securityFinding `json:"findings"`
	// Omitted counts the findings a query's limit left out.
	Omitted   int            `json:"omitted,omitempty"`
	Looked    map[string]int `json:"looked,omitempty"`
	Skipped   []string       `json:"skipped,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	Millis    int64          `json:"millis,omitempty"`
	// Suppressions are the cluster's in force; Where says where they are
	// kept (empty: in memory, until a restart).
	Suppressions []settings.Suppression `json:"suppressions"`
	Where        string                 `json:"where"`
}

// securityOf is what the security page shows of a cluster. A brief view
// leaves the findings and the suppressions out: a page waiting for a scan
// to end asks for it every few seconds, and a report can be megabytes.
func (s *Server) securityOf(cluster string, brief bool) (securityView, bool) {
	ci, ok := s.st.Cluster(cluster)
	if !ok {
		return securityView{}, false
	}
	v := securityView{Cluster: cluster, Findings: []securityFinding{}, Suppressions: []settings.Suppression{},
		Every: int64(s.cfg.SecurityScanEvery / time.Second)}
	v.Capable, _ = securityCapable(ci)
	if m := s.cfg.Suppressions; m != nil {
		v.Where = m.Where()
		if !brief {
			// The apps' are the app scan's to show.
			for _, x := range m.List(cluster) {
				if _, app := appscan.Titles[x.Check]; !app {
					v.Suppressions = append(v.Suppressions, x)
				}
			}
		}
	}
	s.security.mu.Lock()
	st := s.security.of[cluster]
	var rep *protocol.SecurityReport
	if st != nil {
		v.Running, v.By, v.Scheduled, v.Error = st.running, st.by, st.scheduled, st.err
		t := st.started.UTC()
		v.Started = &t
		if rep = st.report; rep != nil {
			f := st.finished.UTC()
			v.Scanned, v.ScannedBy, v.ScannedScheduled = &f, st.reportBy, st.reportScheduled
		}
	}
	s.security.mu.Unlock()
	if rep != nil {
		v.Looked, v.Skipped, v.Truncated, v.Millis = rep.Looked, rep.Skipped, rep.Truncated, rep.Millis
	}
	if rep != nil && !brief {
		now := s.now()
		v.Findings = make([]securityFinding, len(rep.Findings))
		for i, f := range rep.Findings {
			v.Findings[i] = securityFinding{SecurityFinding: f, Suppressed: s.suppressedBy(cluster, f, now)}
		}
	}
	return v, true
}

func (s *Server) securityView(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v, ok := s.securityOf(r.PathValue("cluster"), q.Get("brief") == "true")
	if !ok {
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
		return
	}
	if err := narrowFindings(&v, q); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// maxFindingsLimit is the most findings ?limit= may ask for.
const maxFindingsLimit = 5000

// narrowFindings keeps the findings a query asks for, for who asks in
// words (an assistant) rather than on the page, which narrows them itself:
// ?severity=HIGH those of it and worse, ?check= and ?namespace= those of
// one, ?system=false not the cluster's own, ?accepted=false not those
// accepted, and ?limit= the first so many, the most severe, counting the
// rest in Omitted.
func narrowFindings(v *securityView, q url.Values) error {
	least := 0
	if sev := q.Get("severity"); sev != "" {
		if least = secrets.Rank(sev); least == 0 {
			return fmt.Errorf("severity must be CRITICAL, HIGH, MEDIUM or LOW, not %q", sev)
		}
	}
	limit := 0
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > maxFindingsLimit {
			return fmt.Errorf("limit must be a number from 1 to %d, not %q", maxFindingsLimit, l)
		}
		limit = n
	}
	check, ns := q.Get("check"), q.Get("namespace")
	noSystem, noAccepted := q.Get("system") == "false", q.Get("accepted") == "false"
	if least == 0 && check == "" && ns == "" && !noSystem && !noAccepted && limit == 0 {
		return nil
	}
	kept := v.Findings[:0:0]
	for _, f := range v.Findings {
		if secrets.Rank(f.Severity) < least || (check != "" && f.Check != check) || (ns != "" && f.Namespace != ns) ||
			(noSystem && f.System) || (noAccepted && f.Suppressed != "") {
			continue
		}
		kept = append(kept, f)
	}
	if limit > 0 && len(kept) > limit {
		v.Omitted, kept = len(kept)-limit, kept[:limit]
	}
	v.Findings = kept
	return nil
}

func (s *Server) securityStart(w http.ResponseWriter, r *http.Request) {
	cluster := r.PathValue("cluster")
	err := s.startSecurityScan(cluster, userOf(r).Name)
	switch {
	case errors.Is(err, store.ErrUnknownCluster):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errNoSecurityScans), errors.Is(err, errSecurityRunning):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, errAgentOffline):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		s.noteSecurity(r, protocol.CommandSecurityScan, "", "started", nil)
		v, _ := s.securityOf(cluster, true)
		writeJSON(w, http.StatusAccepted, v)
	}
}

const suppressionFields = `{"check", "namespace", "object", "container", "key", "reason", "until"}`

func (s *Server) suppressions(w http.ResponseWriter) *suppress.Manager {
	if s.cfg.Suppressions == nil {
		writeError(w, http.StatusNotFound, "suppressions are not available on this server")
	}
	return s.cfg.Suppressions
}

// suppressionError answers for a change that failed; it reports whether
// one did.
func suppressionError(w http.ResponseWriter, err error) bool {
	var invalid *settings.InvalidError
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, suppress.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, suppress.ErrExists):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "the suppressions could not be saved: "+err.Error())
	}
	return true
}

func (s *Server) addSuppression(w http.ResponseWriter, r *http.Request) {
	m := s.suppressions(w)
	var x settings.Suppression
	if m == nil || !readJSON(w, r, &x, suppressionFields) {
		return
	}
	x.Cluster = r.PathValue("cluster")
	if _, ok := s.st.Cluster(x.Cluster); !ok {
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
		return
	}
	_, ofCluster := posture.Titles[strings.TrimSpace(x.Check)]
	_, ofApps := appscan.Titles[strings.TrimSpace(x.Check)]
	if !ofCluster && !ofApps {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("no security check is called %q", x.Check))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := m.Add(ctx, x, userOf(r).Name)
	if !errors.As(err, new(*settings.InvalidError)) && !errors.Is(err, suppress.ErrExists) {
		s.noteSecurity(r, "add-suppression", suppressionScope(saved), saved.Reason, err)
	}
	if !suppressionError(w, err) {
		s.securityAlerts(x.Cluster)
		s.appAlerts(x.Cluster)
		writeJSON(w, http.StatusCreated, saved)
	}
}

func (s *Server) removeSuppression(w http.ResponseWriter, r *http.Request) {
	m := s.suppressions(w)
	if m == nil {
		return
	}
	cluster := r.PathValue("cluster")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	gone, err := m.Remove(ctx, cluster, r.PathValue("id"))
	if !errors.Is(err, suppress.ErrNotFound) {
		s.noteSecurity(r, "remove-suppression", suppressionScope(gone), gone.Reason, err)
	}
	if !suppressionError(w, err) {
		s.securityAlerts(cluster)
		s.appAlerts(cluster)
		writeJSON(w, http.StatusOK, map[string]string{"message": "removed the suppression of " + suppressionScope(gone)})
	}
}

// suppressionScope names what a suppression accepts, for the audit log.
func suppressionScope(x settings.Suppression) string {
	parts := []string{x.Check}
	for _, p := range []string{x.Namespace, x.Object, x.Container, x.Key} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "/")
}

// noteSecurity writes what an admin did about security to the audit log,
// for the operators of the cluster to see.
func (s *Server) noteSecurity(r *http.Request, action, object, detail string, err error) {
	u := userOf(r)
	e := AuditEntry{Time: s.now().UTC(), User: u.Name, Role: u.Role.String(), Action: action, Cluster: r.PathValue("cluster"),
		Object: object, Detail: detail, OK: err == nil, Via: via(r)}
	if err != nil {
		e.Error = err.Error()
	}
	s.audit.add(e)
	s.log.Info("audit", "user", e.User, "action", e.Action, "cluster", e.Cluster, "object", e.Object, "detail", e.Detail,
		"ok", e.OK, "error", e.Error, "via", e.Via)
}
