package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
	"github.com/BerkeKartal/kartal-gozu/internal/suppress"
)

const securityPath = "/api/v1/clusters/demo/security"

// scanningAgent is the snapshot of an agent that runs security scans, of a
// cluster with the workload its report tells of.
var scanningAgent = &protocol.Snapshot{Capabilities: []string{protocol.CapabilitySecurity},
	Workloads: []protocol.Workload{{Kind: "Deployment", Namespace: "shop", Name: "web"}}}

func newSecurityServer() (*store.Store, *Server, *alert.Manager) {
	st := store.New("demo")
	alerts := alert.NewManager(0, nil)
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "demo"},
		Users:       map[string]auth.User{viewerTok: {Name: "ekip", Role: auth.Viewer}, operatorTok: {Name: "nobet", Role: auth.Operator}},
		AdminToken:  adminTok, StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		Alerts: alerts, Suppressions: suppress.New(settings.NewKeeper(context.Background(), settings.Memory{}, nil)),
		SecurityScanEvery: 24 * time.Hour,
	}, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return st, s, alerts
}

// answer takes the next command of demo's agent and, once release is
// closed (at once when it is nil), answers it with res.
func answer(st *store.Store, res protocol.Result, release <-chan struct{}) <-chan protocol.Command {
	got := make(chan protocol.Command, 1)
	go func() {
		defer close(got)
		cmds, err := st.TakeCommands(context.Background(), "demo", 5*time.Second)
		if err != nil || len(cmds) != 1 {
			return
		}
		got <- cmds[0]
		if release != nil {
			<-release
		}
		res.CommandID = cmds[0].ID
		st.Deliver("demo", res)
	}()
	return got
}

// scanReport is what an agent reports: a workload with a privileged
// container and a key in its environment, kube-proxy, and a small thing.
func scanReport() string {
	b, _ := json.Marshal(protocol.SecurityReport{
		Findings: []protocol.SecurityFinding{
			{Check: "privileged", Severity: secrets.Critical, Title: "Privileged container", Namespace: "shop", Object: "Deployment/web", Container: "app"},
			{Check: "secret-in-env", Severity: secrets.Critical, Title: "AWS access key", Namespace: "shop", Object: "Deployment/web",
				Container: "app", Key: "AWS_KEY", Masked: "AKIA************MPLE", Fingerprint: "a1b2c3d4e5f6"},
			{Check: "privileged", Severity: secrets.Critical, Title: "Privileged container", Namespace: "kube-system",
				Object: "DaemonSet/kube-proxy", Container: "kube-proxy", System: true},
			{Check: "latest-image", Severity: secrets.Low, Title: "Image without a fixed version", Namespace: "shop", Object: "Deployment/web", Container: "app"},
		},
		Looked: map[string]int{"pods": 3, "workloads": 2},
		Millis: 42,
	})
	return string(b)
}

func waitScan(t *testing.T, s *Server) securityView {
	t.Helper()
	for range 500 {
		if v, _ := s.securityOf("demo", false); !v.Running {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the scan does not finish")
	return securityView{}
}

func securityAlertsOf(m *alert.Manager) []string {
	var out []string
	for _, a := range m.State().Active {
		if a.Kind == alert.SecurityFinding {
			out = append(out, a.Severity+" "+a.Namespace+" "+a.Object+": "+a.Detail)
		}
	}
	sort.Strings(out)
	return out
}

// What a scan finds tells where a cluster is weak: for its admins only.
func TestSecurityRoutes(t *testing.T) {
	st, s, _ := newSecurityServer()
	for _, c := range []struct {
		method, path, token, body string
		want                      int
	}{
		{"GET", securityPath, viewerTok, "", 403},
		{"GET", securityPath, operatorTok, "", 403},
		{"POST", securityPath + "/scan", operatorTok, "", 403},
		{"POST", securityPath + "/suppressions", operatorTok, `{}`, 403},
		{"DELETE", securityPath + "/suppressions/x", operatorTok, "", 403},
		{"GET", securityPath, adminTok, "", 200},
		{"GET", "/api/v1/clusters/nope/security", adminTok, "", 404},
		// Before the agent's first snapshot, it is not known to scan.
		{"POST", securityPath + "/scan", adminTok, "", 409},
	} {
		if rec := do(s, c.method, c.path, c.token, c.body); rec.Code != c.want {
			t.Errorf("%s %s as %q: %d, want %d (%s)", c.method, c.path, c.token, rec.Code, c.want, rec.Body)
		}
	}
	st.PutSnapshot("demo", &protocol.Snapshot{}, time.Now())
	if rec := do(s, "POST", securityPath+"/scan", adminTok, ""); rec.Code != 409 || !strings.Contains(rec.Body.String(), "KARTAL_SECURITY_SCAN") {
		t.Errorf("an agent that does not scan: %d %s", rec.Code, rec.Body)
	}
	st.PutSnapshot("demo", scanningAgent, time.Now().Add(-time.Hour))
	if rec := do(s, "POST", securityPath+"/scan", adminTok, ""); rec.Code != 503 {
		t.Errorf("an agent gone silent: %d %s", rec.Code, rec.Body)
	}
	if v, _ := s.securityOf("demo", false); !v.Capable || v.Every != 86400 || v.Findings == nil || len(v.Findings) != 0 || v.Started != nil {
		t.Errorf("%+v", v)
	}
}

func TestSecurityScanFlow(t *testing.T) {
	st, s, alerts := newSecurityServer()
	st.PutSnapshot("demo", scanningAgent, time.Now())
	release := make(chan struct{})
	asked := answer(st, protocol.Result{OK: true, Output: scanReport()}, release)
	rec := do(s, "POST", securityPath+"/scan", adminTok, "")
	var v securityView
	if json.Unmarshal(rec.Body.Bytes(), &v); rec.Code != 202 || !v.Running || v.By != "admin" || v.Scheduled {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	if cmd := <-asked; cmd.Type != protocol.CommandSecurityScan {
		t.Fatalf("asked for %+v", cmd)
	}
	if rec := do(s, "POST", securityPath+"/scan", adminTok, ""); rec.Code != 409 {
		t.Errorf("a second scan while one runs: %d %s", rec.Code, rec.Body)
	}
	close(release)
	v = waitScan(t, s)
	if v.Error != "" || v.Scanned == nil || v.ScannedBy != "admin" || len(v.Findings) != 4 || v.Millis != 42 || v.Looked["pods"] != 3 {
		t.Fatalf("%+v", v)
	}
	// One alert for the workload with critical findings; kube-proxy is the
	// cluster's own.
	both := []string{"warning shop Deployment/web: Privileged container (app); Secret in an environment variable: AWS access key (AWS_KEY)"}
	if got := securityAlertsOf(alerts); !slices.Equal(got, both) {
		t.Errorf("alerts: %q", got)
	}

	// Accepting the privileged container marks it, and takes it out of the
	// alert.
	rec = do(s, "POST", securityPath+"/suppressions", adminTok, `{"check":"privileged","namespace":"shop","object":"Deployment/web","reason":"it drives the GPU"}`)
	var x settings.Suppression
	if json.Unmarshal(rec.Body.Bytes(), &x); rec.Code != 201 || x.ID == "" || x.Cluster != "demo" || x.By != "admin" {
		t.Fatalf("suppress: %d %s", rec.Code, rec.Body)
	}
	v, _ = s.securityOf("demo", false)
	for _, f := range v.Findings {
		if want := f.Check == "privileged" && f.Namespace == "shop"; (f.Suppressed == x.ID) != want {
			t.Errorf("%+v suppressed %q", f.SecurityFinding, f.Suppressed)
		}
	}
	if len(v.Suppressions) != 1 || v.Suppressions[0].ID != x.ID {
		t.Errorf("suppressions: %+v", v.Suppressions)
	}
	if got := securityAlertsOf(alerts); !slices.Equal(got, []string{"warning shop Deployment/web: Secret in an environment variable: AWS access key (AWS_KEY)"}) {
		t.Errorf("alerts: %q", got)
	}
	// A brief view, for a page waiting for a scan to end, says how the last
	// one went without what it found.
	rec = do(s, "GET", securityPath+"?brief=true", adminTok, "")
	var brief securityView
	if json.Unmarshal(rec.Body.Bytes(), &brief); rec.Code != 200 || brief.Running || brief.Scanned == nil || brief.Millis != 42 ||
		brief.Looked["pods"] != 3 || brief.Findings == nil || len(brief.Findings) != 0 || brief.Suppressions == nil || len(brief.Suppressions) != 0 {
		t.Errorf("brief: %d %s", rec.Code, rec.Body)
	}
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"check":"privileged","namespace":"shop","object":"Deployment/web","reason":"once more"}`, 409},
		{`{"check":"no-such-check","reason":"r"}`, 400},
		{`{"check":"privileged"}`, 400},
		{`{"check":"privileged","object":"Deployment/*web","reason":"r"}`, 400},
		{`not json`, 400},
	} {
		if rec := do(s, "POST", securityPath+"/suppressions", adminTok, c.body); rec.Code != c.want {
			t.Errorf("%s: %d, want %d (%s)", c.body, rec.Code, c.want, rec.Body)
		}
	}
	if rec := do(s, "DELETE", securityPath+"/suppressions/"+x.ID, adminTok, ""); rec.Code != 200 {
		t.Errorf("remove: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "DELETE", securityPath+"/suppressions/"+x.ID, adminTok, ""); rec.Code != 404 {
		t.Errorf("remove again: %d %s", rec.Code, rec.Body)
	}
	if got := securityAlertsOf(alerts); !slices.Equal(got, both) {
		t.Errorf("alerts after the suppression went: %q", got)
	}

	// What admins did is in the audit log, newest first.
	var entries []AuditEntry
	json.Unmarshal(do(s, "GET", "/api/v1/audit", adminTok, "").Body.Bytes(), &entries)
	var did []string
	for _, e := range entries {
		if e.Cluster == "demo" {
			did = append(did, strings.TrimSpace(e.Action+" "+e.Object+" "+e.Detail))
		}
	}
	want := []string{"remove-suppression privileged/shop/Deployment/web it drives the GPU",
		"add-suppression privileged/shop/Deployment/web it drives the GPU", "security-scan  started"}
	if !slices.Equal(did, want) {
		t.Errorf("audit: %q", did)
	}
}

func TestSecuritySchedule(t *testing.T) {
	st, s, alerts := newSecurityServer()
	start := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := start
	s.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	// at moves the clock, the agent reporting then.
	at := func(d time.Duration, snap *protocol.Snapshot) time.Time {
		mu.Lock()
		clock = start.Add(d)
		now := clock
		mu.Unlock()
		st.PutSnapshot("demo", snap, now)
		return now
	}
	running := func() bool {
		v, _ := s.securityOf("demo", false)
		return v.Running
	}

	// A cluster never scanned is due at once.
	asked := answer(st, protocol.Result{Error: "the agent is busy"}, nil)
	s.scheduleSecurity(at(0, scanningAgent))
	<-asked
	if v := waitScan(t, s); v.Error != "the agent is busy" || !v.Scheduled || v.By != "" || v.Scanned != nil {
		t.Fatalf("%+v", v)
	}
	// One that failed is tried again an hour later, not sooner.
	if s.scheduleSecurity(at(59*time.Minute, scanningAgent)); running() {
		t.Fatal("tried again too soon")
	}
	asked = answer(st, protocol.Result{OK: true, Output: scanReport()}, nil)
	s.scheduleSecurity(at(time.Hour, scanningAgent))
	<-asked
	if v := waitScan(t, s); v.Error != "" || !v.ScannedScheduled || len(v.Findings) != 4 {
		t.Fatalf("%+v", v)
	}
	both := []string{"warning shop Deployment/web: Privileged container (app); Secret in an environment variable: AWS access key (AWS_KEY)"}
	if got := securityAlertsOf(alerts); !slices.Equal(got, both) {
		t.Errorf("alerts: %q", got)
	}
	// A suppression for an hour: once it lapses, the finding raises its
	// alert again, without waiting for the next scan.
	s.cfg.Suppressions.Now = s.now
	at(2*time.Hour, scanningAgent)
	until := start.Add(3 * time.Hour).Format(time.RFC3339)
	if rec := do(s, "POST", securityPath+"/suppressions", adminTok,
		`{"check":"privileged","namespace":"shop","object":"Deployment/web","reason":"for a while","until":"`+until+`"}`); rec.Code != 201 {
		t.Fatalf("suppress: %d %s", rec.Code, rec.Body)
	}
	key := []string{"warning shop Deployment/web: Secret in an environment variable: AWS access key (AWS_KEY)"}
	if s.scheduleSecurity(at(3*time.Hour-time.Minute, scanningAgent)); !slices.Equal(securityAlertsOf(alerts), key) {
		t.Errorf("alerts while suppressed: %q", securityAlertsOf(alerts))
	}
	if s.scheduleSecurity(at(3*time.Hour, scanningAgent)); !slices.Equal(securityAlertsOf(alerts), both) {
		t.Errorf("alerts once the suppression lapsed: %q", securityAlertsOf(alerts))
	}
	// Then every 24 hours.
	if s.scheduleSecurity(at(24*time.Hour+59*time.Minute, scanningAgent)); running() {
		t.Fatal("scanned again within a day")
	}
	// An agent that no longer scans takes the alerts of its scans along.
	s.scheduleSecurity(at(25*time.Hour, &protocol.Snapshot{}))
	if got := securityAlertsOf(alerts); len(got) != 0 {
		t.Errorf("alerts of an agent that no longer scans: %q", got)
	}
}

// levelsReport has findings of each severity, in the agent's order: the
// most severe first.
func levelsReport() string {
	b, _ := json.Marshal(protocol.SecurityReport{Findings: []protocol.SecurityFinding{
		{Check: "privileged", Severity: secrets.Critical, Title: "Privileged container", Namespace: "shop", Object: "Deployment/web", Container: "app"},
		{Check: "privileged", Severity: secrets.Critical, Title: "Privileged container", Namespace: "kube-system", Object: "DaemonSet/kube-proxy",
			Container: "kube-proxy", System: true},
		{Check: "secret-in-configmap", Severity: secrets.High, Title: "Password", Namespace: "shop", Object: "ConfigMap/settings",
			Key: "appsettings.json: Server=db.shop, User Id=shop", Masked: "Dem…(14)", Fingerprint: "0011aabbccdd", Line: 3},
		{Check: "no-network-policy", Severity: secrets.Medium, Title: "No NetworkPolicy", Namespace: "billing", Object: "Namespace/billing"},
		{Check: "latest-image", Severity: secrets.Low, Title: "Image without a fixed version", Namespace: "billing", Object: "Deployment/api", Container: "api"},
	}})
	return string(b)
}

func TestSecurityAlertLevels(t *testing.T) {
	st, s, alerts := newSecurityServer()
	st.PutSnapshot("demo", scanningAgent, time.Now())
	answer(st, protocol.Result{OK: true, Output: levelsReport()}, nil)
	if rec := do(s, "POST", securityPath+"/scan", adminTok, ""); rec.Code != 202 {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	waitScan(t, s)
	// High and worse by default; the cluster's own raise none.
	web := "warning shop Deployment/web: Privileged container (app)"
	settings := "warning shop ConfigMap/settings: Secret in a ConfigMap: Password (appsettings.json)"
	if got := securityAlertsOf(alerts); !slices.Equal(got, []string{settings, web}) {
		t.Errorf("high: %q", got)
	}
	for _, c := range []struct {
		level string
		want  []string
	}{
		{"CRITICAL", []string{web}},
		{"MEDIUM", []string{"warning billing Namespace/billing: Namespace without a NetworkPolicy: No NetworkPolicy", settings, web}},
		{"off", nil},
		{"", []string{settings, web}},
	} {
		s.cfg.SecurityAlert = c.level
		s.securityAlerts("demo")
		if got := securityAlertsOf(alerts); !slices.Equal(got, c.want) {
			t.Errorf("%q: %q", c.level, got)
		}
	}
}

func TestSecurityFilters(t *testing.T) {
	st, s, _ := newSecurityServer()
	st.PutSnapshot("demo", scanningAgent, time.Now())
	answer(st, protocol.Result{OK: true, Output: levelsReport()}, nil)
	do(s, "POST", securityPath+"/scan", adminTok, "")
	waitScan(t, s)
	if rec := do(s, "POST", securityPath+"/suppressions", adminTok, `{"check":"latest-image","namespace":"billing","reason":"pinned by digest"}`); rec.Code != 201 {
		t.Fatalf("suppress: %d %s", rec.Code, rec.Body)
	}
	get := func(query string) (securityView, int) {
		rec := do(s, "GET", securityPath+query, adminTok, "")
		var v securityView
		json.Unmarshal(rec.Body.Bytes(), &v)
		return v, rec.Code
	}
	objects := func(v securityView) string {
		var out []string
		for _, f := range v.Findings {
			out = append(out, f.Object)
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		query, want string
		omitted     int
	}{
		{"", "Deployment/web DaemonSet/kube-proxy ConfigMap/settings Namespace/billing Deployment/api", 0},
		{"?severity=HIGH", "Deployment/web DaemonSet/kube-proxy ConfigMap/settings", 0},
		{"?severity=high&system=false", "Deployment/web ConfigMap/settings", 0},
		{"?namespace=billing", "Namespace/billing Deployment/api", 0},
		{"?namespace=billing&accepted=false", "Namespace/billing", 0},
		{"?check=privileged", "Deployment/web DaemonSet/kube-proxy", 0},
		{"?limit=2", "Deployment/web DaemonSet/kube-proxy", 3},
		{"?check=nothing-such", "", 0},
	} {
		v, code := get(c.query)
		if code != 200 || objects(v) != c.want || v.Omitted != c.omitted || v.Findings == nil {
			t.Errorf("%s: %d %q omitted %d", c.query, code, objects(v), v.Omitted)
		}
	}
	for _, q := range []string{"?severity=URGENT", "?limit=0", "?limit=lots", "?limit=5001"} {
		if _, code := get(q); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}

	// An assistant asks the same, by default without the cluster's own and
	// the accepted; a scan it starts is an admin's too.
	text, failed := call(t, s, adminTok, "security_findings", map[string]any{"cluster": "demo"})
	var v securityView
	if json.Unmarshal([]byte(text), &v); failed || objects(v) != "Deployment/web ConfigMap/settings Namespace/billing" {
		t.Errorf("tool: %v %s", failed, text)
	}
	text, _ = call(t, s, adminTok, "security_findings", map[string]any{"cluster": "demo", "severity": "CRITICAL", "include_system": true, "limit": 1})
	if json.Unmarshal([]byte(text), &v); objects(v) != "Deployment/web" || v.Omitted != 1 {
		t.Errorf("tool, critical: %s", text)
	}
	if text, failed := call(t, s, adminTok, "security_findings", map[string]any{"cluster": "demo", "check": "nothing-such"}); !failed {
		t.Errorf("a check that is not one: %s", text)
	}
	if text, failed := call(t, s, operatorTok, "security_findings", map[string]any{"cluster": "demo"}); !failed || !strings.Contains(text, "admin") {
		t.Errorf("an operator saw the findings: %s", text)
	}
	answer(st, protocol.Result{OK: true, Output: levelsReport()}, nil)
	if text, failed := call(t, s, adminTok, "security_scan", map[string]any{"cluster": "demo"}); failed || !strings.Contains(text, `"running":true`) {
		t.Errorf("scan: %v %s", failed, text)
	}
	waitScan(t, s)
}

// An alert names where a secret is, not the server and user of its
// connection string, which only the security page shows.
func TestSecurityWhatTellsNoConnection(t *testing.T) {
	for key, want := range map[string]string{
		"AWS_KEY": "Secret in an environment variable: Password (AWS_KEY)",
		"appsettings.json: Server=db, User Id=shop": "Secret in an environment variable: Password (appsettings.json)",
		"Server=db, User Id=shop":                   "Secret in an environment variable: Password (app)",
		"":                                          "Secret in an environment variable: Password (app)",
	} {
		f := protocol.SecurityFinding{Check: "secret-in-env", Title: "Password", Container: "app", Key: key}
		if got := securityWhat(f); got != want {
			t.Errorf("%q: %q, want %q", key, got, want)
		}
	}
}

// A scan during which the API server did not answer for a part of the
// cluster ends no alert of what it could not look at: what it had found is
// there still.
func TestAPartOfASecurityScan(t *testing.T) {
	st, s, alerts := newSecurityServer()
	st.PutSnapshot("demo", scanningAgent, time.Now())
	scan := func(rep protocol.SecurityReport) {
		t.Helper()
		b, _ := json.Marshal(rep)
		asked := answer(st, protocol.Result{OK: true, Output: string(b)}, nil)
		if rec := do(s, "POST", securityPath+"/scan", adminTok, ""); rec.Code != 202 {
			t.Fatalf("start: %d %s", rec.Code, rec.Body)
		}
		<-asked
		if v := waitScan(t, s); v.Error != "" {
			t.Fatal(v.Error)
		}
	}
	web := protocol.SecurityFinding{Check: "privileged", Severity: secrets.Critical, Namespace: "shop", Object: "Deployment/web"}
	conf := protocol.SecurityFinding{Check: "secret-in-configmap", Severity: secrets.High, Title: "Password", Namespace: "shop", Object: "ConfigMap/settings"}
	both := []string{"warning shop ConfigMap/settings: Secret in a ConfigMap: Password", "warning shop Deployment/web: Privileged container"}
	scan(protocol.SecurityReport{Findings: []protocol.SecurityFinding{web, conf}})
	if got := securityAlertsOf(alerts); !slices.Equal(got, both) {
		t.Fatalf("alerts: %q", got)
	}
	missed := []string{"ConfigMaps: the server is busy"}
	scan(protocol.SecurityReport{Findings: []protocol.SecurityFinding{web}, Skipped: missed, Incomplete: true})
	if got := securityAlertsOf(alerts); !slices.Equal(got, both) {
		t.Errorf("after a scan that could not read the ConfigMaps: %q", got)
	}
	// What it did look at counts: the workload is no longer that weak.
	web.Severity = secrets.Low
	scan(protocol.SecurityReport{Findings: []protocol.SecurityFinding{web}, Skipped: missed, Incomplete: true})
	if got := securityAlertsOf(alerts); !slices.Equal(got, both[:1]) {
		t.Errorf("once the workload was put right: %q", got)
	}
	scan(protocol.SecurityReport{Findings: []protocol.SecurityFinding{}})
	if got := securityAlertsOf(alerts); len(got) != 0 {
		t.Errorf("after a scan that saw all: %q", got)
	}
}

// The alert of an object ends when the object does, not with the next scan a
// day later: the pods of CI jobs live for minutes. A list that could not be
// read says nothing of what is gone.
func TestSecurityAlertsEndWithTheirObjects(t *testing.T) {
	st, s, alerts := newSecurityServer()
	finding := func(object string) protocol.SecurityFinding {
		return protocol.SecurityFinding{Check: "privileged", Severity: secrets.Critical, Title: "Privileged container", Namespace: "ci", Object: object, Container: "build"}
	}
	b, _ := json.Marshal(protocol.SecurityReport{Findings: []protocol.SecurityFinding{
		finding("Pod/runner-1"), finding("Deployment/web"), finding("CronJob/tidy"), finding("Job/once"), finding("ReplicaSet/alone")}})
	can := []string{protocol.CapabilitySecurity}
	pods := []protocol.Pod{{Namespace: "ci", Name: "runner-1"}, {Namespace: "other", Name: "runner-1"}}
	all := &protocol.Snapshot{Capabilities: can, Pods: pods, Workloads: []protocol.Workload{{Kind: "Deployment", Namespace: "ci", Name: "web"}},
		Jobs: []protocol.Job{{Namespace: "ci", Name: "once"}}, CronJobs: []protocol.CronJob{{Namespace: "ci", Name: "tidy"}}}
	look := func(snap *protocol.Snapshot) string {
		now := s.now()
		st.PutSnapshot("demo", snap, now)
		s.scheduleSecurity(now)
		var out []string
		for _, a := range alerts.State().Active {
			if a.Kind == alert.SecurityFinding {
				out = append(out, a.Object)
			}
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	asked := answer(st, protocol.Result{OK: true, Output: string(b)}, nil)
	look(all)
	<-asked
	waitScan(t, s)
	const every = "CronJob/tidy Deployment/web Job/once Pod/runner-1 ReplicaSet/alone"
	if got := look(all); got != every {
		t.Fatalf("alerts: %q", got)
	}
	// Nothing is known of what could not be listed.
	if got := look(&protocol.Snapshot{Capabilities: can, Errors: []string{"pods: timeout", "deployments: timeout", "jobs: timeout", "cronjobs: timeout"}}); got != every {
		t.Errorf("alerts after lists that failed: %q", got)
	}
	// The pod is done, and one of its name in another namespace is not it.
	left := *all
	left.Pods = pods[1:]
	if got := look(&left); got != "CronJob/tidy Deployment/web Job/once ReplicaSet/alone" {
		t.Errorf("alerts once the pod is gone: %q", got)
	}
	if got := look(&protocol.Snapshot{Capabilities: can}); got != "ReplicaSet/alone" {
		t.Errorf("alerts of a cluster with nothing left: %q", got)
	}
}
