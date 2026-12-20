package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/apptarget"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
	"github.com/BerkeKartal/kartal-gozu/internal/suppress"
)

const appsPath = "/api/v1/clusters/demo/appscan"

// appToken is a made-up user's token for a scanned app.
var appToken = "Bearer " + "app-" + "token-0123456789abcdef"

var appScanningAgent = &protocol.Snapshot{Capabilities: []string{protocol.CapabilityAppScan}}

func newAppScanServer() (*store.Store, *Server, *alert.Manager, *settings.Keeper, *bytes.Buffer) {
	st := store.New("demo")
	alerts := alert.NewManager(0, nil)
	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, nil)
	logs := &bytes.Buffer{}
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "demo"},
		Users:       map[string]auth.User{viewerTok: {Name: "ekip", Role: auth.Viewer}, operatorTok: {Name: "nobet", Role: auth.Operator}},
		AdminToken:  adminTok, StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		Alerts: alerts, Suppressions: suppress.New(keeper), AppTargets: apptarget.New(keeper),
	}, st, slog.New(slog.NewTextHandler(logs, nil)))
	return st, s, alerts, keeper, logs
}

func appAlertsOf(m *alert.Manager) []string {
	var out []string
	for _, a := range m.State().Active {
		if a.Kind == alert.AppFinding {
			out = append(out, a.Namespace+" "+a.Object+": "+a.Detail)
		}
	}
	sort.Strings(out)
	return out
}

func waitAppScan(t *testing.T, s *Server, id string) appTargetState {
	t.Helper()
	m := s.cfg.AppTargets
	for range 500 {
		tg, _ := m.Get("demo", id)
		if v := s.targetState(tg, true); !v.Running {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the scan does not finish")
	return appTargetState{}
}

// The apps, their tokens and what scans find in them are for the admins
// of the whole cluster only.
func TestAppScanRoutes(t *testing.T) {
	_, s, _, _, _ := newAppScanServer()
	body := `{"name":"shop","kind":"url","url":"https://shop.example.com/"}`
	for _, c := range []struct {
		method, path, token, body string
		want                      int
	}{
		{"GET", appsPath, viewerTok, "", 403},
		{"GET", appsPath, operatorTok, "", 403},
		{"POST", appsPath + "/targets", operatorTok, body, 403},
		{"GET", appsPath + "/targets/x", operatorTok, "", 403},
		{"PUT", appsPath + "/targets/x", operatorTok, body, 403},
		{"DELETE", appsPath + "/targets/x", operatorTok, "", 403},
		{"POST", appsPath + "/targets/x/scan", operatorTok, "", 403},
		{"GET", appsPath, adminTok, "", 200},
		{"GET", "/api/v1/clusters/nope/appscan", adminTok, "", 404},
		{"GET", appsPath + "/targets/x", adminTok, "", 404},
		{"POST", appsPath + "/targets/x/scan", adminTok, "", 404},
		{"POST", appsPath + "/targets", adminTok, `{"name":"bad name","kind":"url","url":"https://x/"}`, 400},
		{"POST", appsPath + "/targets", adminTok, `{"name":"a","kind":"url","url":"ftp://x/"}`, 400},
		{"POST", appsPath + "/targets", adminTok, `{"name":"a","kind":"service","namespace":"shop","object":"web"}`, 400},
		{"POST", appsPath + "/targets", adminTok, `{"name":"a","kind":"url","url":"https://x/","identities":[{"name":"a","header":"Host","value":"y"}]}`, 400},
		{"POST", appsPath + "/targets", adminTok, `{"name":"a","kind":"url","url":"https://x/","identities":[{"name":"a","header":"Authorization"}]}`, 400},
		{"POST", appsPath + "/targets", adminTok, `{"name":"a","kind":"url","url":"https://x/","everyHours":1000}`, 400},
		{"POST", appsPath + "/targets", adminTok, body, 201},
		{"POST", appsPath + "/targets", adminTok, body, 400}, // the same name again
	} {
		if rec := do(s, c.method, c.path, c.token, c.body); rec.Code != c.want {
			t.Errorf("%s %s %s as %q: %d, want %d (%s)", c.method, c.path, c.body, c.token, rec.Code, c.want, rec.Body)
		}
	}
}

// An app at its largest is taken: as many paths to start at and to leave
// out as there may be, each as long as it may be, and five users with
// tokens of 8 KiB, which an identity provider's tokens come close to.
func TestAppTargetAtItsLargest(t *testing.T) {
	_, s, _, _, _ := newAppScanServer()
	list := func(n int, prefix string) []string {
		out := make([]string, n)
		for i := range out {
			p := prefix + strconv.Itoa(i) + "/"
			out[i] = p + strings.Repeat("a", 500-len(p))
		}
		return out
	}
	var ids []settings.AppIdentity
	for i := range 5 {
		ids = append(ids, settings.AppIdentity{Name: "user" + strconv.Itoa(i), Header: "Authorization", Value: "Bearer " + strings.Repeat("x", 8192-7)})
	}
	body, _ := json.Marshal(settings.AppTarget{Name: "erp", Kind: "url", URL: "https://erp.example.org/",
		Paths: list(apptarget.MaxPaths, "/api/"), Exclude: list(apptarget.MaxExclude, "/api/admin/"), Identities: ids})
	if rec := do(s, "POST", appsPath+"/targets", adminTok, string(body)); rec.Code != 201 {
		t.Errorf("an app of %d bytes: %d %.200s", len(body), rec.Code, rec.Body)
	}
}

// A user's token is kept, and sent to the agent that scans, and to no one
// else: not to the UI, the audit log, the server's log, or another app.
func TestAppTargetTokens(t *testing.T) {
	st, s, _, keeper, logs := newAppScanServer()
	add := `{"name":"shop","kind":"service","namespace":"shop","object":"web","port":8080,"active":true,` +
		`"identities":[{"name":"ayse","header":"Authorization","value":"` + appToken + `"}]}`
	rec := do(s, "POST", appsPath+"/targets", adminTok, add)
	var v appTargetState
	if json.Unmarshal(rec.Body.Bytes(), &v); rec.Code != 201 || len(v.Identities) != 1 || !v.Identities[0].ValueSet || v.ID == "" {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	id := v.ID
	if kept := keeper.Get().AppTargets; len(kept) != 1 || kept[0].Identities[0].Value != appToken || kept[0].By != "admin" {
		t.Fatalf("kept: %+v", kept)
	}
	// Changed without the token, it keeps it.
	change := strings.Replace(add, `"value":"`+appToken+`"`, `"value":""`, 1)
	change = strings.Replace(change, `"active":true`, `"active":false,"paths":["/api/"]`, 1)
	if rec := do(s, "PUT", appsPath+"/targets/"+id, adminTok, change); rec.Code != 200 {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	if kept := keeper.Get().AppTargets[0]; kept.Identities[0].Value != appToken || kept.Active || !slices.Equal(kept.Paths, []string{"/api/"}) {
		t.Errorf("changed: %+v", kept)
	}
	// Moved to another Service without it, it is refused: the token is not
	// sent to another app.
	moved := strings.Replace(change, `"object":"web"`, `"object":"other"`, 1)
	if rec := do(s, "PUT", appsPath+"/targets/"+id, adminTok, moved); rec.Code != 400 || !strings.Contains(rec.Body.String(), "tokens again") {
		t.Errorf("moved without the token: %d %s", rec.Code, rec.Body)
	}
	newToken := "Bearer " + "other-" + "token-9876543210"
	moved = strings.Replace(add, `"object":"web"`, `"object":"other"`, 1)
	moved = strings.Replace(moved, appToken, newToken, 1)
	if rec := do(s, "PUT", appsPath+"/targets/"+id, adminTok, moved); rec.Code != 200 {
		t.Errorf("moved with a token: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "PUT", appsPath+"/targets/"+id, adminTok, add); rec.Code != 200 {
		t.Errorf("moved back: %d %s", rec.Code, rec.Body)
	}

	// The agent gets it.
	st.PutSnapshot("demo", appScanningAgent, time.Now())
	release := make(chan struct{})
	asked := answer(st, protocol.Result{OK: true, Output: `{"target":"http://web.shop.svc:8080/","findings":[]}`}, release)
	if rec := do(s, "POST", appsPath+"/targets/"+id+"/scan", adminTok, ""); rec.Code != 202 {
		t.Fatalf("scan: %d %s", rec.Code, rec.Body)
	}
	cmd := <-asked
	if cmd.Type != protocol.CommandAppScan || cmd.AppScan == nil || cmd.AppScan.Kind != "service" || cmd.AppScan.Name != "web" ||
		len(cmd.AppScan.Identities) != 1 || cmd.AppScan.Identities[0].Value != appToken || !cmd.AppScan.Active {
		t.Fatalf("asked for %+v", cmd.AppScan)
	}
	close(release)
	waitAppScan(t, s, id)

	// No one else does.
	var seen strings.Builder
	for _, path := range []string{appsPath, appsPath + "?findings=true", appsPath + "/targets/" + id, "/api/v1/audit"} {
		seen.WriteString(do(s, "GET", path, adminTok, "").Body.String())
	}
	text, _ := call(t, s, adminTok, "app_scan_findings", map[string]any{"cluster": "demo"})
	seen.WriteString(text)
	seen.WriteString(logs.String())
	for _, secret := range []string{appToken, strings.TrimPrefix(appToken, "Bearer "), newToken} {
		if strings.Contains(seen.String(), secret) {
			t.Errorf("a token was shown: %q", secret)
		}
	}
	if !strings.Contains(seen.String(), `"valueSet":true`) {
		t.Error("the UI is not told the token is kept")
	}
}

func appReport() string {
	b, _ := json.Marshal(protocol.AppScanReport{Target: "http://web.shop.svc:8080/", Requests: 120, Pages: 30, Millis: 900,
		Findings: []protocol.AppFinding{
			{Check: "app-git", Severity: secrets.High, Title: "Git repository published", Path: "/.git/HEAD"},
			{Check: "app-secret", Severity: secrets.Critical, Title: "AWS access key", Path: "/static/app.js?v=3", Masked: "AKIA…(20)", Fingerprint: "ab12"},
			{Check: "app-no-csp", Severity: secrets.Low, Title: "No Content-Security-Policy", Path: "/", Count: 4},
		}})
	return string(b)
}

func TestAppScanFlow(t *testing.T) {
	st, s, alerts, _, _ := newAppScanServer()
	rec := do(s, "POST", appsPath+"/targets", adminTok, `{"name":"shop","kind":"service","namespace":"shop","object":"web","port":8080}`)
	var v appTargetState
	json.Unmarshal(rec.Body.Bytes(), &v)
	id := v.ID
	if rec := do(s, "POST", appsPath+"/targets/"+id+"/scan", adminTok, ""); rec.Code != 409 || !strings.Contains(rec.Body.String(), "KARTAL_APP_SCAN") {
		t.Errorf("an agent not known to scan apps: %d %s", rec.Code, rec.Body)
	}
	st.PutSnapshot("demo", appScanningAgent, time.Now())
	release := make(chan struct{})
	asked := answer(st, protocol.Result{OK: true, Output: appReport()}, release)
	if rec := do(s, "POST", appsPath+"/targets/"+id+"/scan", adminTok, ""); rec.Code != 202 {
		t.Fatalf("scan: %d %s", rec.Code, rec.Body)
	}
	<-asked
	if rec := do(s, "POST", appsPath+"/targets/"+id+"/scan", adminTok, ""); rec.Code != 409 {
		t.Errorf("a second scan while one runs: %d %s", rec.Code, rec.Body)
	}
	close(release)
	v = waitAppScan(t, s, id)
	if v.Error != "" || v.Scanned == nil || v.ScannedBy != "admin" || len(v.Findings) != 3 || v.Requests != 120 ||
		v.Counts["HIGH"] != 1 || v.Counts["CRITICAL"] != 1 || v.Counts["LOW"] != 1 || v.Findings[0].Object != "App/shop/.git/HEAD" {
		t.Fatalf("%+v", v)
	}
	both := []string{"shop App/shop: Git repository published (/.git/HEAD); Secret in an answer: AWS access key (/static/app.js)"}
	if got := appAlertsOf(alerts); !slices.Equal(got, both) {
		t.Errorf("alerts: %q", got)
	}

	// Accepting the published .git takes it out of the alert.
	rec = do(s, "POST", securityPath+"/suppressions", adminTok, `{"check":"app-git","namespace":"shop","object":"App/shop*","reason":"a test copy"}`)
	var x settings.Suppression
	if json.Unmarshal(rec.Body.Bytes(), &x); rec.Code != 201 {
		t.Fatalf("suppress: %d %s", rec.Code, rec.Body)
	}
	if got := appAlertsOf(alerts); !slices.Equal(got, []string{"shop App/shop: Secret in an answer: AWS access key (/static/app.js)"}) {
		t.Errorf("alerts: %q", got)
	}
	var view appScanView
	json.Unmarshal(do(s, "GET", appsPath+"?findings=true&accepted=false", adminTok, "").Body.Bytes(), &view)
	if len(view.Targets) != 1 || len(view.Targets[0].Findings) != 2 || view.Targets[0].Counts["HIGH"] != 0 || len(view.Suppressions) != 1 {
		t.Errorf("view: %+v", view)
	}
	json.Unmarshal(do(s, "GET", appsPath+"?findings=true&severity=CRITICAL&app=shop", adminTok, "").Body.Bytes(), &view)
	if len(view.Targets) != 1 || len(view.Targets[0].Findings) != 1 || view.Targets[0].Findings[0].Check != "app-secret" {
		t.Errorf("narrowed: %+v", view)
	}

	// Renamed, its alert is the new name's; removed, it has none.
	if rec := do(s, "PUT", appsPath+"/targets/"+id, adminTok, `{"name":"store","kind":"service","namespace":"shop","object":"web","port":8080}`); rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	// The acceptance follows it: the .git stays out of the alert.
	if got := appAlertsOf(alerts); !slices.Equal(got, []string{"shop App/store: Secret in an answer: AWS access key (/static/app.js)"}) {
		t.Errorf("alerts after renaming: %q", got)
	}
	view = appScanView{}
	json.Unmarshal(do(s, "GET", appsPath+"?findings=true", adminTok, "").Body.Bytes(), &view)
	if len(view.Suppressions) != 1 || view.Suppressions[0].Object != "App/store*" || view.Targets[0].Counts["HIGH"] != 0 {
		t.Errorf("view after renaming: %+v", view)
	}
	if rec := do(s, "DELETE", appsPath+"/targets/"+id, adminTok, ""); rec.Code != 200 {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	if got := appAlertsOf(alerts); len(got) != 0 {
		t.Errorf("alerts after removing: %q", got)
	}

	var entries []AuditEntry
	json.Unmarshal(do(s, "GET", "/api/v1/audit", adminTok, "").Body.Bytes(), &entries)
	var did []string
	for _, e := range entries {
		if e.Cluster == "demo" {
			did = append(did, e.Action+" "+e.Object)
		}
	}
	want := []string{"remove-app store", "change-app store", "add-suppression app-git/shop/App/shop*", "app-scan shop", "add-app shop"}
	if !slices.Equal(did, want) {
		t.Errorf("audit: %q", did)
	}
}

// The schedule scans each app when it is due, one at a time.
func TestAppScanSchedule(t *testing.T) {
	st, s, _, _, _ := newAppScanServer()
	for _, name := range []string{"a", "b"} {
		if rec := do(s, "POST", appsPath+"/targets", adminTok, `{"name":"`+name+`","kind":"url","url":"https://`+name+`.example.com/","everyHours":6}`); rec.Code != 201 {
			t.Fatal(rec.Body)
		}
	}
	do(s, "POST", appsPath+"/targets", adminTok, `{"name":"manual","kind":"url","url":"https://m.example.com/"}`)
	st.PutSnapshot("demo", appScanningAgent, time.Now())
	asked := answer(st, protocol.Result{OK: true, Output: `{"findings":[]}`}, nil)
	s.scheduleApps(time.Now())
	s.scheduleApps(time.Now()) // one at a time: b waits
	cmd := <-asked
	if cmd.AppScan == nil || cmd.AppScan.URL != "https://a.example.com/" {
		t.Fatalf("asked for %+v", cmd.AppScan)
	}
	var running int
	s.apps.mu.Lock()
	for _, st := range s.apps.of {
		if st.running || st.report != nil {
			running++
		}
	}
	s.apps.mu.Unlock()
	if running != 1 {
		t.Errorf("%d scans started, want 1", running)
	}
}

// A scan that ends after its app was moved, or removed, keeps nothing: it
// tells of what is no longer there.
func TestAppScanOfWhatMoved(t *testing.T) {
	st, s, alerts, _, _ := newAppScanServer()
	st.PutSnapshot("demo", appScanningAgent, time.Now())
	rec := do(s, "POST", appsPath+"/targets", adminTok, `{"name":"shop","kind":"service","namespace":"shop","object":"web","port":8080}`)
	var v appTargetState
	json.Unmarshal(rec.Body.Bytes(), &v)
	id := v.ID
	idle := func() {
		t.Helper()
		for range 500 {
			s.apps.mu.Lock()
			n := len(s.apps.running)
			s.apps.mu.Unlock()
			if n == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the scan does not finish")
	}
	scan := func(meanwhile func()) {
		t.Helper()
		release := make(chan struct{})
		asked := answer(st, protocol.Result{OK: true, Output: appReport()}, release)
		if rec := do(s, "POST", appsPath+"/targets/"+id+"/scan", adminTok, ""); rec.Code != 202 {
			t.Fatalf("scan: %d %s", rec.Code, rec.Body)
		}
		<-asked
		meanwhile()
		close(release)
		idle()
	}

	move := func(object string) {
		t.Helper()
		if rec := do(s, "PUT", appsPath+"/targets/"+id, adminTok, `{"name":"shop","kind":"service","namespace":"shop","object":"`+object+`","port":8080}`); rec.Code != 200 {
			t.Fatalf("move: %d %s", rec.Code, rec.Body)
		}
	}
	scan(func() {})
	if v := waitAppScan(t, s, id); v.Scanned == nil || len(v.Findings) != 3 || len(appAlertsOf(alerts)) != 1 {
		t.Fatalf("the first scan: %+v %q", v, appAlertsOf(alerts))
	}
	move("api")
	if v := waitAppScan(t, s, id); v.Scanned != nil || len(v.Findings) != 0 || len(appAlertsOf(alerts)) != 0 {
		t.Fatalf("moved: %+v %q", v, appAlertsOf(alerts))
	}
	scan(func() {})
	if v := waitAppScan(t, s, id); v.Scanned == nil || len(appAlertsOf(alerts)) != 1 {
		t.Fatalf("scanned where it is: %+v %q", v, appAlertsOf(alerts))
	}
	scan(func() { move("web") })
	tg, _ := s.cfg.AppTargets.Get("demo", id)
	if v := s.targetState(tg, true); v.Scanned != nil || len(v.Findings) != 0 || v.Error != errAppMoved.Error() {
		t.Errorf("moved while scanned: %+v", v)
	}
	if got := appAlertsOf(alerts); len(got) != 0 {
		t.Errorf("alerts of where it was: %q", got)
	}

	scan(func() {
		if rec := do(s, "DELETE", appsPath+"/targets/"+id, adminTok, ""); rec.Code != 200 {
			t.Fatalf("remove: %d %s", rec.Code, rec.Body)
		}
	})
	s.apps.mu.Lock()
	_, kept := s.apps.of[id]
	s.apps.mu.Unlock()
	if kept {
		t.Error("the scan of a removed app is kept")
	}
	if got := appAlertsOf(alerts); len(got) != 0 {
		t.Errorf("alerts of a removed app: %q", got)
	}
}
