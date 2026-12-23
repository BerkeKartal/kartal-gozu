package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

const (
	dbsPath    = "/api/v1/clusters/demo/databases"
	teamAdmTok = "team-admin-token"
	otherTok   = "other-cluster-admin-token"
)

// dbEnv is a server with the databases module, whose cluster has an agent
// that does what do says.
type dbEnv struct {
	t      *testing.T
	st     *store.Store
	s      *Server
	alerts *alert.Manager
	keeper *settings.Keeper
	logs   *bytes.Buffer

	mu    sync.Mutex
	asked []protocol.Command
	do    func(protocol.Command) (any, error)
}

func newDatabaseServer(t *testing.T, on bool, capabilities ...string) *dbEnv {
	t.Helper()
	e := &dbEnv{t: t, st: store.New("demo", "other"), alerts: alert.NewManager(0, nil), logs: &bytes.Buffer{}}
	e.keeper = settings.NewKeeper(context.Background(), settings.Memory{}, nil)
	team, _ := auth.ParseGrant("admin@demo/shop")
	other, _ := auth.ParseGrant("admin@other")
	e.s = New(Config{
		AgentTokens: map[string]string{agentTok: "demo"},
		Users: map[string]auth.User{viewerTok: {Name: "ekip", Role: auth.Viewer}, operatorTok: {Name: "nobet", Role: auth.Operator},
			teamAdmTok: auth.NewUser("lead", []auth.Grant{team}), otherTok: auth.NewUser("elsewhere", []auth.Grant{other})},
		AdminToken: adminTok, StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		Alerts: e.alerts, Settings: e.keeper, Databases: dbtarget.New(e.keeper), Buckets: buckets.New(e.keeper),
	}, e.st, slog.New(slog.NewTextHandler(e.logs, nil)))
	if on {
		if rec := do(e.s, "PUT", "/api/v1/modules/databases", adminTok, `{"on":true}`); rec.Code != 200 {
			t.Fatal(rec.Body)
		}
	}
	if capabilities != nil {
		e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: capabilities}, time.Now())
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for ctx.Err() == nil {
			cmds, _ := e.st.TakeCommands(ctx, "demo", 200*time.Millisecond)
			for _, cmd := range cmds {
				e.mu.Lock()
				e.asked = append(e.asked, cmd)
				do := e.do
				e.mu.Unlock()
				go func() {
					res := protocol.Result{CommandID: cmd.ID, OK: true}
					out, err := do(cmd)
					if err != nil {
						res.OK, res.Error = false, err.Error()
					} else if s, ok := out.(string); ok {
						res.Output = s
					} else {
						b, _ := json.Marshal(out)
						res.Output = string(b)
					}
					e.st.Deliver("demo", res)
				}()
			}
		}
	}()
	return e
}

func (e *dbEnv) answer(f func(protocol.Command) (any, error)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.do = f
}

// ops are what the agent was asked for, since the last call.
func (e *dbEnv) ops() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, c := range e.asked {
		switch {
		case c.Backup != nil:
			s := c.Backup.Op
			for _, p := range c.Backup.Plans {
				s += " " + p.Name
				if p.Paused {
					s += "(paused)"
				}
			}
			out = append(out, s)
		case c.Database != nil:
			out = append(out, c.Database.Op)
		}
	}
	e.asked = nil
	return out
}

func (e *dbEnv) call(method, path, token, body string, want int, into any) string {
	e.t.Helper()
	rec := do(e.s, method, path, token, body)
	if rec.Code != want {
		e.t.Fatalf("%s %s: %d, want %d: %s", method, path, rec.Code, want, rec.Body)
	}
	text := rec.Body.String()
	if into != nil {
		if err := json.Unmarshal([]byte(text), into); err != nil {
			e.t.Fatal(err)
		}
	}
	return text
}

// turn has the server look at the backups at a time, and waits until it did.
func (e *dbEnv) turn(now time.Time) {
	e.t.Helper()
	e.s.scheduleBackups(now)
	for range 500 {
		e.s.backups.mu.Lock()
		running := e.s.backups.get("demo").running
		e.s.backups.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("the look at the backups does not end")
}

func (e *dbEnv) alertsNow() []string {
	var out []string
	for _, a := range e.alerts.State().Active {
		if strings.HasPrefix(a.Object, "Database/") {
			out = append(out, a.Kind+" "+a.Severity+" "+a.Namespace+" "+a.Object+": "+a.Detail)
		}
	}
	sort.Strings(out)
	return out
}

var allDB = []string{protocol.CapabilityDatabases, protocol.CapabilityConsole, protocol.CapabilityBackups, protocol.CapabilityWrite}

const shopDB = `{"name":"shop","namespace":"shop","service":"postgres","port":5432,"database":"shop","user":"kartal","secret":"shop-db","passwordKey":"password","tls":"prefer","console":true,` +
	`"backup":{"enabled":true,"hour":3,"minute":30,"timeZone":"Europe/Istanbul","keepDays":14,"drillDays":7,"endpoint":"https://s3.example.org","bucket":"backups","pathStyle":true,"secret":"bucket"}}`

// All of it is the admins' of the whole cluster, and nobody's while the
// module is off.
func TestDatabaseRoutes(t *testing.T) {
	e := newDatabaseServer(t, false, allDB...)
	e.answer(func(protocol.Command) (any, error) { return "{}", nil })
	routes := []struct{ method, path, body string }{
		{"POST", dbsPath, shopDB}, {"GET", dbsPath + "/shop", ""}, {"PUT", dbsPath + "/shop", shopDB}, {"GET", dbsPath + "/shop/overview", ""},
		{"POST", dbsPath + "/shop/sessions/12/cancel", `{"started":"1.5"}`}, {"POST", dbsPath + "/shop/query", `{"sql":"select 1"}`},
		{"POST", dbsPath + "/shop/backup", ""}, {"POST", dbsPath + "/shop/drill", ""}, {"DELETE", dbsPath + "/orphans/0a1b2c3d", ""}, {"DELETE", dbsPath + "/shop", ""},
	}
	for _, r := range append(routes, struct{ method, path, body string }{"GET", "/api/v1/databases", ""}) {
		if rec := do(e.s, r.method, r.path, adminTok, r.body); rec.Code != 404 || !strings.Contains(rec.Body.String(), "switched off") {
			t.Errorf("%s %s with the module off: %d %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":true}`, 200, nil)
	for _, tok := range []string{viewerTok, operatorTok, teamAdmTok, otherTok, "wrong"} {
		for _, r := range routes {
			if rec := do(e.s, r.method, r.path, tok, r.body); rec.Code != 403 && rec.Code != 401 {
				t.Errorf("%s %s as %s: %d", r.method, r.path, tok, rec.Code)
			}
		}
	}
	want := []int{201, 200, 200, 200, 200, 200, 202, 202, 404, 200}
	for i, r := range routes {
		if rec := do(e.s, r.method, r.path, adminTok, r.body); rec.Code != want[i] {
			t.Errorf("%s %s: %d, want %d: %s", r.method, r.path, rec.Code, want[i], rec.Body)
		}
	}
	// The list has the clusters one is an admin of, and only those.
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	var v databasesView
	e.call("GET", "/api/v1/databases", adminTok, "", 200, &v)
	if len(v.Clusters) != 2 || len(v.Databases) != 1 || !v.Clusters[0].Backups || !v.Clusters[0].Online || v.Clusters[1].Online {
		t.Errorf("list: %+v", v)
	}
	e.call("GET", "/api/v1/databases", otherTok, "", 200, &v)
	if len(v.Clusters) != 1 || v.Clusters[0].Name != "other" || len(v.Databases) != 0 {
		t.Errorf("another cluster's admin sees %+v", v)
	}
	e.call("GET", "/api/v1/databases", teamAdmTok, "", 200, &v)
	if len(v.Clusters) != 0 || len(v.Databases) != 0 {
		t.Errorf("a namespace's admin sees %+v", v)
	}
	for _, body := range []string{`{}`, `x`, strings.Replace(shopDB, `"shop-db"`, `""`, 1), strings.Replace(shopDB, `"name":"shop"`, `"name":"Shop"`, 1), shopDB} {
		if rec := do(e.s, "POST", dbsPath, adminTok, body); rec.Code != 400 {
			t.Errorf("%.60s was taken: %d", body, rec.Code)
		}
	}
	if rec := do(e.s, "POST", "/api/v1/clusters/nope/databases", adminTok, shopDB); rec.Code != 404 {
		t.Errorf("an unknown cluster: %d", rec.Code)
	}
}

// What the agent is not set up for is said, not asked of it.
func TestDatabaseCapabilities(t *testing.T) {
	e := newDatabaseServer(t, true, protocol.CapabilityDatabases)
	e.answer(func(protocol.Command) (any, error) { return "{}", nil })
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	for path, want := range map[string]string{"/shop/query": "KARTAL_DATABASE_CONSOLE", "/shop/backup": "KARTAL_DATABASE_BACKUPS", "/shop/sessions/1/cancel": "KARTAL_ALLOW_WRITE"} {
		if rec := do(e.s, "POST", dbsPath+path, adminTok, `{"sql":"select 1","started":"1"}`); rec.Code != 409 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB}, time.Now())
	e.call("PUT", dbsPath+"/shop", adminTok, strings.Replace(shopDB, `"console":true`, `"console":false`, 1), 200, nil)
	if text := e.call("POST", dbsPath+"/shop/query", adminTok, `{"sql":"select 1"}`, 409, nil); !strings.Contains(text, "switched off in its settings") {
		t.Error(text)
	}
	if ops := e.ops(); len(ops) != 0 {
		t.Errorf("the agent was asked for %q", ops)
	}
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB}, time.Now().Add(-time.Hour))
	if rec := do(e.s, "GET", dbsPath+"/shop/overview", adminTok, ""); rec.Code != 503 {
		t.Errorf("offline: %d", rec.Code)
	}
}

func results(now time.Time, states ...string) []protocol.BackupResult {
	out := []protocol.BackupResult{}
	for i, s := range states {
		at := now.Add(-time.Duration(i)*24*time.Hour - time.Hour)
		r := protocol.BackupResult{Job: "job-" + s, State: s, Started: at}
		if s != "running" {
			end := at.Add(5 * time.Minute)
			r.Finished = &end
		}
		if s == "failed" {
			r.Detail = "dump: connection refused"
		}
		out = append(out, r)
	}
	return out
}

func TestBackupScheduleAndAlerts(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	now := time.Now()
	e.s.cfg.Databases.Now = func() time.Time { return now }
	var saved databaseView
	e.call("POST", dbsPath, adminTok, shopDB, 201, &saved)
	runs, drills, problem := results(now), results(now, "done"), ""
	var mu sync.Mutex
	set := func(r, d []protocol.BackupResult, p string) {
		mu.Lock()
		defer mu.Unlock()
		runs, drills, problem = r, d, p
	}
	e.answer(func(cmd protocol.Command) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		if cmd.Backup.Op != protocol.BackupSync {
			return "job/x started", nil
		}
		st := protocol.BackupStatus{}
		for _, p := range cmd.Backup.Plans {
			st.Plans = append(st.Plans, protocol.BackupState{ID: p.ID, Runs: runs, Drills: drills, Error: problem})
		}
		return st, nil
	})
	at := now
	turn := func(want ...string) {
		t.Helper()
		at = at.Add(backupLookEvery)
		e.ops()
		e.turn(at)
		if got := e.alertsNow(); !slices.Equal(got, want) {
			t.Errorf("alerts: %q, want %q", got, want)
		}
	}
	e.turn(at)
	if ops := e.ops(); !slices.Equal(ops, []string{"sync shop"}) {
		t.Errorf("asked for %q", ops)
	}
	// Nothing changed: it waits its five minutes.
	e.turn(at.Add(time.Minute))
	if ops := e.ops(); len(ops) != 0 {
		t.Errorf("asked again for %q", ops)
	}
	// A new database is given a day.
	turn()
	set(results(now, "failed", "done"), results(now, "done"), "")
	turn("BackupFailed warning shop Database/shop: dump: connection refused")
	set(results(now, "running", "failed", "done"), results(now, "done"), "")
	turn("BackupFailed warning shop Database/shop: dump: connection refused")
	// While one runs it is looked at each turn.
	e.ops()
	e.turn(at.Add(time.Second))
	if ops := e.ops(); len(ops) != 1 {
		t.Errorf("while a backup runs: %q", ops)
	}
	set(results(now, "done", "failed"), results(now, "failed"), "")
	turn("RestoreFailed critical shop Database/shop: dump: connection refused")
	set(results(now, "done"), results(now, "done"), "Secret shop/bucket is not labelled")
	turn("BackupFailed warning shop Database/shop: Secret shop/bucket is not labelled")

	// Late: the last good one is two days old, by its time and not its age.
	last := now.Add(-48 * time.Hour)
	set([]protocol.BackupResult{{Job: "a", State: "done", Started: last, Finished: &last}}, results(now, "done"), "")
	e.keeper.Update(context.Background(), func(s *settings.Settings) error {
		s.Databases[0].Backup.Since = now.Add(-30 * 24 * time.Hour)
		return nil
	})
	e.s.backups.mu.Lock()
	e.s.backups.get("demo").last = map[string]time.Time{}
	e.s.backups.mu.Unlock()
	turn("BackupLate critical shop Database/shop: the last backup is of " + last.UTC().Format("2006-01-02 15:04") + " UTC")
	var v databasesView
	e.call("GET", "/api/v1/databases", adminTok, "", 200, &v)
	if d := v.Databases[0]; !d.Late || !d.Known || d.LastBackup == nil || d.LastDrill == nil || v.Clusters[0].Looked == nil {
		t.Errorf("view: %+v", d)
	}

	// An agent that does not answer leaves the alerts, and is asked again.
	e.answer(func(protocol.Command) (any, error) { return nil, errors.New("the agent may not list CronJobs") })
	turn("BackupLate critical shop Database/shop: the last backup is of " + last.UTC().Format("2006-01-02 15:04") + " UTC")
	e.call("GET", "/api/v1/databases", adminTok, "", 200, &v)
	if v.Clusters[0].Error == "" {
		t.Error("the list does not say what is wrong")
	}

	// Switched off, the alerts end and the CronJobs are paused, once.
	e.answer(func(cmd protocol.Command) (any, error) {
		return protocol.BackupStatus{Plans: []protocol.BackupState{{ID: cmd.Backup.Plans[0].ID}}}, nil
	})
	e.ops()
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":false}`, 200, nil)
	if got := e.alertsNow(); len(got) != 0 {
		t.Errorf("alerts of a module that is off: %q", got)
	}
	for range 3 {
		at = at.Add(backupLookEvery)
		e.turn(at)
	}
	if ops := e.ops(); !slices.Equal(ops, []string{"sync shop(paused)"}) {
		t.Errorf("switched off: %q", ops)
	}
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":true}`, 200, nil)
	e.turn(at.Add(time.Second))
	if ops := e.ops(); !slices.Equal(ops, []string{"sync shop"}) {
		t.Errorf("switched on again: %q", ops)
	}
}

func TestDrillSchedule(t *testing.T) {
	now := time.Now()
	d := settings.Database{ID: "0a1b2c3d", Cluster: "demo", Name: "shop", Backup: settings.DatabaseBackup{Enabled: true, Bucket: "b", DrillDays: 7}}
	for name, c := range map[string]struct {
		runs, drills []protocol.BackupResult
		problem      string
		want         bool
	}{
		"never tried":         {results(now, "done"), nil, "", true},
		"no backup yet":       {results(now, "failed"), nil, "", false},
		"a backup runs":       {results(now, "running", "done"), nil, "", false},
		"tried yesterday":     {results(now, "done"), results(now.Add(-24*time.Hour), "done"), "", false},
		"tried a week ago":    {results(now, "done"), results(now.Add(-7*24*time.Hour), "done"), "", true},
		"failed an hour ago":  {results(now, "done"), results(now, "failed"), "", false},
		"failed a day ago":    {results(now, "done"), results(now.Add(-24*time.Hour), "failed"), "", true},
		"runs":                {results(now, "done"), results(now, "running"), "", false},
		"not set up properly": {results(now, "done"), nil, "x", false},
	} {
		s := &Server{}
		s.backups.get("demo").states[d.ID] = protocol.BackupState{ID: d.ID, Runs: c.runs, Drills: c.drills, Error: c.problem}
		if got := s.drillDue(d, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	s := &Server{}
	s.backups.get("demo").states[d.ID] = protocol.BackupState{Runs: results(now, "done")}
	d.Backup.DrillDays = 0
	if s.drillDue(d, now) {
		t.Error("tried without being asked to")
	}
}

// After a look, a restore that is due is tried.
func TestDrillStarts(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	e.answer(func(cmd protocol.Command) (any, error) {
		if cmd.Backup.Op != protocol.BackupSync {
			return "started", nil
		}
		return protocol.BackupStatus{Plans: []protocol.BackupState{{ID: cmd.Backup.Plans[0].ID, Runs: results(time.Now(), "done")}}}, nil
	})
	e.turn(time.Now())
	for range 200 {
		e.mu.Lock()
		n := len(e.asked)
		e.mu.Unlock()
		if n > 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ops := e.ops(); !slices.Equal(ops, []string{"sync shop", "drill shop"}) {
		t.Errorf("asked for %q", ops)
	}
}

// A restore that is due and cannot even start, as when the agent may not
// make Jobs, is told once that lasts, and ends when one was tried.
func TestDrillThatCannotStart(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	at := time.Now()
	var clock sync.Mutex
	e.s.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return at }
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	var refuse error
	var drills []protocol.BackupResult
	e.answer(func(cmd protocol.Command) (any, error) {
		if cmd.Backup.Op != protocol.BackupSync {
			return "started", refuse
		}
		return protocol.BackupStatus{Plans: []protocol.BackupState{{ID: cmd.Backup.Plans[0].ID, Runs: results(e.s.now(), "done"), Drills: drills}}}, nil
	})
	turn := func(after time.Duration, want ...string) {
		t.Helper()
		clock.Lock()
		at = at.Add(after)
		now := at
		clock.Unlock()
		if ci, _ := e.st.Cluster("demo"); ci.Snapshot != nil {
			e.st.PutSnapshot("demo", ci.Snapshot, now)
		}
		e.turn(now)
		// The restore is asked for after the look.
		asked := len(drills) > 0
		for i := 0; i < 400 && !asked; i++ {
			time.Sleep(5 * time.Millisecond)
			e.s.backups.mu.Lock()
			noted := len(e.s.backups.get("demo").untried) > 0
			e.s.backups.mu.Unlock()
			asked = noted && slices.Contains(e.ops(), "drill shop")
		}
		if got := e.alertsNow(); !slices.Equal(got, want) {
			t.Errorf("alerts: %q, want %q", got, want)
		}
	}
	refuse = errors.New("the agent may not make Jobs")
	from := at.UTC().Format("2006-01-02 15:04")
	turn(0)
	turn(10 * time.Minute)
	turn(55*time.Minute, "RestoreFailed warning shop Database/shop: a restore cannot be tried since "+from+" UTC: the agent may not make Jobs")
	var v databaseView
	if e.call("GET", dbsPath+"/shop", adminTok, "", 200, &v); !strings.HasSuffix(v.Untried, "the agent may not make Jobs") {
		t.Errorf("the page says %q", v.Untried)
	}
	// Tried by hand.
	drills = results(at.Add(3*time.Hour), "done")
	turn(4 * time.Hour)
}

// Settings that could not be read say nothing of what CronJobs there
// should be.
type brokenStore struct{ settings.Memory }

func (brokenStore) Load(context.Context) (settings.Settings, error) {
	return settings.Settings{}, errors.New("away")
}

func TestNoBackupsWithoutSettings(t *testing.T) {
	st := store.New("demo")
	keeper := settings.NewKeeper(context.Background(), brokenStore{}, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if keeper.LoadError() == "" {
		t.Fatal("the settings were read")
	}
	s := New(Config{AdminToken: adminTok, StaleAfter: time.Minute, CommandTimeout: time.Second, Settings: keeper, Databases: dbtarget.New(keeper)}, st, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB}, time.Now())
	s.scheduleBackups(time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if cmds, _ := st.TakeCommands(ctx, "demo", 150*time.Millisecond); len(cmds) != 0 {
		t.Errorf("asked for %+v", cmds)
	}
}

func TestDatabaseRemove(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	e.answer(func(protocol.Command) (any, error) { return nil, errors.New("forbidden") })
	if text := e.call("DELETE", dbsPath+"/shop", adminTok, "", 502, nil); !strings.Contains(text, "nothing was removed") {
		t.Error(text)
	}
	e.call("GET", dbsPath+"/shop", adminTok, "", 200, nil)
	// While the agent is away the CronJob stays, and that is said.
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB}, time.Now().Add(-time.Hour))
	if text := e.call("DELETE", dbsPath+"/shop", adminTok, "", 200, nil); !strings.Contains(text, "still in the cluster") {
		t.Error(text)
	}
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB}, time.Now())
	left := protocol.BackupOrphan{ID: "0a1b2c3d", Namespace: "shop", CronJob: "kartal-backup-shop"}
	e.answer(func(cmd protocol.Command) (any, error) {
		if cmd.Backup.Op == protocol.BackupRemove {
			return "1 CronJobs deleted", nil
		}
		return protocol.BackupStatus{Orphans: []protocol.BackupOrphan{left}}, nil
	})
	e.turn(time.Now())
	var v databasesView
	e.call("GET", "/api/v1/databases", adminTok, "", 200, &v)
	if len(v.Clusters[0].Orphans) != 1 || v.Clusters[0].Orphans[0] != left {
		t.Fatalf("left over: %+v", v.Clusters[0])
	}
	e.call("DELETE", dbsPath+"/orphans/0a1b2c3e", adminTok, "", 404, nil)
	e.call("DELETE", dbsPath+"/orphans/0a1b2c3d", adminTok, "", 200, nil)
	v = databasesView{}
	e.call("GET", "/api/v1/databases", adminTok, "", 200, &v)
	if len(v.Clusters[0].Orphans) != 0 {
		t.Errorf("still left over: %+v", v.Clusters[0])
	}
}

// The audit log says who did what; it holds no value of a statement, and
// neither does what MCP gets.
func TestDatabaseAudit(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	e.answer(func(cmd protocol.Command) (any, error) {
		switch cmd.Database.Op {
		case protocol.DatabaseTerminate:
			return "session 12 (app@shop, web) was ended", nil
		case protocol.DatabaseQuery:
			if strings.Contains(cmd.Database.SQL, "bad") {
				return nil, errors.New(`invalid input syntax for type integer: "ayse@example.org"`)
			}
			return protocol.DatabaseRows{Columns: []string{"a"}, Rows: [][]*string{}}, nil
		}
		return protocol.DatabaseOverview{Sessions: []protocol.DatabaseSession{{PID: 1, Query: "select 'ayse@example.org', 42"}},
			Statements: []protocol.DatabaseStatement{{Query: "select $1"}}}, nil
	})
	e.call("POST", dbsPath+"/shop/sessions/12/terminate", adminTok, `{"started":"1.5"}`, 200, nil)
	e.call("POST", dbsPath+"/shop/query", adminTok, `{"sql":"select * from users where mail = 'ayse@example.org' and id = 4411"}`, 200, nil)
	if text := e.call("POST", dbsPath+"/shop/query", adminTok, `{"sql":"select 'bad ayse@example.org'"}`, 502, nil); !strings.Contains(text, "ayse@example.org") {
		t.Errorf("who asked is not told what is wrong: %s", text)
	}
	var entries []AuditEntry
	audit := e.call("GET", "/api/v1/audit", operatorTok, "", 200, &entries)
	var did []string
	for _, x := range entries {
		if x.Cluster == "demo" {
			did = append(did, x.Action+" "+x.Object+" "+x.Detail+" "+x.Error)
		}
	}
	want := []string{"database-query shop select '?' the statement failed", "database-query shop select * from users where mail = '?' and id = ? ",
		"terminate-session shop session 12 (app@shop, web) was ended ", "add-database shop shop/postgres:5432/shop, Secret shop-db, backed up at 03:30 Europe/Istanbul to backups, kept 14 days, with the console "}
	if !slices.Equal(did, want) {
		t.Errorf("audit: %q", did)
	}
	if strings.Contains(audit+e.logs.String(), "ayse@") || strings.Contains(e.logs.String(), "4411") {
		t.Error("a statement's values are in the audit log or the server's log")
	}
	if text := e.call("GET", dbsPath+"/shop/overview", adminTok, "", 200, nil); !strings.Contains(text, "ayse@example.org") {
		t.Error("the UI does not get the statements")
	}
	text, failed := call(t, e.s, adminTok, "database_overview", map[string]any{"cluster": "demo", "database": "shop"})
	if failed || strings.Contains(text, "ayse@") || strings.Contains(text, "42") || !strings.Contains(text, "select '?', ?") || !strings.Contains(text, "select $1") {
		t.Errorf("MCP: %s", text)
	}
	if text, failed := call(t, e.s, operatorTok, "list_databases", nil); !failed {
		t.Errorf("an operator listed the databases: %s", text)
	}
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":false}`, 200, nil)
	if text, failed := call(t, e.s, adminTok, "list_databases", nil); !failed || !strings.Contains(text, "switched off") {
		t.Errorf("with the module off: %s", text)
	}
}

// ---------------------------------------------------------------- modules

func TestModules(t *testing.T) {
	e := newDatabaseServer(t, false, allDB...)
	var v modulesView
	e.call("GET", "/api/v1/modules", adminTok, "", 200, &v)
	want := []moduleView{{Name: "registry"}, {Name: "logs"}, {Name: "databases", Installed: true, Clusters: []string{"demo"}, All: 2},
		{Name: "buckets", Installed: true, All: 2}}
	b, _ := json.Marshal(v.Modules)
	if w, _ := json.Marshal(want); string(b) != string(w) {
		t.Errorf("modules: %s", b)
	}
	for _, tok := range []string{viewerTok, operatorTok, teamAdmTok, otherTok} {
		if rec := do(e.s, "PUT", "/api/v1/modules/databases", tok, `{"on":true}`); rec.Code != 403 {
			t.Errorf("switched by %s: %d", tok, rec.Code)
		}
		if rec := do(e.s, "GET", "/api/v1/modules", tok, ""); rec.Code != 403 {
			t.Errorf("listed by %s: %d", tok, rec.Code)
		}
	}
	e.call("PUT", "/api/v1/modules/registry", adminTok, `{"on":true}`, 409, nil)
	e.call("PUT", "/api/v1/modules/nope", adminTok, `{"on":true}`, 404, nil)
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{}`, 400, nil)
	var me struct{ Registry, Logs, Databases, Modules bool }
	e.call("GET", "/api/v1/me", adminTok, "", 200, &me)
	if me.Databases || !me.Modules {
		t.Errorf("me: %+v", me)
	}
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":true}`, 200, nil)
	e.call("GET", "/api/v1/me", adminTok, "", 200, &me)
	if !me.Databases {
		t.Error("the UI is not told that the module is on")
	}
	var entries []AuditEntry
	e.call("GET", "/api/v1/audit", adminTok, "", 200, &entries)
	if len(entries) != 1 || entries[0].Action != "module-on" || entries[0].Object != "databases" {
		t.Errorf("audit: %+v", entries)
	}
}

// People see that the CronJobs are paused, or that a database's backups
// are looked at, without waiting for the server's next turn.
func TestDatabasesActAtOnce(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.answer(func(cmd protocol.Command) (any, error) {
		st := protocol.BackupStatus{Plans: []protocol.BackupState{}}
		for _, p := range cmd.Backup.Plans {
			st.Plans = append(st.Plans, protocol.BackupState{ID: p.ID})
		}
		return st, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.s.Watch(ctx)
	soon := func(want string) {
		t.Helper()
		var got []string
		for range 400 {
			if got = append(got, e.ops()...); slices.Contains(got, want) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("not asked for %q within 2 s, but for %q", want, got)
	}
	e.call("POST", "/api/v1/clusters/demo/databases", adminTok, shopDB, 201, nil)
	soon("sync shop")
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":false}`, 200, nil)
	soon("sync shop(paused)")
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":true}`, 200, nil)
	soon("sync shop")
}

// Switched off, the registry's module is gone from the UI, MCP and the
// alerts; docker still signs in, and the registry still learns which
// images run.
func TestRegistryModule(t *testing.T) {
	e := newRegEnv(t)
	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, nil)
	e.srv.cfg.Settings = keeper
	sign := func() int {
		req, _ := http.NewRequest("GET", e.public.URL+"/v2/", nil)
		req.SetBasicAuth("boss", bossTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	before := sign()
	if code, b := e.call("GET", "/api/v1/registry/projects", bossTok, ""); code != 200 {
		t.Fatalf("projects: %d %s", code, b)
	}
	if err := keeper.SetModule(context.Background(), "registry", false); err != nil {
		t.Fatal(err)
	}
	if code, b := e.call("GET", "/api/v1/registry/projects", bossTok, ""); code != 404 || !strings.Contains(string(b), "switched off") {
		t.Errorf("projects, switched off: %d %s", code, b)
	}
	if after := sign(); after != before {
		t.Errorf("docker signs in with %d, was %d", after, before)
	}
	for _, p := range []struct{ method, path string }{{"POST", "authorize"}, {"GET", "running"}, {"POST", "events"}} {
		if code, b := e.call(p.method, "/api/v1/registry/"+p.path, "", "{}"); strings.Contains(string(b), "switched off") {
			t.Errorf("%s: %d %s", p.path, code, b)
		}
	}
	for _, p := range []struct{ method, path string }{{"GET", "events"}, {"GET", "authorize/x"}, {"GET", "running/x"}} {
		if code, _ := e.call(p.method, "/api/v1/registry/"+p.path, bossTok, ""); code != 404 && code != 405 {
			t.Errorf("%s %s: %d", p.method, p.path, code)
		}
	}
	if text, failed := call(t, e.srv, bossTok, "list_registry_projects", nil); !failed || !strings.Contains(text, "switched off") {
		t.Errorf("MCP: %s", text)
	}
	var me struct{ Registry bool }
	_, b := e.call("GET", "/api/v1/me", bossTok, "")
	if json.Unmarshal(b, &me); me.Registry {
		t.Error("the UI shows a registry that is switched off")
	}
	keeper.SetModule(context.Background(), "registry", true)
	if code, _ := e.call("GET", "/api/v1/registry/projects", bossTok, ""); code != 200 {
		t.Errorf("switched on again: %d", code)
	}
}

// Backups that can no longer be looked at are an alert themselves, once
// that lasts: one that fails then is told by no one.
func TestBackupsThatCannotBeLookedAt(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	at := time.Now()
	var clock sync.Mutex
	e.s.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return at }
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	well := func(cmd protocol.Command) (any, error) {
		return protocol.BackupStatus{Plans: []protocol.BackupState{{ID: cmd.Backup.Plans[0].ID, Runs: results(e.s.now(), "done"), Drills: results(e.s.now(), "done")}}}, nil
	}
	turn := func(after time.Duration, want ...string) {
		t.Helper()
		clock.Lock()
		at = at.Add(after)
		now := at
		clock.Unlock()
		// The agent goes on sending snapshots.
		if ci, _ := e.st.Cluster("demo"); ci.Snapshot != nil {
			e.st.PutSnapshot("demo", ci.Snapshot, now)
		}
		e.turn(now)
		if got := e.alertsNow(); !slices.Equal(got, want) {
			t.Errorf("alerts: %q, want %q", got, want)
		}
	}
	broken := func(protocol.Command) (any, error) { return nil, errors.New("the agent may not list CronJobs") }
	since := func() string { return at.UTC().Format("2006-01-02 15:04") + " UTC: " }

	// From the start: no state of any backup is known.
	e.answer(broken)
	turn(0)
	from := since()
	turn(50 * time.Minute)
	turn(10*time.Minute, "BackupLate warning shop Database/shop: the backups cannot be looked at since "+from+"the agent may not list CronJobs")
	e.answer(well)
	turn(5 * time.Minute)

	// The agent was set up anew, without the backups.
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: []string{protocol.CapabilityDatabases}}, at)
	turn(5 * time.Minute)
	from = since()
	blind := "the backups cannot be looked at since " + from + errNoBackups.Error()
	turn(time.Hour, "BackupLate warning shop Database/shop: "+blind)
	e.s.backups.mu.Lock()
	last := e.s.backups.get("demo").last[e.keeper.Get().Databases[0].ID]
	e.s.backups.mu.Unlock()
	turn(26*time.Hour, "BackupLate critical shop Database/shop: the last backup is of "+last.UTC().Format("2006-01-02 15:04")+" UTC as far as is known; "+blind)

	// A database that is not backed up needs no one to look.
	e.call("PUT", dbsPath+"/shop", adminTok, strings.Replace(shopDB, `"enabled":true`, `"enabled":false`, 1), 200, nil)
	turn(time.Hour)
	turn(2 * time.Hour)
}

// The alerts kept over a restart are neither ended nor told anew by a
// change made before the agent said how the backups are.
func TestBackupAlertsAreKeptUntilTheFirstLook(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.answer(func(protocol.Command) (any, error) { return "", nil })
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	e.alerts.ObserveDatabases("demo", []alert.Alert{{Kind: alert.BackupFailed, Severity: "warning", Namespace: "shop", Object: "Database/shop", Detail: "dump: disk full"}}, nil, time.Now())
	e.call("PUT", dbsPath+"/shop", adminTok, shopDB, 200, nil)
	if got := e.alertsNow(); len(got) != 1 {
		t.Errorf("alerts after a change before the first look: %q", got)
	}
	e.call("PUT", dbsPath+"/shop", adminTok, strings.Replace(shopDB, `"enabled":true`, `"enabled":false`, 1), 200, nil)
	if got := e.alertsNow(); len(got) != 0 {
		t.Errorf("alerts of a database whose backups are off: %q", got)
	}
}
