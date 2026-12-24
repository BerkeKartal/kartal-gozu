package agent

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/pg/pgtest"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

var shopPassword = "db-" + "password-0123456789"

var dbLabel = map[string]string{protocol.DatabaseLabel: "true"}

func shopTarget() protocol.DatabaseTarget {
	return protocol.DatabaseTarget{Namespace: "shop", Service: "postgres", Port: 5432, Database: "shop", User: "kartal", Secret: "shop-db", PasswordKey: "password", TLS: "prefer"}
}

// databaseAgent is an executor whose cluster has a labelled Secret and a
// PostgreSQL server, which it reaches at whatever address it connects to.
func databaseAgent(t *testing.T, sample *pgtest.Sample) (*Executor, *fakekube.Server, *pgtest.Server, *[]string) {
	t.Helper()
	f, k := NewFakeKube(t)
	f.PutSecret("shop", "shop-db", dbLabel, map[string]string{"password": shopPassword, "username": "kartal"})
	srv := &pgtest.Server{User: "kartal", Password: shopPassword, Answer: sample.Answer}
	host, port, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	var mu sync.Mutex
	dialed := &[]string{}
	e := &Executor{Kube: k, AllowDatabases: true, AllowConsole: true, AllowBackups: true, AllowWrite: true,
		NetCheckNamespace: "kartal-gozu", NetCheckImage: "registry.example.org/kartal-gozu:1",
		DatabaseDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			*dialed = append(*dialed, addr)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(host, itoa(port)))
		}}
	return e, f, srv, dialed
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func runDatabase(e *Executor, req protocol.DatabaseRequest) protocol.Result {
	return e.Run(context.Background(), protocol.Command{Type: protocol.CommandDatabase, Database: &req})
}

func TestDatabaseOverview(t *testing.T) {
	e, _, srv, dialed := databaseAgent(t, &pgtest.Sample{})
	res := runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: shopTarget(), Op: protocol.DatabaseOverviewOp})
	if !res.OK {
		t.Fatal(res.Error)
	}
	var v protocol.DatabaseOverview
	if err := json.Unmarshal([]byte(res.Output), &v); err != nil {
		t.Fatal(err)
	}
	if v.Major != 17 || !strings.HasPrefix(v.Version, "PostgreSQL 17.6") || v.MaxConnections != 200 || v.User != "kartal" || v.Superuser || !v.SeesAll ||
		len(v.Skipped) != 0 || v.StatementsOff != "" {
		t.Errorf("server: %+v", v)
	}
	if len(v.Databases) != 3 || v.Databases[0].Name != "shop" || *v.Databases[0].Bytes != 48318382080 || len(v.Tables) != 4 || v.Tables[2].Vacuumed != nil ||
		len(v.Statements) != 6 || v.Statements[0].Mean != 40042.3 || len(v.Replicas) != 1 || *v.Replicas[0].Lag != 1.42 || len(v.Slots) != 2 {
		t.Errorf("parts: %+v", v)
	}
	s := v.Sessions[0]
	if s.PID != 4711 || len(s.BlockedBy) != 1 || s.BlockedBy[0] != 4702 || s.WaitsFor != "ShareLock · transactionid" || s.Started != pgtest.SampleStarted(4711) ||
		*s.QueryAge != 42.7 || v.Sessions[1].WaitsFor != "ExclusiveLock · stock" || v.Sessions[5].XactAge != nil {
		t.Errorf("sessions: %+v", v.Sessions)
	}
	if (*dialed)[0] != "postgres.shop.svc:5432" {
		t.Errorf("connected to %v", *dialed)
	}
	// Each look has a transaction that cannot write, and nothing is set
	// for longer: a pooler would give it to an app.
	open := false
	for _, sql := range srv.Log() {
		switch {
		case strings.HasPrefix(sql, "BEGIN TRANSACTION READ ONLY; SET LOCAL"):
			open = true
		case sql == "ROLLBACK":
			open = false
		case !open:
			t.Errorf("outside a transaction: %s", sql)
		}
		for _, part := range strings.Split(sql, ";") {
			if p := strings.TrimSpace(part); strings.HasPrefix(p, "SET ") && !strings.HasPrefix(p, "SET LOCAL ") {
				t.Errorf("set for the session: %s", p)
			}
		}
	}
	if strings.Contains(res.Output, shopPassword) || strings.Contains(res.Output, pgtest.SampleSecret) || !strings.Contains(res.Output, "LOGIN PASSWORD '?'") {
		t.Error("the overview holds a password")
	}
}

// An older server names the times of pg_stat_statements otherwise; one
// without it, or a part that fails, leaves the rest.
func TestDatabaseOverviewWithoutParts(t *testing.T) {
	overview := func(sample *pgtest.Sample, fail string) protocol.DatabaseOverview {
		e, _, srv, _ := databaseAgent(t, sample)
		answer := srv.Answer
		srv.Answer = func(sql string, args []string, simple bool) pgtest.Reply {
			if fail != "" && strings.Contains(sql, "kartal-gozu: "+fail+" ") {
				return pgtest.Reply{Error: "permission denied for it", Code: "42501"}
			}
			return answer(sql, args, simple)
		}
		res := runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: shopTarget(), Op: protocol.DatabaseOverviewOp})
		var v protocol.DatabaseOverview
		if err := json.Unmarshal([]byte(res.Output), &v); err != nil {
			t.Fatal(res.Error, err)
		}
		return v
	}
	if v := overview(&pgtest.Sample{Major: 12}, ""); len(v.Statements) != 6 || len(v.Skipped) != 0 {
		t.Errorf("version 12: %d statements, skipped %v", len(v.Statements), v.Skipped)
	}
	if v := overview(&pgtest.Sample{NoStatements: true}, ""); v.StatementsOff != "missing" || len(v.Tables) != 4 {
		t.Errorf("without pg_stat_statements: %+v", v)
	}
	if v := overview(&pgtest.Sample{}, "slots"); len(v.Skipped) != 1 || !strings.HasPrefix(v.Skipped[0], "slots: ") || len(v.Tables) != 4 || len(v.Slots) != 0 {
		t.Errorf("slots refused: %+v", v)
	}
	e, _, _, _ := databaseAgent(t, &pgtest.Sample{Major: 9})
	if res := runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: shopTarget(), Op: protocol.DatabaseOverviewOp}); res.OK || !strings.Contains(res.Error, "older than 10") {
		t.Errorf("version 9: %+v", res)
	}
}

// Only a Secret that says so is used, and only in the namespaces the agent
// looks at.
func TestDatabaseSecrets(t *testing.T) {
	e, f, srv, dialed := databaseAgent(t, &pgtest.Sample{})
	f.PutSecret("shop", "other", nil, map[string]string{"password": shopPassword})
	f.PutSecret("shop", "no", map[string]string{protocol.DatabaseLabel: "false"}, map[string]string{"password": shopPassword})
	f.PutSecret("shop", "newline", dbLabel, map[string]string{"password": "wrong-" + "one\n"})
	ask := func(change func(*protocol.DatabaseTarget)) protocol.Result {
		tg := shopTarget()
		change(&tg)
		return runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: tg, Op: protocol.DatabaseOverviewOp})
	}
	for _, c := range []struct {
		name, want string
		change     func(*protocol.DatabaseTarget)
	}{
		{"unlabelled", "is not labelled kartal-gozu.io/database=true", func(t *protocol.DatabaseTarget) { t.Secret = "other" }},
		{"labelled false", "is not labelled", func(t *protocol.DatabaseTarget) { t.Secret = "no" }},
		{"missing", "does not exist", func(t *protocol.DatabaseTarget) { t.Secret = "nope" }},
		{"no such key", "has no key pass", func(t *protocol.DatabaseTarget) { t.PasswordKey = "pass" }},
		{"another namespace's", "does not exist", func(t *protocol.DatabaseTarget) { t.Namespace = "elsewhere" }},
		{"bad service", "invalid Service name", func(t *protocol.DatabaseTarget) { t.Service = "postgres.evil.example.org" }},
		{"bad port", "port", func(t *protocol.DatabaseTarget) { t.Port = 0 }},
	} {
		if res := ask(c.change); res.OK || !strings.Contains(res.Error, c.want) {
			t.Errorf("%s: %+v, want %q", c.name, res, c.want)
		}
	}
	if len(*dialed) != 0 {
		t.Errorf("connected to %v before the Secret was seen to be allowed", *dialed)
	}
	res := ask(func(t *protocol.DatabaseTarget) { t.Secret = "newline" })
	if res.OK || !strings.Contains(res.Error, "line break") || strings.Contains(res.Error, "wrong-one") {
		t.Errorf("a password with a line break: %+v", res)
	}
	// A Secret for a bucket is not one for a database.
	f.PutSecret("shop", "bucket", bucketLabel, map[string]string{"password": shopPassword})
	if res := ask(func(t *protocol.DatabaseTarget) { t.Secret = "bucket" }); res.OK || !strings.Contains(res.Error, "not labelled "+protocol.DatabaseLabel) {
		t.Errorf("a bucket's Secret: %+v", res)
	}
	e.Namespaces = []string{"team"}
	if res := ask(func(*protocol.DatabaseTarget) {}); res.OK || !strings.Contains(res.Error, "outside this agent's scope") {
		t.Errorf("outside its namespaces: %+v", res)
	}
	e.Namespaces, e.AllowDatabases = nil, false
	n := len(srv.Log())
	if res := ask(func(*protocol.DatabaseTarget) {}); res.OK || !strings.Contains(res.Error, "KARTAL_DATABASES") || len(srv.Log()) != n {
		t.Errorf("switched off: %+v", res)
	}
}

func TestDatabaseSessions(t *testing.T) {
	e, _, _, _ := databaseAgent(t, &pgtest.Sample{})
	signal := func(op string, pid int, started string) protocol.Result {
		return runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: shopTarget(), Op: op, PID: pid, Started: started})
	}
	if res := signal("terminate", 4702, pgtest.SampleStarted(4702)); !res.OK || res.Output != "session 4702 (shop_app@shop, orders-worker, 10.1.7.4) was ended" {
		t.Errorf("terminate: %+v", res)
	}
	// It is gone, and a new session may have its PID.
	if res := signal("terminate", 4702, pgtest.SampleStarted(4702)); res.OK || !strings.Contains(res.Error, "has ended already") {
		t.Errorf("again: %+v", res)
	}
	if res := signal("cancel", 4688, "1766400000.5"); res.OK || !strings.Contains(res.Error, "has ended already") {
		t.Errorf("another session with that PID: %+v", res)
	}
	for _, started := range []string{"", "x", "1; drop table orders"} {
		if res := signal("cancel", 4688, started); res.OK {
			t.Errorf("started %q was taken", started)
		}
	}
	if res := signal("cancel", 4688, pgtest.SampleStarted(4688)); !res.OK || !strings.HasPrefix(res.Output, "the statement of session 4688 (reporting@shop") {
		t.Errorf("cancel: %+v", res)
	}
	e.AllowWrite = false
	if res := signal("cancel", 4730, pgtest.SampleStarted(4730)); res.OK || !strings.Contains(res.Error, "KARTAL_ALLOW_WRITE") {
		t.Errorf("without write: %+v", res)
	}
}

func TestDatabaseConsole(t *testing.T) {
	e, _, srv, _ := databaseAgent(t, &pgtest.Sample{})
	query := func(sql string) protocol.Result {
		return runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: shopTarget(), Op: protocol.DatabaseQuery, SQL: sql})
	}
	for _, sql := range []string{"select * from orders", " -- all of them\n /* of /* them */ all */ (SELECT 1)", "WITH x AS (SELECT 1) TABLE x", "explain select 1", "SHOW work_mem", "values (1)"} {
		res := query(sql)
		var v protocol.DatabaseRows
		if json.Unmarshal([]byte(res.Output), &v); !res.OK || len(v.Columns) != 4 || len(v.Rows) != 4 || v.Rows[3][3] != nil || *v.Rows[0][1] != "4411" {
			t.Errorf("%s: %+v", sql, res)
		}
	}
	log := srv.Log()
	if n := len(log); !strings.HasPrefix(log[n-3], "BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout") || log[n-1] != "ROLLBACK" {
		t.Errorf("the console's transaction: %q", log[max(0, len(log)-3):])
	}
	n := len(srv.Log())
	for _, sql := range []string{"", "delete from orders", "COPY orders TO PROGRAM 'sh'", "set role postgres", "do $$ begin end $$", "commit", "/* select", "-- select 1", "select" + strings.Repeat(" ", maxSQL)} {
		if res := query(sql); res.OK {
			t.Errorf("%.40q was run", sql)
		}
	}
	if len(srv.Log()) != n {
		t.Error("a refused statement reached the server")
	}

	// A superuser reaches the server's files and programs through functions
	// that a transaction that cannot write lets run.
	e, _, srv, _ = databaseAgent(t, &pgtest.Sample{Superuser: true})
	if res := query("select pg_read_file('/etc/passwd')"); res.OK || !strings.Contains(res.Error, "superuser") {
		t.Errorf("as a superuser: %+v", res)
	}
	for _, sql := range srv.Log() {
		if strings.Contains(sql, "pg_read_file") {
			t.Error("the superuser's statement was run")
		}
	}
	// Nor does it stop ending sessions, which an agent that may change
	// nothing must not do.
	for _, may := range []bool{true, false} {
		e, _, srv, _ = databaseAgent(t, &pgtest.Sample{NoSignal: !may})
		e.AllowWrite = false
		res := query("select pg_terminate_backend(4702)")
		if res.OK == may || may && !strings.Contains(res.Error, "pg_signal_backend") {
			t.Errorf("without writes, a user that may signal %v: %+v", may, res)
		}
		if ran := slices.ContainsFunc(srv.Log(), func(sql string) bool { return strings.HasPrefix(sql, "select pg_terminate") }); ran == may {
			t.Errorf("a user that may signal %v: ran %v", may, ran)
		}
	}
	e.AllowConsole = false
	if res := query("select 1"); res.OK || !strings.Contains(res.Error, "KARTAL_DATABASE_CONSOLE") {
		t.Errorf("switched off: %+v", res)
	}
}

// What is asked every few minutes is the part about the replicas alone.
func TestDatabaseReplication(t *testing.T) {
	e, _, srv, _ := databaseAgent(t, &pgtest.Sample{Lag: 77.5})
	ask := func() (v protocol.DatabaseReplication) {
		t.Helper()
		res := runDatabase(e, protocol.DatabaseRequest{DatabaseTarget: shopTarget(), Op: protocol.DatabaseReplicationOp})
		if !res.OK {
			t.Fatal(res.Error)
		}
		if err := json.Unmarshal([]byte(res.Output), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := ask()
	if v.Replica || v.ReplayLag != nil || !v.SeesAll || len(v.Replicas) != 1 || v.Replicas[0].Name != "shop-replica-1" || *v.Replicas[0].Lag != 77.5 || v.Replicas[0].Logical || v.Replicas[0].WALOnly {
		t.Errorf("%+v", v)
	}
	srv.Answer = func(sql string, args []string, simple bool) pgtest.Reply {
		switch {
		case strings.Contains(sql, "kartal-gozu: replication"):
			return pgtest.Reply{Columns: []string{"a", "b", "c"}, Rows: [][]any{{"t", "12.25", "f"}}, Tag: "SELECT 1"}
		case strings.Contains(sql, "kartal-gozu: replicas"):
			// Without pg_monitor, a server says who, and no more.
			return pgtest.Reply{Columns: make([]string, 8), Rows: [][]any{{"cdc", nil, nil, nil, nil, nil, "t", nil},
				{"pg_receivewal", "10.0.0.9", "streaming", "async", nil, nil, "f", "t"}}, Tag: "SELECT 2"}
		}
		return (&pgtest.Sample{}).Answer(sql, args, simple)
	}
	if v = ask(); !v.Replica || *v.ReplayLag != 12.25 || v.SeesAll || !v.Replicas[0].Logical || v.Replicas[0].Lag != nil || v.Replicas[0].WALOnly || !v.Replicas[1].WALOnly {
		t.Errorf("%+v", v)
	}
}
