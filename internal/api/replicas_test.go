package api

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// replicaTurn has the server look at the replicas at a time, and waits
// until it did. It tells whether it looked.
func (e *dbEnv) replicaTurn(now time.Time) bool {
	e.t.Helper()
	e.ops()
	e.s.scheduleReplicas(now)
	for range 500 {
		e.s.replicas.mu.Lock()
		running := e.s.replicas.of["demo"].running
		e.s.replicas.mu.Unlock()
		if !running {
			// The alerts are observed right after.
			time.Sleep(20 * time.Millisecond)
			return slices.Contains(e.ops(), protocol.DatabaseReplicationOp)
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("the look at the replicas does not end")
	return false
}

func lag(s float64) *float64 { return &s }

func TestReplicaAlerts(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	var mu sync.Mutex
	said := protocol.DatabaseReplication{SeesAll: true}
	var fails error
	say := func(err error, rs ...protocol.DatabaseReplica) {
		mu.Lock()
		defer mu.Unlock()
		said.Replicas, fails = rs, err
	}
	e.answer(func(c protocol.Command) (any, error) {
		mu.Lock()
		defer mu.Unlock()
		if c.Database == nil {
			return protocol.BackupStatus{}, nil
		}
		return said, fails
	})
	watched := strings.Replace(shopDB, `"console":true,`, `"console":true,"replicas":2,"lagSeconds":300,`, 1)
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	now := time.Now()
	if e.replicaTurn(now) {
		t.Error("a database that is not watched was asked")
	}
	e.call("PUT", dbsPath+"/shop", adminTok, watched, 200, nil)

	a := protocol.DatabaseReplica{Name: "shop-1", State: "streaming", Lag: lag(0.2)}
	b := protocol.DatabaseReplica{Name: "shop-2", State: "streaming"}
	expect := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, x := range e.alertsNow() {
			if !strings.HasPrefix(x, "Backup") {
				got = append(got, x)
			}
		}
		for i, w := range want {
			want[i] = strings.Replace(w, " ", " warning shop Database/shop: ", 1)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	turn := func() {
		t.Helper()
		if !e.replicaTurn(now) {
			t.Error("the database was not asked")
		}
		if e.replicaTurn(now.Add(time.Minute)) {
			t.Error("it is asked again within two minutes")
		}
		now = now.Add(replicaLookEvery)
	}

	say(nil, a, b)
	turn()
	expect("all well")
	// A replica that starts anew brings no alert; one that stays away does,
	// and what follows by a logical slot, or takes a backup, is none.
	say(nil, a)
	turn()
	expect("away for a moment")
	say(nil, a, protocol.DatabaseReplica{Name: "cdc", State: "streaming", Logical: true}, protocol.DatabaseReplica{Name: "pg_basebackup", State: "backup", Lag: lag(9000)})
	turn()
	expect("away", "ReplicaMissing 1 of 2 replicas are connected: shop-1, cdc")
	// Nor is what only stores the log, though it follows as a replica does.
	say(nil, a, protocol.DatabaseReplica{Name: "pg_receivewal", State: "streaming", WALOnly: true})
	turn()
	expect("the log is stored", "ReplicaMissing 1 of 2 replicas are connected: shop-1, pg_receivewal")
	say(nil, a, b)
	turn()
	expect("back")

	// Too far behind, until it is well within the limit.
	b.Lag = lag(301)
	say(nil, a, b)
	turn()
	expect("behind", "ReplicaBehind over the limit of 5m: shop-2")
	b.Lag = lag(200)
	a.Lag = lag(200)
	say(nil, a, b)
	turn()
	expect("not yet", "ReplicaBehind over the limit of 5m: shop-2")
	b.Lag = lag(149)
	say(nil, a, b)
	turn()
	expect("within half the limit")

	// Replicas without a name have the same one.
	x, y := protocol.DatabaseReplica{Name: "walreceiver", Client: "10.0.0.1", Lag: lag(900)}, protocol.DatabaseReplica{Name: "walreceiver", Client: "10.0.0.2"}
	say(nil, x, y)
	turn()
	expect("no names", "ReplicaBehind over the limit of 5m: walreceiver 10.0.0.1")

	// While it cannot be asked, what was wrong is taken to be still so.
	say(errors.New("signing in to shop/postgres:5432 failed: connection refused"))
	turn()
	turn()
	expect("silent", "ReplicaBehind over the limit of 5m: walreceiver 10.0.0.1")
	turn()
	expect("silent for long", "DatabaseUnwatched signing in to shop/postgres:5432 failed: connection refused", "ReplicaBehind over the limit of 5m: walreceiver 10.0.0.1")
	var v databaseView
	e.call("GET", dbsPath+"/shop", adminTok, "", 200, &v)
	if r := v.Replication; r == nil || !slices.Equal(r.Problems, []string{"DatabaseUnwatched"}) || !strings.Contains(r.Error, "refused") || r.Count != 2 {
		t.Errorf("%+v", r)
	}
	say(nil, a, b)
	turn()
	expect("back again")

	// A user that sees no lag watches nothing: that is said.
	mu.Lock()
	said.SeesAll = false
	mu.Unlock()
	turn()
	turn()
	turn()
	expect("no pg_monitor", "DatabaseUnwatched the user kartal may not see how far behind the replicas are: give it the role pg_monitor")
	mu.Lock()
	said.SeesAll, said.Replica, said.ReplayLag = true, true, lag(4000)
	mu.Unlock()
	// One that was asked just when something came in says that it is as far
	// behind as what came before: that is, when it does the next time too.
	turn()
	expect("a replica itself, for a moment")
	turn()
	expect("a replica itself", "ReplicaBehind over the limit of 5m: this server, which is a replica itself")
	mu.Lock()
	said.ReplayLag = lag(200)
	mu.Unlock()
	turn()
	expect("a replica itself, not yet", "ReplicaBehind over the limit of 5m: this server, which is a replica itself")
	mu.Lock()
	said.ReplayLag = lag(0)
	mu.Unlock()
	turn()
	expect("a replica itself, in step")
	// How many replicas there are, a replica does not know: none is missing.
	mu.Lock()
	said.Replicas = nil
	mu.Unlock()
	turn()
	turn()
	expect("only the primary knows, for a moment")
	turn()
	expect("only the primary knows", "DatabaseUnwatched the Service leads to a replica, and only the primary knows how many there are: give the primary's Service, or 0 for how many there should be")
	mu.Lock()
	said.Replicas, said.ReplayLag = []protocol.DatabaseReplica{a, b}, lag(4000)
	mu.Unlock()
	turn()

	// Not watched any more, or with the module off, there are none.
	e.call("PUT", dbsPath+"/shop", adminTok, shopDB, 200, nil)
	if e.replicaTurn(now) {
		t.Error("it was asked still")
	}
	expect("not watched")
	e.call("PUT", dbsPath+"/shop", adminTok, watched, 200, nil)
	now = now.Add(replicaLookEvery)
	turn()
	turn()
	expect("watched again", "ReplicaBehind over the limit of 5m: this server, which is a replica itself")
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":false}`, 200, nil)
	expect("module off")
	if e.replicaTurn(now) {
		t.Error("it is asked with the module off")
	}

	for _, bad := range []string{`"replicas":-1,`, `"replicas":51,`, `"lagSeconds":5,`, `"lagSeconds":-1,`, `"lagSeconds":999999999,`} {
		e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":true}`, 200, nil)
		e.call("PUT", dbsPath+"/shop", adminTok, strings.Replace(shopDB, `"console":true,`, bad, 1), 400, nil)
	}
}

// The overview says which pods the servers are.
func TestReplicaPods(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.answer(func(c protocol.Command) (any, error) {
		return protocol.DatabaseOverview{Address: "10.0.0.1", Replicas: []protocol.DatabaseReplica{{Name: "a", Client: "10.0.0.2"}, {Name: "b", Client: "10.0.0.3"}, {Name: "c", Client: "10.0.0.4"}}}, nil
	})
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB, Pods: []protocol.Pod{
		{Namespace: "shop", Name: "postgres-0", IP: "10.0.0.1"}, {Namespace: "shop", Name: "postgres-1", IP: "10.0.0.2"},
		// One of another namespace is not named, and two on their node's
		// network cannot be told apart.
		{Namespace: "other", Name: "x", IP: "10.0.0.3"}, {Namespace: "shop", Name: "y", IP: "10.0.0.4"}, {Namespace: "shop", Name: "z", IP: "10.0.0.4"},
	}}, time.Now())
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	var v protocol.DatabaseOverview
	e.call("GET", dbsPath+"/shop/overview", adminTok, "", 200, &v)
	if v.Pod != "postgres-0" || v.Replicas[0].Pod != "postgres-1" || v.Replicas[1].Pod != "" || v.Replicas[2].Pod != "" {
		t.Errorf("%+v", v)
	}
}

func TestInShort(t *testing.T) {
	for d, want := range map[time.Duration]string{30 * time.Second: "30s", 5 * time.Minute: "5m", 90 * time.Second: "1m30s",
		time.Hour: "1h", 7 * 24 * time.Hour: "168h", time.Hour + 10*time.Second: "1h0m10s", 100 * time.Minute: "1h40m"} {
		if got := inShort(d); got != want {
			t.Errorf("inShort(%v) = %s, want %s", d, got, want)
		}
	}
}

// An agent that no longer looks at databases leaves no alert as it was: it
// is said that they are not watched.
func TestReplicasWithoutTheAgent(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	e.answer(func(c protocol.Command) (any, error) {
		if c.Database == nil {
			return protocol.BackupStatus{}, nil
		}
		return protocol.DatabaseReplication{SeesAll: true}, nil
	})
	e.call("POST", dbsPath, adminTok, strings.Replace(shopDB, `"console":true,`, `"console":true,"replicas":1,`, 1), 201, nil)
	now := time.Now()
	turn := func() []string {
		e.replicaTurn(now)
		now = now.Add(replicaLookEvery)
		return slices.DeleteFunc(e.alertsNow(), func(a string) bool { return strings.HasPrefix(a, "Backup") })
	}
	turn()
	missing := []string{"ReplicaMissing warning shop Database/shop: 0 of 1 replicas are connected"}
	if got := turn(); !slices.Equal(got, missing) {
		t.Fatalf("alerts: %q", got)
	}
	e.st.PutSnapshot("demo", &protocol.Snapshot{}, time.Now())
	turn()
	turn()
	if got, want := turn(), []string{"DatabaseUnwatched warning shop Database/shop: " + errNoDatabases.Error()}; !slices.Contains(got, want[0]) {
		t.Errorf("with an agent that does not look: %q, want %q", got, want)
	}
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: allDB}, time.Now())
	turn()
	if got := turn(); !slices.Equal(got, missing) {
		t.Errorf("looked at again: %q", got)
	}
}
