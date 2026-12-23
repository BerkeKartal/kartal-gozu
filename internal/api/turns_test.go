package api

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Scans that take longer than there is time for leave no app out: each has
// its turn before one has a second.
func TestEveryAppHasATurn(t *testing.T) {
	st, s, _, _, _ := newAppScanServer()
	for i := range 4 {
		if rec := do(s, "POST", appsPath+"/targets", adminTok, fmt.Sprintf(`{"name":"app%d","kind":"url","url":"https://app%d.example.com/","everyHours":1}`, i, i)); rec.Code != 201 {
			t.Fatal(rec.Body)
		}
	}
	at := time.Now()
	s.now = func() time.Time { return at }
	var got []string
	for range 8 {
		st.PutSnapshot("demo", appScanningAgent, at)
		asked := answer(st, protocol.Result{OK: true, Output: `{"findings":[]}`}, nil)
		s.scheduleApps(at)
		cmd, ok := <-asked
		if !ok || cmd.AppScan == nil {
			t.Fatalf("after %v no scan started", got)
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(cmd.AppScan.URL, "https://"), ".")
		got = append(got, name)
		for _, x := range s.cfg.AppTargets.List("demo") {
			waitAppScan(t, s, x.ID)
		}
		// The scan took 40 minutes.
		at = at.Add(40 * time.Minute)
	}
	if want := []string{"app0", "app1", "app2", "app3", "app0", "app1", "app2", "app3"}; !slices.Equal(got, want) {
		t.Errorf("scanned %v, want %v", got, want)
	}
}

// The count of buckets likewise, and what was asked for goes first.
func TestEveryBucketHasATurn(t *testing.T) {
	e := newBucketServer(t, true)
	at := time.Now()
	// Counts that fail are due again before all others had a turn.
	e.answer(func(protocol.Command) (any, error) { return nil, errors.New("503 SlowDown") })
	for i := range 4 {
		n := fmt.Sprintf("logs%d", i)
		e.call("POST", bucketsPath, adminTok, strings.ReplaceAll(filesBucket, "files", n), 201, nil)
	}
	turn := func(now time.Time) {
		for i := 0; i < 400; i++ {
			e.s.bucketLooks.mu.Lock()
			busy := false
			for _, l := range e.s.bucketLooks.of {
				busy = busy || l.running
			}
			e.s.bucketLooks.mu.Unlock()
			if !busy {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if ci, _ := e.st.Cluster("demo"); ci.Snapshot != nil {
			e.st.PutSnapshot("demo", ci.Snapshot, time.Now())
		}
		e.s.scheduleBuckets(now)
	}
	turn(at)
	for i := range 4 {
		turn(at.Add(time.Duration(i) * time.Second))
	}
	turn(at)
	e.mu.Lock()
	e.asked = nil
	e.mu.Unlock()
	for i := range 8 {
		turn(at.Add(time.Hour + time.Duration(i)*25*time.Minute))
	}
	turn(at)
	var got []string
	e.mu.Lock()
	for _, c := range e.asked {
		if c.Bucket != nil {
			got = append(got, c.Bucket.Bucket)
		}
	}
	e.mu.Unlock()
	if len(got) < 8 {
		t.Fatalf("counted %v", got)
	}
	once := slices.Clone(got[:4])
	slices.Sort(once)
	if want := []string{"logs0", "logs1", "logs2", "logs3"}; !slices.Equal(once, want) || !slices.Equal(got[:4], got[4:8]) {
		t.Errorf("counted %v", got)
	}

	// got[7] was counted last: it is first only as it is asked for.
	e.mu.Lock()
	e.asked = nil
	e.mu.Unlock()
	e.s.bucketLooks.mu.Lock()
	for _, l := range e.s.bucketLooks.of {
		l.soon = l.target.Bucket == got[7]
	}
	e.s.bucketLooks.mu.Unlock()
	turn(at.Add(1000 * time.Hour))
	turn(at)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.asked) == 0 || e.asked[0].Bucket == nil || e.asked[0].Bucket.Bucket != got[7] {
		t.Errorf("%s was asked for, and %+v came first", got[7], e.asked)
	}
}

// A restore that could not be tried while restores were tried says nothing
// once they are switched off, nor when they are switched on again.
func TestUntriedOfAnotherTime(t *testing.T) {
	e := newDatabaseServer(t, true, allDB...)
	at := time.Now()
	var clock sync.Mutex
	e.s.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return at }
	e.call("POST", dbsPath, adminTok, shopDB, 201, nil)
	refuse := errors.New("the agent may not make Jobs")
	e.answer(func(cmd protocol.Command) (any, error) {
		if cmd.Backup.Op != protocol.BackupSync {
			return "", refuse
		}
		return protocol.BackupStatus{Plans: []protocol.BackupState{{ID: cmd.Backup.Plans[0].ID, Runs: results(e.s.now(), "done")}}}, nil
	})
	noted := func() int {
		e.s.backups.mu.Lock()
		defer e.s.backups.mu.Unlock()
		return len(e.s.backups.get("demo").untried)
	}
	turn := func(after time.Duration, want int) {
		t.Helper()
		clock.Lock()
		at = at.Add(after)
		now := at
		clock.Unlock()
		ci, _ := e.st.Cluster("demo")
		e.st.PutSnapshot("demo", ci.Snapshot, now)
		e.turn(now)
		for i := 0; i < 200 && noted() != want; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if n := noted(); n != want {
			t.Errorf("%d restores are noted as untried, want %d", n, want)
		}
	}
	turn(0, 1)
	off := strings.Replace(shopDB, `"drillDays":7`, `"drillDays":0`, 1)
	if off == shopDB {
		t.Fatal("no drillDays to change")
	}
	e.call("PUT", dbsPath+"/shop", adminTok, off, 200, nil)
	turn(10*time.Minute, 0)
	e.call("PUT", dbsPath+"/shop", adminTok, shopDB, 200, nil)
	turn(5*time.Hour, 1)
	if got := e.alertsNow(); len(got) != 0 {
		t.Errorf("alerts at once: %q", got)
	}
	// Nor with the module off.
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":false}`, 200, nil)
	turn(time.Minute, 0)
}

// Whether there is a project of a name is not told to who may not change
// its members.
func TestMembersOfNoProject(t *testing.T) {
	e := newRegEnv(t)
	if code, b := e.call("POST", "/api/v1/registry/projects", bossTok, `{"name":"team-b"}`); code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	ask := func(project, token string) (int, string) {
		code, b := e.call("PUT", "/api/v1/registry/projects/"+project+"/members", token, `{"kind":"user","name":"ayse","role":"viewer"}`)
		return code, string(b)
	}
	there, a := ask("team-b", regTeamTok)
	gone, b := ask("no-such", regTeamTok)
	if there != 403 || gone != 403 || a != b {
		t.Errorf("a project that is there: %d %s; one that is not: %d %s", there, a, gone, b)
	}
	if code, b := ask("no-such", bossTok); code != 404 {
		t.Errorf("an admin of everything: %d %s", code, b)
	}
}
