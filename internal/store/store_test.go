package store

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

func TestLongPollWakesWhenACommandArrives(t *testing.T) {
	s := New("a")
	got := make(chan []protocol.Command, 1)
	go func() {
		cmds, _ := s.TakeCommands(context.Background(), "a", 5*time.Second)
		got <- cmds
	}()
	time.Sleep(20 * time.Millisecond)
	if _, _, err := s.Enqueue("a", protocol.Command{ID: "c1"}); err != nil {
		t.Fatal(err)
	}
	select {
	case cmds := <-got:
		if len(cmds) != 1 || cmds[0].ID != "c1" {
			t.Fatalf("cmds = %+v", cmds)
		}
	case <-time.After(time.Second):
		t.Fatal("long-poll was not woken up")
	}
}

func TestLongPollTimesOutEmpty(t *testing.T) {
	s := New("a")
	cmds, err := s.TakeCommands(context.Background(), "a", 20*time.Millisecond)
	if err != nil || cmds != nil {
		t.Fatalf("cmds=%v err=%v", cmds, err)
	}
}

func TestResultsOnlyAcceptedFromTheTargetCluster(t *testing.T) {
	s := New("a", "b")
	ch, cancel, err := s.Enqueue("a", protocol.Command{ID: "c1"})
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if s.Deliver("b", protocol.Result{CommandID: "c1", OK: true}) {
		t.Fatal("cluster b answered a command sent to cluster a")
	}
	if !s.Deliver("a", protocol.Result{CommandID: "c1", OK: true, Output: "done"}) {
		t.Fatal("rightful result rejected")
	}
	if res := <-ch; res.Output != "done" {
		t.Fatalf("res = %+v", res)
	}
	if s.Deliver("a", protocol.Result{CommandID: "c1"}) {
		t.Fatal("a result was accepted twice")
	}
}

func TestCancelDropsAnUntakenCommand(t *testing.T) {
	s := New("a")
	_, cancel, _ := s.Enqueue("a", protocol.Command{ID: "c1"})
	cancel()
	if cmds, _ := s.TakeCommands(context.Background(), "a", 10*time.Millisecond); len(cmds) != 0 {
		t.Fatalf("cancelled command still queued: %+v", cmds)
	}
}

func TestUnknownClusterIsRejected(t *testing.T) {
	s := New("a")
	if err := s.PutSnapshot("x", &protocol.Snapshot{}, time.Now()); err != ErrUnknownCluster {
		t.Errorf("PutSnapshot err = %v", err)
	}
	if _, _, err := s.Enqueue("x", protocol.Command{ID: "1"}); err != ErrUnknownCluster {
		t.Errorf("Enqueue err = %v", err)
	}
	if _, err := s.TakeCommands(context.Background(), "x", time.Millisecond); err != ErrUnknownCluster {
		t.Errorf("TakeCommands err = %v", err)
	}
}

// What an agent had taken when it crashed, or its pod was replaced, is given
// up a minute after it was last there, once another asks for work; not while
// it is still there itself.
func TestCommandsOfAnAgentThatIsGone(t *testing.T) {
	s := New("prod")
	now := time.Now()
	s.Now = func() time.Time { return now }
	take := func(agent string) []protocol.Command {
		t.Helper()
		cmds, err := s.TakeCommandsAs(context.Background(), "prod", agent, 0)
		if err != nil {
			t.Fatal(err)
		}
		return cmds
	}
	ch, cancel, _ := s.Enqueue("prod", protocol.Command{ID: "scan"})
	defer cancel()
	if got := take("a"); len(got) != 1 {
		t.Fatalf("taken: %v", got)
	}
	told := func() string {
		select {
		case res := <-ch:
			return res.Error
		default:
			return ""
		}
	}
	for range 3 {
		now = now.Add(40 * time.Second)
		take("a")
		take("b")
	}
	if e := told(); e != "" {
		t.Errorf("given up while it is there: %s", e)
	}
	now = now.Add(50 * time.Second)
	take("b")
	if e := told(); e != "" {
		t.Errorf("given up after 50 seconds: %s", e)
	}
	// One that does not say who it is, of an older version, tells as well.
	now = now.Add(20 * time.Second)
	take("")
	if e := told(); !strings.Contains(e, "restarted") {
		t.Errorf("after 70 seconds: %q", e)
	}
	if s.Deliver("prod", protocol.Result{CommandID: "scan", OK: true}) {
		t.Error("an answer nobody waits for any more was taken")
	}
	if c := s.clusters["prod"]; len(c.agents) != 1 {
		t.Errorf("agents kept: %v", c.agents)
	}
}

// An agent whose poll is held is there all the while, and one of another
// cluster is no concern of this one.
func TestAnAgentWhosePollIsHeld(t *testing.T) {
	s := New("prod", "test")
	var mu sync.Mutex
	now := time.Now()
	s.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	pass := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ch, cancel, _ := s.Enqueue("prod", protocol.Command{ID: "scan"})
	defer cancel()
	s.TakeCommandsAs(ctx, "prod", "a", 0)
	s.TakeCommandsAs(ctx, "test", "a", 0)
	ended := make(chan struct{})
	go func() { s.TakeCommandsAs(ctx, "prod", "a", 5*time.Minute); close(ended) }()
	held := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.clusters["prod"].agents["a"].After(now)
	}
	for i := 0; i < 500 && !held(); i++ {
		time.Sleep(time.Millisecond)
	}
	pass(5 * time.Minute)
	s.TakeCommandsAs(ctx, "prod", "b", 0)
	s.TakeCommandsAs(ctx, "test", "b", 0) // there, "a" is gone
	select {
	case res := <-ch:
		t.Errorf("given up while its poll is held: %s", res.Error)
	default:
	}
	stop()
	<-ended
}

// A poll whose agent hung up takes no command: the next one gets it.
func TestAPollThatHungUpTakesNothing(t *testing.T) {
	s := New("prod")
	_, cancel, _ := s.Enqueue("prod", protocol.Command{ID: "1"})
	defer cancel()
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if cmds, err := s.TakeCommands(ctx, "prod", time.Second); err == nil || len(cmds) != 0 {
		t.Errorf("it took %v, %v", cmds, err)
	}
	if cmds, _ := s.TakeCommands(context.Background(), "prod", 0); len(cmds) != 1 {
		t.Errorf("the next one took %v", cmds)
	}
}
