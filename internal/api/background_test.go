package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// A server started without the image registry it had before ends the
// registry's alerts, which nothing would look at any more.
func TestAlertsOfAGoneRegistryEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.json")
	then := time.Now().Add(-time.Hour)
	before := alert.NewManager(0, nil)
	if err := before.Restore(path, nil, then); err != nil {
		t.Fatal(err)
	}
	before.ObserveRegistry([]alert.Alert{{Kind: alert.RegistryQuota, Severity: "warning", Object: "team-a", Detail: "95%"}}, then)
	if err := before.Save(); err != nil {
		t.Fatal(err)
	}
	alerts := alert.NewManager(0, nil)
	if err := alerts.Restore(path, nil, then); err != nil {
		t.Fatal(err)
	}
	s := New(Config{AgentTokens: map[string]string{agentTok: "demo"}, StaleAfter: time.Minute, MaxPollWait: time.Second,
		CommandTimeout: time.Second, Alerts: alerts}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.watchAgents(time.Now())
	if n := alerts.ActiveCount("", nil); n != 0 {
		t.Errorf("%d alerts are left", n)
	}
}

// stumbles is a log that panics when it is told of something: a stand-in
// for a bug on the way.
type stumbles struct {
	slog.Handler
	at string
}

func (h stumbles) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.at {
		panic("a report of another kind")
	}
	return h.Handler.Handle(ctx, r)
}

// A scan whose report makes the server stumble has failed, and may be run
// again: it neither takes the server down nor seems to run for ever.
func TestScanThatPanics(t *testing.T) {
	s := New(Config{AgentTokens: map[string]string{agentTok: "demo"}, StaleAfter: time.Minute, MaxPollWait: time.Second,
		CommandTimeout: time.Second}, store.New("demo"), slog.New(stumbles{slog.NewTextHandler(io.Discard, nil), "security scan"}))
	if err := s.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: []string{protocol.CapabilitySecurity}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.startSecurityScan("demo", "ayse"); err != nil {
		t.Fatal(err)
	}
	cmds, err := s.st.TakeCommands(context.Background(), "demo", 5*time.Second)
	if err != nil || len(cmds) != 1 {
		t.Fatalf("%d commands, %v", len(cmds), err)
	}
	s.security.mu.Lock()
	st := s.security.of["demo"]
	s.security.mu.Unlock()
	b, _ := json.Marshal(protocol.SecurityReport{})
	if !s.st.Deliver("demo", protocol.Result{CommandID: cmds[0].ID, OK: true, Output: string(b)}) {
		t.Fatal("nobody waits for the scan")
	}
	for i := 0; ; i++ {
		s.security.mu.Lock()
		running, msg := st.running, st.err
		s.security.mu.Unlock()
		if !running {
			if msg == "" {
				t.Error("it does not say that it failed")
			}
			break
		}
		if i > 300 {
			t.Fatal("it runs for ever")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
