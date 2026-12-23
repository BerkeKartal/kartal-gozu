package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// An agent that is told to stop, as when its pod is replaced, lets quick
// commands end and tells the server that the others will not: a scan would
// stand as running until the server gives up waiting for it.
func TestStoppedWhileRunningCommands(t *testing.T) {
	begun := make(chan string, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/pods/quick/"):
			begun <- "quick"
			time.Sleep(100 * time.Millisecond)
			io.WriteString(w, "a line\n")
		case strings.Contains(r.URL.Path, "/pods/slow/"):
			begun <- "slow"
			<-r.Context().Done()
		default:
			io.WriteString(w, `{"items":[]}`)
		}
	}))
	defer api.Close()
	var mu sync.Mutex
	results, names, polls := map[string]protocol.Result{}, map[string]bool{}, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent/v1/commands":
			mu.Lock()
			polls++
			first := polls == 1
			names[r.Header.Get(protocol.AgentHeader)] = true
			mu.Unlock()
			if first {
				var cmds []protocol.Command
				for _, pod := range []string{"quick", "slow", "waiting"} {
					cmds = append(cmds, protocol.Command{ID: pod, Type: protocol.CommandLogs, Namespace: "shop", Name: pod, TailLines: 10})
				}
				json.NewEncoder(w).Encode(cmds)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/agent/v1/results":
			var res protocol.Result
			json.NewDecoder(r.Body).Decode(&res)
			mu.Lock()
			results[res.CommandID] = res
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	client := kube.New(api.URL, "", false)
	a := &Agent{ServerURL: srv.URL, HTTP: srv.Client(), Collector: &Collector{Kube: client}, Executor: &Executor{Kube: client}, Interval: time.Hour,
		PollWait: time.Second, Concurrency: 2, finishIn: 400 * time.Millisecond, tellIn: 5 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	ended := make(chan struct{})
	go func() { a.Run(ctx); close(ended) }()
	<-begun
	<-begun
	stop()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("it never stopped")
	}
	mu.Lock()
	defer mu.Unlock()
	if res := results["quick"]; !res.OK || res.Output != "a line\n" {
		t.Errorf("the quick one: %+v", res)
	}
	if res := results["slow"]; res.OK || !strings.Contains(res.Error, "stopped before it was done") {
		t.Errorf("the slow one: %+v", res)
	}
	// Its turn came when the quick one had ended, or not at all.
	if res, ok := results["waiting"]; !ok || res.OK {
		t.Errorf("the one that waited: %+v", res)
	}
	if len(names) != 1 || names[""] {
		t.Errorf("it calls itself %v", names)
	}
}

func TestCutShort(t *testing.T) {
	scale, logs := protocol.Command{ID: "1", Type: protocol.CommandScale}, protocol.Command{ID: "1", Type: protocol.CommandLogs}
	for _, c := range []struct {
		cmd  protocol.Command
		ok   bool
		kept bool
	}{{scale, true, true}, {scale, false, false}, {logs, true, false}, {logs, false, false}} {
		res := cutShort(c.cmd, protocol.Result{CommandID: "1", OK: c.ok, Output: "so far"})
		if res.CommandID != "1" || res.OK != c.kept || (res.Output == "so far") != c.kept || strings.Contains(res.Error, "try again") == c.kept {
			t.Errorf("%s, ok %v: %+v", c.cmd.Type, c.ok, res)
		}
	}
}
