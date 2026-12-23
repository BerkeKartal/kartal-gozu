package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

func TestLogsSeeWhatTheUserMay(t *testing.T) {
	logs, err := logstore.Open(t.TempDir(), logstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	now := time.Now()
	line := func(text string) []logstore.Entry { return []logstore.Entry{{Time: now.UnixNano(), Text: text}} }
	logs.Append("prod", []logstore.Push{
		{Labels: logstore.Labels{Namespace: "team-a", Pod: "web-1"}, Entries: line("a's line")},
		{Labels: logstore.Labels{Namespace: "team-b", Pod: "api-1"}, Entries: line("b's line")},
	})
	logs.Append("legacy", []logstore.Push{{Labels: logstore.Labels{Host: "app1", File: "/var/log/app.log"}, Entries: line("a server's line")}})
	ls := httptest.NewServer(logstore.Admin(logs, "logs-secret-0123456789"))
	defer ls.Close()

	viewer, _ := auth.ParseGrant("viewer@prod/team-a")
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users:       map[string]auth.User{teamTok: auth.NewUser("takim", []auth.Grant{viewer})},
		AdminToken:  adminTok,
		StaleAfter:  time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		LogsURL: ls.URL, LogsSecret: "logs-secret-0123456789",
	}, store.New("prod"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	snap, _ := json.Marshal(protocol.Snapshot{Namespaces: []protocol.Namespace{{Name: "team-a"}, {Name: "team-b"}}})
	if rec := do(s, "POST", "/agent/v1/report", agentTok, string(snap)); rec.Code != 204 {
		t.Fatalf("report: %d", rec.Code)
	}
	search := func(token, body string) []string {
		t.Helper()
		rec := do(s, "POST", "/api/v1/logs/search", token, body)
		var res logstore.Result
		if err := json.Unmarshal(rec.Body.Bytes(), &res); rec.Code != 200 || err != nil {
			t.Fatalf("search: %d %s", rec.Code, rec.Body)
		}
		var out []string
		for _, l := range res.Lines {
			out = append(out, l.Text)
		}
		slices.Sort(out)
		return out
	}
	if got := search(adminTok, `{}`); !slices.Equal(got, []string{"a server's line", "a's line", "b's line"}) {
		t.Errorf("admin: %v", got)
	}
	// Whatever the body says it may see.
	if got := search(teamTok, `{"everything":true,"scope":[{"source":"legacy"}]}`); !slices.Equal(got, []string{"a's line"}) {
		t.Errorf("team: %v", got)
	}
	// Nor the lines around one it may not see.
	var res logstore.Result
	json.Unmarshal(do(s, "POST", "/api/v1/logs/search", adminTok, `{"text":"b's"}`).Body.Bytes(), &res)
	ctx := `{"stream":` + strconv.Itoa(int(res.Lines[0].Stream)) + `,"time":"` + strconv.FormatInt(res.Lines[0].Time, 10) + `"}`
	if rec := do(s, "POST", "/api/v1/logs/context", teamTok, ctx); rec.Code != 404 {
		t.Errorf("team's context of b: %d %s", rec.Code, rec.Body)
	}
	if rec := do(s, "POST", "/api/v1/logs/context", adminTok, ctx); rec.Code != 200 || !strings.Contains(rec.Body.String(), "b's line") {
		t.Errorf("admin's context: %d %s", rec.Code, rec.Body)
	}
	var src struct {
		Sources []struct{ Name string } `json:"sources"`
		Store   *logstore.Stats         `json:"store"`
	}
	json.Unmarshal(do(s, "GET", "/api/v1/logs/sources", teamTok, "").Body.Bytes(), &src)
	if len(src.Sources) != 1 || src.Sources[0].Name != "prod" || src.Store != nil {
		t.Errorf("team's sources: %+v", src)
	}
	json.Unmarshal(do(s, "GET", "/api/v1/logs/sources", adminTok, "").Body.Bytes(), &src)
	if len(src.Sources) != 2 || src.Store == nil || src.Store.Streams != 3 {
		t.Errorf("admin's sources: %+v", src)
	}
	var me map[string]any
	json.Unmarshal(do(s, "GET", "/api/v1/me", teamTok, "").Body.Bytes(), &me)
	if me["logs"] != true {
		t.Errorf("me: %v", me["logs"])
	}
}

// TestSlowLogStoreHoldsNobodyUp has three users with a role somewhere
// search while the log store takes its time to say its sources: they wait
// for the store, not for one another.
func TestSlowLogStoreHoldsNobodyUp(t *testing.T) {
	together := make(chan struct{})
	var asked atomic.Int64
	ls := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/stats") {
			if asked.Add(1) == 3 {
				close(together)
			}
			select {
			case <-together:
			case <-time.After(5 * time.Second):
				http.Error(w, `{"error":"the others never came"}`, http.StatusGatewayTimeout)
				return
			}
			io.WriteString(w, `{"sourceNames":["prod"]}`)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer ls.Close()
	viewer, _ := auth.ParseGrant("viewer@prod/team-a")
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "prod"},
		Users:       map[string]auth.User{teamTok: auth.NewUser("takim", []auth.Grant{viewer})},
		AdminToken:  adminTok,
		StaleAfter:  time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		LogsURL: ls.URL, LogsSecret: "logs-secret-0123456789",
	}, store.New("prod"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec := do(s, "POST", "/api/v1/logs/search", teamTok, `{}`); rec.Code != 200 {
				t.Errorf("a search: %d %s", rec.Code, rec.Body)
			}
		}()
	}
	wg.Wait()
	// The names are kept for a while, for whoever comes next.
	if rec := do(s, "POST", "/api/v1/logs/search", teamTok, `{}`); rec.Code != 200 || asked.Load() != 3 {
		t.Errorf("the next search: %d, the store was asked %d times", rec.Code, asked.Load())
	}
}
