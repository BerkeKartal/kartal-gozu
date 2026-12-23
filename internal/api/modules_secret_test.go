package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// The UI signs a person out on a 401. The registry's and the log store's,
// when they do not take the server's secret, are not about the person.
func TestRefusedSecretIsNotTheUsers(t *testing.T) {
	logs, err := logstore.Open(t.TempDir(), logstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	ls := httptest.NewServer(logstore.Admin(logs, "logs-secret-0123456789"))
	defer ls.Close()
	reg := httptest.NewServer(newRegEnv(t).reg.Admin(regSecret))
	defer reg.Close()
	s := New(Config{AdminToken: adminTok, StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		LogsURL: ls.URL, LogsSecret: "another-secret-0123456789",
		RegistryURL: reg.URL, RegistrySecret: "another-secret-0123456789",
	}, store.New("prod"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, c := range [][3]string{
		{"POST", "/api/v1/logs/search", `{}`},
		{"POST", "/api/v1/logs/patterns", `{}`},
		{"GET", "/api/v1/logs/sources", ""},
		{"GET", "/api/v1/registry/jobs", ""},
		{"GET", "/api/v1/registry/projects/team-a", ""},
		{"GET", "/api/v1/registry/projects/team-a/repositories", ""},
	} {
		rec := do(s, c[0], c[1], adminTok, c[2])
		if rec.Code != 502 || !json.Valid(rec.Body.Bytes()) {
			t.Errorf("%s %s: %d %s", c[0], c[1], rec.Code, rec.Body)
		}
	}
	if rec := do(s, "GET", "/api/v1/registry/jobs", adminTok, ""); !strings.Contains(rec.Body.String(), "KARTAL_REGISTRY_SECRET") {
		t.Errorf("it does not say what is wrong: %s", rec.Body)
	}
}

// A pod's log too long for a tool's answer keeps its last lines.
func TestToolKeepsALogsEnd(t *testing.T) {
	st, s := newMCPServer(t)
	go func() {
		cmds, _ := st.TakeCommands(context.Background(), "demo", 5*time.Second)
		for _, cmd := range cmds {
			st.Deliver("demo", protocol.Result{CommandID: cmd.ID, OK: true, Output: strings.Repeat("an older line\n", 20_000) + "the crash\n"})
		}
	}()
	_, a := rpc(t, s, adminTok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pod_logs","arguments":{"cluster":"demo","namespace":"a","pod":"web-1"}}}`)
	var res toolResult
	if err := json.Unmarshal(a.Result, &res); err != nil || len(res.Content) != 1 {
		t.Fatalf("%v %s", err, a.Result)
	}
	text := res.Content[0].Text
	if !strings.HasSuffix(text, "an older line\nthe crash\n") || !strings.HasPrefix(text, "[cut: the last ") || len(text) > maxToolText+200 {
		t.Errorf("%d bytes: %.120s ... %q", len(text), text, text[max(0, len(text)-40):])
	}
}

// A byte that is not UTF-8 far up does not take what follows it along.
func TestToolCutKeepsWhatFollowsABadByte(t *testing.T) {
	r := &toolResponse{}
	r.Write([]byte("a\xffb" + strings.Repeat("ş", maxToolText)))
	body, note, _ := strings.Cut(r.text(), "\n\n[cut: ")
	if len(body) < maxToolText-1 || note == "" {
		t.Errorf("%d bytes kept", len(body))
	}
	if last, _ := utf8.DecodeLastRuneInString(body); last != 'ş' {
		t.Errorf("ends with %q", last)
	}
}

// An object that is not there is not found; what else fails on the cluster
// is a failure beyond the server.
func TestStatusOfAFailedCommand(t *testing.T) {
	st, s := newMCPServer(t)
	for text, want := range map[string]int{
		`kubernetes api 404 NotFound: pods "gone" not found`: 404,
		`kubernetes api 403 Forbidden: pods is forbidden`:    502,
		`dial tcp 10.0.0.1:443: connection refused`:          502,
	} {
		go func() {
			cmds, _ := st.TakeCommands(context.Background(), "demo", 5*time.Second)
			for _, cmd := range cmds {
				st.Deliver("demo", protocol.Result{CommandID: cmd.ID, Error: text})
			}
		}()
		rec := do(s, "GET", "/api/v1/clusters/demo/resources/core/v1/pods/gone?namespace=shop", adminTok, "")
		if rec.Code != want || !strings.Contains(rec.Body.String(), text[:14]) {
			t.Errorf("%s: %d %s", text, rec.Code, rec.Body)
		}
	}
}
