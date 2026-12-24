package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// channel is a notification channel that sends, or fails with err.
type channel struct {
	name string
	err  error
}

func (c channel) Name() string                                   { return c.name }
func (c channel) Send(context.Context, alert.Notification) error { return c.err }

// A test message that did not go out is not in the audit log as one that did.
func TestAuditOfTestMessages(t *testing.T) {
	alerts := alert.NewManager(0, nil)
	s := New(Config{AdminToken: adminTok, StaleAfter: time.Minute, CommandTimeout: time.Second, Alerts: alerts}, store.New("demo"),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	last := func() AuditEntry {
		t.Helper()
		if rec := do(s, "POST", "/api/v1/alerts/test", adminTok, ""); rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body)
		}
		var entries []AuditEntry
		json.Unmarshal(do(s, "GET", "/api/v1/audit", adminTok, "").Body.Bytes(), &entries)
		if len(entries) == 0 || entries[0].Action != "test-notification" || entries[0].Object != "alerts" || entries[0].User != "admin" {
			t.Fatalf("%+v", entries)
		}
		return entries[0]
	}
	alerts.Notifiers = []alert.Notifier{channel{name: "teams"}}
	if e := last(); !e.OK || e.Error != "" {
		t.Errorf("sent: %+v", e)
	}
	alerts.Notifiers = []alert.Notifier{channel{"webhook", errors.New("no route to host")}, channel{name: "teams"}, channel{"email", errors.New("refused")}}
	if e := last(); e.OK || e.Error != "email: refused; webhook: no route to host" {
		t.Errorf("two of three failed: %+v", e)
	}
}

// A robot account has one name in the audit log, however the API was
// asked: with its robot$ or without.
func TestAuditOfRobots(t *testing.T) {
	e := newRegEnv(t)
	for _, x := range []struct{ method, path, body string }{
		{"POST", "", `{"name":"robot$ci","grants":["operator@registry:team-a"]}`},
		{"PUT", "/robot$ci", `{"description":"for the CI","grants":["operator@registry:team-a"]}`},
		{"POST", "/ci/rotate", ""},
		{"DELETE", "/robot$ci", ""},
	} {
		if code, b := e.call(x.method, "/api/v1/registry/robots"+x.path, bossTok, x.body); code >= 300 {
			t.Fatalf("%s %s: %d %s", x.method, x.path, code, b)
		}
	}
	_, b := e.call("GET", "/api/v1/audit", bossTok, "")
	var entries []AuditEntry
	json.Unmarshal(b, &entries)
	n := 0
	for _, x := range entries {
		if strings.HasPrefix(x.Action, "robot-") {
			if n++; x.Object != "robot$ci" {
				t.Errorf("%s of %q", x.Action, x.Object)
			}
		}
	}
	if n != 4 {
		t.Errorf("%d entries: %+v", n, entries)
	}
}
