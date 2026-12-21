package agent

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// A command that panics fails, with why, and the agent goes on: an app
// scan reads whatever the sites it looks at send, and a panic would take
// the whole agent down with it, and what it watches.
func TestCommandThatPanicsFails(t *testing.T) {
	var logged bytes.Buffer
	// No client to the cluster: asking it panics.
	e := &Executor{Log: slog.New(slog.NewTextHandler(&logged, nil))}
	res := e.Run(context.Background(), protocol.Command{ID: "c1", Type: protocol.CommandResources})
	if res.OK || res.CommandID != "c1" || !strings.Contains(res.Error, "the agent failed while running it") {
		t.Fatalf("result %+v", res)
	}
	if out := logged.String(); !strings.Contains(out, "command panicked") || !strings.Contains(out, "stack=") || !strings.Contains(out, "id=c1") {
		t.Errorf("log %q", out)
	}
	// It runs the next as ever.
	if res := e.Run(context.Background(), protocol.Command{ID: "c2", Type: "no-such"}); res.OK || res.CommandID != "c2" || res.Error == "" {
		t.Errorf("next %+v", res)
	}
}
