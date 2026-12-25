package agent

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// A part of the cluster that cannot be read is told once, not every round.
func TestPartialCollectionIsToldOnce(t *testing.T) {
	var log bytes.Buffer
	a := &Agent{Log: slog.New(slog.NewTextHandler(&log, nil))}
	round := func(want int, errs ...string) {
		t.Helper()
		log.Reset()
		a.tellPartial(errs)
		if n := strings.Count(log.String(), "\n"); n != want {
			t.Errorf("%v: %d lines: %s", errs, n, log.String())
		}
	}
	round(0)
	round(1, "volume stats: a: no answer")
	round(0, "volume stats: a: no answer")
	round(1, "secrets: forbidden", "volume stats: a: no answer")
	round(0, "secrets: forbidden")
	round(1)
	if !strings.Contains(log.String(), "complete again") {
		t.Errorf("read again: %s", log.String())
	}
	round(0)
	round(1, "secrets: forbidden")
}
