package logship

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A container's log has stdout and stderr as they came, one's lines
// between the other's: neither ends a message of the other, nor gets into
// it.
func TestStdoutAndStderrMixed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "0.log")
	at := func(s, stream, tag, text string) string {
		return "2026-12-24T10:00:" + s + "Z " + stream + " " + tag + " " + text + "\n"
	}
	write(t, path, at("01", "stdout", "P", "a long line, ")+
		at("02", "stderr", "F", "java.lang.IllegalStateException: no")+
		at("03", "stdout", "P", "in three ")+
		at("04", "stderr", "F", "\tat shop.Cart.add(Cart.java:12)")+
		at("05", "stdout", "F", "pieces")+
		at("06", "stderr", "P", "\tat shop.Cart.main")+
		at("07", "stdout", "F", "GET / 200")+
		at("08", "stderr", "F", "(Cart.java:3)")+
		at("09", "stderr", "F", "Caused by: java.io.IOException"))
	c := &clock{now: time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC)}
	tl := &Tailer{Find: func() []Source { return []Source{{Path: path, Format: formatCRI}} }, Now: c.Now}
	defer tl.Close()

	b := tl.Read(1 << 20)
	if got := lines(b); !slices.Equal(got, []string{"a long line, in three pieces"}) {
		t.Errorf("whole at once: %q", got)
	}
	// What waits for more of it is not marked as sent: the trace began on
	// the second line.
	if got, want := b.commit[path].Offset, int64(len(at("01", "stdout", "P", "a long line, "))); got != want {
		t.Errorf("sent up to %d, want %d", got, want)
	}
	tl.Commit(b)
	// A restart now: what was sent of each stream is not sent again.
	tl2 := &Tailer{Find: tl.Find, Now: c.Now}
	tl2.Load(tl.Positions())
	defer tl2.Close()
	want := []string{"GET / 200", "java.lang.IllegalStateException: no\n\tat shop.Cart.add(Cart.java:12)\n\tat shop.Cart.main(Cart.java:3)\nCaused by: java.io.IOException"}
	for i, tl := range []*Tailer{tl2, tl} {
		c := *c
		tl.Now = c.Now
		if got := settled(tl, &c); !slices.Equal(got, want) {
			t.Errorf("%d: then:\n%q, want\n%q", i, got, want)
		}
	}
}

// A line of one stream is sent when nothing of its own came for a while,
// though the other goes on and on.
func TestOneStreamGoesOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "0.log")
	c := &clock{now: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	tl := &Tailer{Find: func() []Source { return []Source{{Path: path, Format: formatCRI}} }, Now: c.Now}
	defer tl.Close()
	write(t, path, "2026-12-24T10:00:00Z stdout F ready\n")
	var got []string
	sent := map[string]int{}
	for i := 0; i < 10; i++ {
		write(t, path, c.now.Format(time.RFC3339)+" stderr F tick "+string(rune('0'+i))+"\n")
		if i == 5 {
			// A restart in between.
			next := &Tailer{Find: tl.Find, Now: c.Now}
			next.Load(tl.Positions())
			tl.Close()
			tl = next
		}
		b := tl.Read(1 << 20)
		tl.Commit(b)
		for _, l := range lines(b) {
			got = append(got, l)
			sent[l]++
		}
		c.now = c.now.Add(700 * time.Millisecond)
	}
	if i := slices.Index(got, "ready"); i < 0 || i > 4 {
		t.Errorf("stdout's line is number %d of %q", i, got)
	}
	for l, n := range sent {
		if n != 1 {
			t.Errorf("%q was sent %d times", l, n)
		}
	}
}

// Killed while stdout waits: stderr's lines, sent already, are not sent
// once more, and stdout's is.
func TestRestartWhileOneWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "0.log")
	c := &clock{now: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	find := func() []Source { return []Source{{Path: path, Format: formatCRI}} }
	write(t, path, "2026-12-24T10:00:00Z stdout P half of \n2026-12-24T10:00:01Z stderr F one\n2026-12-24T10:00:02Z stderr F two\n2026-12-24T10:00:03Z stderr F three\n")
	tl := &Tailer{Find: find, Now: c.Now}
	b := tl.Read(1 << 20)
	tl.Commit(b)
	pos := tl.Positions()
	tl.Close()
	if got := lines(b); !slices.Equal(got, []string{"one", "two"}) {
		t.Fatalf("first: %q", got)
	}
	write(t, path, "2026-12-24T10:00:04Z stdout F a line\n2026-12-24T10:00:05Z stderr F four\n")
	tl = &Tailer{Find: find, Now: c.Now}
	tl.Load(pos)
	defer tl.Close()
	if got := settled(tl, c); !slices.Equal(got, []string{"four", "half of a line", "three"}) {
		t.Errorf("after the restart: %q", got)
	}
	if b, _ := json.Marshal(tl.Positions()[path]); strings.Contains(string(b), "std") {
		t.Errorf("both are at the end: %s", b)
	}
}

// .NET marks in a trace where an exception was thrown on: the trace goes
// on after it.
func TestTraceOfDotnet(t *testing.T) {
	const trace = "System.InvalidOperationException: no\n   at Shop.Cart.Add()\n--- End of stack trace from previous location ---\n   at Shop.Cart.Main()"
	path := filepath.Join(t.TempDir(), "app.log")
	write(t, path, trace+"\n--- a line of its own\n")
	c := &clock{now: time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC)}
	tl := &Tailer{Find: Globs([]string{path}, "h"), Now: c.Now}
	defer tl.Close()
	got := lines(tl.Read(1 << 20))
	if got = append(got, settled(tl, c)...); !slices.Equal(got, []string{trace, "--- a line of its own"}) {
		t.Errorf("%q", got)
	}
}
