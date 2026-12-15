package logship

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	_ "time/tzdata"

	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
)

func TestParseCRI(t *testing.T) {
	r, ok := parseCRI([]byte("2026-11-29T10:00:00.123456789Z stderr F connection refused"))
	if !ok || !r.stderr || r.partial || r.text != "connection refused" || r.time != time.Date(2026, 11, 29, 10, 0, 0, 123456789, time.UTC).UnixNano() {
		t.Errorf("full: %+v %v", r, ok)
	}
	if r, ok := parseCRI([]byte("2026-11-29T13:00:00+03:00 stdout P part one ")); !ok || !r.partial || r.text != "part one " || r.stderr {
		t.Errorf("partial: %+v", r)
	}
	if r, ok := parseCRI([]byte(`{"log":"hello\n","stream":"stdout","time":"2026-11-29T10:00:00Z"}`)); !ok || r.partial || r.text != "hello" {
		t.Errorf("docker: %+v", r)
	}
	if _, ok := parseCRI([]byte("not a runtime's line")); ok {
		t.Error("a line of no runtime")
	}
	ist, err := time.LoadLocation("Europe/Istanbul")
	if err != nil {
		t.Fatal(err)
	}
	for line, want := range map[string]time.Time{
		"2026-11-29 13:00:00,123 ERROR [x] boom": time.Date(2026, 11, 29, 10, 0, 0, 123e6, time.UTC),
		"2026-11-29T10:00:00Z level=info":        time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC),
		"[2026/11/29 13:00:01] started":          time.Date(2026, 11, 29, 10, 0, 1, 0, time.UTC),
		"2026-11-29 13:00:00.5+0100 something":   time.Date(2026, 11, 29, 12, 0, 0, 5e8, time.UTC),
	} {
		got, ok := plainTime(line, ist)
		if !ok || got != want.UnixNano() {
			t.Errorf("%q: %v %v", line, time.Unix(0, got).UTC(), ok)
		}
	}
	if _, ok := plainTime("\tat org.jboss.Foo(Foo.java:1)", ist); ok {
		t.Error("a stack frame has no time")
	}
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func write(t *testing.T, path, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Close()
}

func streams(b *Batch) []*Stream {
	var out []*Stream
	for _, st := range b.Streams {
		out = append(out, st)
	}
	return out
}

func lines(b *Batch) []string {
	var out []string
	for _, st := range b.Streams {
		for _, e := range st.Entries {
			out = append(out, e.Text)
		}
	}
	slices.Sort(out)
	return out
}

// settled reads what the files gained, and again once a message's wait is
// over, marking it all as sent.
func settled(tl *Tailer, c *clock) []string {
	b := tl.Read(1 << 20)
	tl.Commit(b)
	c.now = c.now.Add(settle + time.Second)
	b2 := tl.Read(1 << 20)
	tl.Commit(b2)
	out := append(lines(b), lines(b2)...)
	slices.Sort(out)
	return out
}

func TestTailerJoinsAndFollows(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)}
	pods := &Pods{Dir: filepath.Join(dir, "pods"), Node: "n1"}
	log0 := filepath.Join(pods.Dir, "shop_web-1_uid1", "web", "0.log")
	write(t, log0, "2026-11-29T10:00:00Z stdout F GET / 200\n"+
		"2026-11-29T10:00:01Z stderr P a line the runtime \n"+
		"2026-11-29T10:00:01Z stderr F split in two\n"+
		"2026-11-29T10:00:02Z stderr F java.lang.IllegalStateException: boom\n"+
		"2026-11-29T10:00:02Z stderr F \tat app.Main.run(Main.java:10)\n"+
		"2026-11-29T10:00:02Z stderr F Caused by: java.io.IOException\n"+
		"2026-11-29T10:00:03Z stdout F half writ")
	tl := &Tailer{Find: pods.Find, Now: c.Now, Loc: time.UTC}
	b := tl.Read(1 << 20)
	// The stack trace may go on: it waits, and the half line too.
	if got := lines(b); !slices.Equal(got, []string{"GET / 200", "a line the runtime split in two"}) {
		t.Errorf("first: %q", got)
	}
	for _, st := range b.Streams {
		if st.Labels["namespace"] != "shop" || st.Labels["pod"] != "web-1" || st.Labels["container"] != "web" || st.Labels["node"] != "n1" {
			t.Errorf("labels: %v", st.Labels)
		}
	}
	tl.Commit(b)
	safe := tl.Positions()[log0].Offset
	write(t, log0, "e\n")
	c.now = c.now.Add(time.Second)
	if got := settled(tl, c); !slices.Equal(got, []string{"half write", "java.lang.IllegalStateException: boom\n\tat app.Main.run(Main.java:10)\nCaused by: java.io.IOException"}) {
		t.Errorf("second: %q", got)
	}
	if fi, _ := os.Stat(log0); safe >= tl.Positions()[log0].Offset || tl.Positions()[log0].Offset != fi.Size() {
		t.Errorf("the position: %d, then %d", safe, tl.Positions()[log0].Offset)
	}

	// A restart goes on where the last batch sent ended: nothing twice.
	write(t, log0, "2026-11-29T10:00:05Z stdout F after the restart\n")
	tl2 := &Tailer{Find: pods.Find, Now: c.Now, Loc: time.UTC}
	tl2.Load(tl.Positions())
	tl.Close()
	if got := settled(tl2, c); !slices.Equal(got, []string{"after the restart"}) {
		t.Errorf("after a restart: %q", got)
	}

	// Rotated: the rest of the old file, then the new one from its start.
	write(t, log0, "2026-11-29T10:00:06Z stdout F last of the old\n")
	os.Rename(log0, log0+".20261129-100006")
	write(t, log0, "2026-11-29T10:00:07Z stdout F first of the new\n")
	if got := settled(tl2, c); !slices.Equal(got, []string{"first of the new", "last of the old"}) {
		t.Errorf("rotated: %q", got)
	}
	tl2.Close()
}

// A big file rotated before it was read through is read on a batch at a
// time, as any other: one batch of all of it may be more than kartal-logs
// takes, and dropped whole.
func TestTailerDrainsARotatedFileInBatches(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)}
	log := filepath.Join(dir, "app.log")
	const n = 20000
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString("line " + strconv.Itoa(100000+i) + " " + strings.Repeat("x", 90) + "\n")
	}
	write(t, log, sb.String())
	src := Source{Path: log, Format: formatPlain, Labels: map[string]string{"host": "h1"}}
	tl := &Tailer{Find: func() []Source { return []Source{src} }, Now: c.Now, Loc: time.UTC}
	defer tl.Close()
	const max = 128 << 10
	var got []string
	read := func() int {
		b := tl.Read(max)
		if b.Bytes > 1<<20 {
			t.Fatalf("a batch of %d lines, %d bytes", b.Lines, b.Bytes)
		}
		tl.Commit(b)
		for _, st := range b.Streams {
			for _, e := range st.Entries {
				got = append(got, e.Text)
			}
		}
		return b.Lines
	}
	read()
	os.Rename(log, log+".1")
	write(t, log, "first of the new\n")
	for i := 0; i < 200; i++ {
		if read() == 0 {
			c.now = c.now.Add(settle + time.Second)
			if read() == 0 {
				break
			}
		}
	}
	if len(got) != n+1 || got[n] != "first of the new" {
		t.Fatalf("%d lines, the last %q", len(got), got[len(got)-1])
	}
	for i, l := range got[:n] {
		if !strings.HasPrefix(l, "line "+strconv.Itoa(100000+i)+" ") {
			t.Fatalf("line %d: %.20q", i, l)
		}
	}
}

func TestTailerFilesOfAServer(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)}
	log := filepath.Join(dir, "server.log")
	write(t, log, "2026-11-29 12:59:59,000 INFO  [old] before the first start\n")
	tl := &Tailer{Find: Globs([]string{filepath.Join(dir, "*.log")}, "app1"), Now: c.Now, Loc: time.FixedZone("TR", 3*3600), FromEnd: true}
	if got := lines(tl.Read(1 << 20)); len(got) != 0 {
		t.Errorf("from the end: %q", got)
	}
	write(t, log, "2026-11-29 13:00:00,123 ERROR [org.jboss] failed\n\tat a.B(B.java:1)\n\t... 12 more\n2026-11-29 13:00:01,000 INFO  [x] fine\n")
	c.now = c.now.Add(time.Second)
	b := tl.Read(1 << 20)
	tl.Commit(b)
	c.now = c.now.Add(settle + time.Second)
	b2 := tl.Read(1 << 20)
	tl.Commit(b2)
	var entries []Entry
	for _, st := range append(streams(b), streams(b2)...) {
		if st.Labels["host"] != "app1" || st.Labels["file"] != filepath.ToSlash(log) {
			t.Errorf("labels: %v", st.Labels)
		}
		entries = append(entries, st.Entries...)
	}
	if len(entries) != 2 || entries[1].Text != "2026-11-29 13:00:01,000 INFO  [x] fine" || entries[0].Text != "2026-11-29 13:00:00,123 ERROR [org.jboss] failed\n\tat a.B(B.java:1)\n\t... 12 more" ||
		entries[0].Time != time.Date(2026, 11, 29, 10, 0, 0, 123e6, time.UTC).UnixNano() {
		t.Errorf("entries: %+v", entries)
	}
	// copytruncate: the file is cut and written from its start again.
	os.Truncate(log, 0)
	write(t, log, "2026-11-29 13:00:02,000 WARN  [y] after the cut\n")
	if got := settled(tl, c); !slices.Equal(got, []string{"2026-11-29 13:00:02,000 WARN  [y] after the cut"}) {
		t.Errorf("cut: %q", got)
	}
	tl.Close()
}

func TestShipperLosesNothing(t *testing.T) {
	dir := t.TempDir()
	store, err := logstore.Open(filepath.Join(dir, "store"), logstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ingest := logstore.Ingest(store, map[string]string{"prod-token-0123456789": "prod"}, quiet)
	var down atomic.Bool
	down.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		ingest.ServeHTTP(w, r)
	}))
	defer srv.Close()
	pods := &Pods{Dir: filepath.Join(dir, "pods"), Node: "n1"}
	log0 := filepath.Join(pods.Dir, "shop_web-1_uid1", "web", "0.log")
	var want []string
	began := time.Now().UTC()
	for i := 0; i < 50; i++ {
		line := "line " + strings.Repeat("x", i)
		want = append(want, line)
		at := began.Add(time.Duration(i) * time.Millisecond).Format(time.RFC3339Nano)
		write(t, log0, at+" stdout F "+line+"\n")
	}
	state := filepath.Join(dir, "state", "positions.json")
	var sent atomic.Int64
	ship := func() (context.CancelFunc, chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		s := &Shipper{
			Tailer: &Tailer{Find: pods.Find, Now: time.Now, Loc: time.UTC},
			Sender: &Sender{URL: srv.URL, Token: "prod-token-0123456789", HTTP: srv.Client()},
			State:  state, Log: quiet, Idle: 20 * time.Millisecond, MaxBatch: 512,
			Sent: func(n int) { sent.Add(int64(n)) },
		}
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		return cancel, done
	}
	cancel, done := ship()
	time.Sleep(200 * time.Millisecond)
	// Down: nothing went, nothing is lost.
	cancel()
	<-done
	if sent.Load() != 0 {
		t.Fatalf("sent while down: %d", sent.Load())
	}
	down.Store(false)
	cancel, done = ship()
	deadline := time.Now().Add(5 * time.Second)
	for sent.Load() < 50 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	// Started again: nothing twice.
	cancel, done = ship()
	time.Sleep(200 * time.Millisecond)
	cancel()
	<-done
	r, err := store.Search(context.Background(), logstore.Query{Everything: true, Limit: 1000, Asc: true, From: 1})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range r.Lines {
		got = append(got, l.Text)
	}
	if !slices.Equal(got, want) || sent.Load() != 50 {
		t.Errorf("sent %d; the store has %d lines, want %d in order", sent.Load(), len(got), len(want))
	}
	if l := r.Streams[r.Lines[0].Stream]; l.Source != "prod" || l.Pod != "web-1" || l.Node != "n1" {
		t.Errorf("labels: %+v", l)
	}
}
