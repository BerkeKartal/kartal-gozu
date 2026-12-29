package logstore

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"
)

// While the disk takes nothing, a source that sends its lines again and
// again fills neither the memory nor, afterwards, the store.
func TestFullDiskTakesNoMore(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{ChunkBytes: 1000})
	segs := filepath.Join(dir, "segments")
	if err := os.RemoveAll(segs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(segs, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	push := func(n int) error {
		var entries []Entry
		for i := range 100 {
			entries = append(entries, Entry{Time: at(i % 60), Text: fmt.Sprintf("push %d line %d %s", n, i, strings.Repeat("x", 50))})
		}
		_, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: "quiet"}, Entries: entries[:1]}, {Labels: Labels{Pod: "busy"}, Entries: entries}})
		return err
	}
	// The first is kept in memory, as any not yet flushed is.
	if err := push(0); err != nil {
		t.Fatalf("the first push: %v", err)
	}
	for range 50 {
		if push(1) == nil {
			t.Fatal("taken by a full disk")
		}
	}
	if n := s.Stats().Waiting; n != 101 {
		t.Errorf("%d lines wait in memory", n)
	}
	os.Remove(segs)
	os.Mkdir(segs, 0o755)
	if err := push(1); err != nil {
		t.Fatalf("with room again: %v", err)
	}
	if err := s.Flush(true); err != nil {
		t.Fatal(err)
	}
	if got := search(t, s, Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(60))}); got.Total != 202 {
		t.Errorf("%d lines, not 202", got.Total)
	}
}

// halfWriter takes half of what it is given while it is full.
type halfWriter struct {
	io.WriteCloser
	full bool
}

func (h *halfWriter) Write(b []byte) (int, error) {
	if !h.full {
		return h.WriteCloser.Write(b)
	}
	n, _ := h.WriteCloser.Write(b[:len(b)/2])
	return n, errors.New("no space left on device")
}

// Half a stream's line that a full disk took does not take the next
// stream's along.
func TestTornStreamLine(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	w := &halfWriter{WriteCloser: s.sw}
	s.sw = w
	line := func(pod string) error {
		_, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: pod}, Entries: []Entry{{Time: at(1), Text: "of " + pod}}}})
		return err
	}
	if err := line("a"); err != nil {
		t.Fatal(err)
	}
	w.full = true
	for range 2 {
		if line("b") == nil {
			t.Fatal("a full disk took a stream")
		}
	}
	w.full = false
	if err := line("c"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = open(t, dir, c, Options{})
	got := texts(search(t, s, Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(10))}))
	slices.Sort(got)
	if !slices.Equal(got, []string{"of a", "of c"}) {
		t.Errorf("after a restart: %v", got)
	}
}

// The streams of pods long gone leave memory with their last line.
func TestExpireForgetsStreams(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{Retention: 2 * time.Hour})
	for h := range 5 {
		c.now = t0.Add(time.Duration(h) * time.Hour)
		for job := range 10 {
			s.Append("prod", []Push{{Labels: Labels{Pod: fmt.Sprintf("job-%d-%d", h, job)}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "x"}}}})
		}
		s.Append("prod", []Push{{Labels: Labels{Pod: "stays"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "x"}}}})
		s.Flush(true)
	}
	// One whose lines are still in memory.
	s.Append("prod", []Push{{Labels: Labels{Pod: "new"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "x"}}}})
	if n := s.Expire(); n == 0 {
		t.Fatal("nothing expired")
	}
	left := s.Stats()
	if want := left.Segments*10 + 2; left.Streams != want || len(s.byKey) != want {
		t.Errorf("%d streams in %d hours, %d by labels", left.Streams, left.Segments, len(s.byKey))
	}
	// A pod of that name again is a stream of its own.
	if _, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: "job-0-0"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "again"}}}}); err != nil {
		t.Fatal(err)
	}
	if got := search(t, s, Query{Everything: true, Filters: map[string][]string{"pod": {"job-0-0"}}}); got.Total != 1 {
		t.Errorf("%d lines of it", got.Total)
	}
}

// noisy fills a store with n lines of one pod, a millisecond apart.
func noisy(t *testing.T, s *Store, c *clock, n, size int) {
	t.Helper()
	var entries []Entry
	for i := range n {
		at := t0.Add(time.Duration(i) * time.Millisecond)
		entries = append(entries, Entry{Time: at.UnixNano(), Level: LevelInfo, Text: strconv.Itoa(i) + " " + strings.Repeat("x", size)})
		if len(entries) == 1000 || i == n-1 {
			c.now = at
			if _, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: "noisy"}, Entries: entries}}); err != nil {
				t.Fatal(err)
			}
			entries = nil
		}
	}
	if err := s.Flush(true); err != nil {
		t.Fatal(err)
	}
}

// An hour of a pod that writes more than fits in memory is compacted in
// parts, and nothing of it is lost.
func TestCompactInParts(t *testing.T) {
	defer func(n int) { compactRaw = n }(compactRaw)
	compactRaw = 300 << 10
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{ChunkBytes: 50 << 10})
	noisy(t, s, c, 20_000, 100)
	for _, part := range inParts(s.segs[0].chunks) {
		raw := 0
		for _, m := range part {
			raw += int(m.Raw)
		}
		if raw > compactRaw {
			t.Errorf("a part of %d bytes", raw)
		}
	}
	// The hour's file is written to until a line of a later one comes.
	c.now = t0.Add(4 * time.Hour)
	s.Append("prod", []Push{{Labels: Labels{Pod: "later"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "x"}}}})
	s.Flush(true)
	if n, err := s.Compact(); n != 1 || err != nil {
		t.Fatalf("compacted %d: %v", n, err)
	}
	q := Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(60)), Asc: true, Limit: 5000}
	got := search(t, s, q)
	if got.Total != 20_000 || !strings.HasPrefix(got.Lines[0].Text, "0 ") || !strings.HasPrefix(got.Lines[4999].Text, "4999 ") {
		t.Errorf("%d lines after compacting", got.Total)
	}
}

// The lines around one are found without holding all that its pod wrote in
// the hours around it.
func TestContextHoldsOnlyWhatItAnswers(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{ChunkBytes: 256 << 10})
	noisy(t, s, c, 60_000, 1000)
	mid := t0.Add(30 * time.Second)
	line := search(t, s, Query{Everything: true, From: Nanos(mid.UnixNano()), To: Nanos(mid.UnixNano())}).Lines[0]
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res, err := s.Context(ContextQuery{Everything: true, Stream: line.Stream, Time: Nanos(line.Time), Before: 20, After: 30})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 51 || !strings.HasPrefix(res.Lines[0].Text, "29980 ") || !strings.HasPrefix(res.Lines[20].Text, "30000 ") || !strings.HasPrefix(res.Lines[50].Text, "30030 ") {
		t.Errorf("%d lines from %.10q", len(res.Lines), res.Lines[0].Text)
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 20 {
		t.Errorf("%d MiB allocated for 51 lines of 60 MiB", used)
	}
}

// Lines of the same moment stay in the order they were written.
func TestContextOfOneMoment(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{ChunkBytes: 200})
	var want []string
	for i := range 40 {
		text := "line " + strconv.Itoa(i)
		want = append(want, text)
		s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: at(1), Text: text}}}})
	}
	s.Flush(true)
	for name, q := range map[string]ContextQuery{
		"at it":     {Everything: true, Stream: 1, Time: Nanos(at(1))},
		"before it": {Everything: true, Stream: 1, Time: Nanos(at(0))},
		"after it":  {Everything: true, Stream: 1, Time: Nanos(at(2))},
	} {
		res, err := s.Context(q)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range res.Lines {
			got = append(got, l.Text)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestLevelsOfDotnetAndColours(t *testing.T) {
	for text, want := range map[string]Level{
		"fail: Microsoft.AspNetCore.Server.Kestrel[13]":        LevelError,
		"crit: Microsoft.Hosting[0]":                           LevelError,
		"dbug: App[0]":                                         LevelDebug,
		"trce: App[0]":                                         LevelDebug,
		"\x1b[41m\x1b[30mfail\x1b[39m\x1b[22m\x1b[49m: App[0]": LevelError,
		"\x1b[32m[Nest] 1  - \x1b[39m12/22/2026 \x1b[31mERROR\x1b[39m [Db] refused": LevelError,
		"\x1b[33mWARN\x1b[0m slow":    LevelWarn,
		"login attempts that fail: 3": LevelUnknown,
	} {
		if got := DetectLevel(text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

// A template cut short ends with a whole character.
func TestTemplateEndsWhole(t *testing.T) {
	for _, pad := range []string{"", "x"} {
		if got := template(pad + strings.Repeat("ş", 300)); !utf8.ValidString(got) || len(got) < 198 {
			t.Errorf("%d bytes: %q", len(got), got[max(0, len(got)-4):])
		}
	}
}

// Lines that differ only in what changes have one template: whatever the day
// and the month, the ID, the length of what is quoted, or an apostrophe
// before it.
func TestTemplatesOfLinesAlike(t *testing.T) {
	long := strings.Repeat("a", 250)
	for want, lines := range map[string][]string{
		"# - - [#:#:#:# +#] \"…\" # #": {
			`10.0.0.1 - - [31/Dec/2026:23:59:59 +0300] "GET /a HTTP/1.1" 200 81`,
			`10.0.0.2 - - [01/Jan/2027:00:00:01 +0300] "GET /` + long + ` HTTP/1.1" 200 7`,
		},
		"# #:#:# node kernel: up":  {"Dec 31 23:59:59 node kernel: up", "Jan  1 00:00:00 node kernel: up"},
		"# #:#:# # started":        {"Thu Dec 31 23:59:59 2026 started", "Fri Jan  1 00:00:00 2027 started"},
		"at # #:#:# GMT":           {"at Thu, 31 Dec 2026 23:59:59 GMT", "at Fri, 01 Jan 2027 00:00:00 GMT"},
		"# #:#:# INFO done":        {"31-Dec-2026 23:59:59.100 INFO done", "01-Jan-2027 00:00:00.001 INFO done"},
		"commit # built":           {"commit abcd1234 built", "commit 12ab34cd built", "commit deadbee7 built"},
		"can't open \"…\": gone":   {"can't open 'a.pdf': gone", "can't open 'b.pdf': gone"},
		"Ayşe'nin kaydı \"…\" yok": {"Ayşe'nin kaydı 'x' yok", "Ayşe'nin kaydı 'y' yok"},
		"I'm at b\"…\"":            {"I'm at b'one'", "I'm at b'two'"},
	} {
		for _, line := range lines {
			if got := template(line); got != want {
				t.Errorf("%s\n got %s\nwant %s", line, got, want)
			}
		}
	}
	if got := template("Marking 5 May Decade 3 feedface"); got != "Marking # May Decade # feedface" {
		t.Error(got)
	}
	// Cut within a quoted value, it still is one.
	a, b := template(`{"path":"x"} "GET /`+strings.Repeat("a", 500)+`"`), template(`{"path":"x"} "GET /`+strings.Repeat("b", 500)+`"`)
	if a != b {
		t.Errorf("%s\n%s", a, b)
	}
}

func BenchmarkTemplate(b *testing.B) {
	for range b.N {
		template(`10.0.0.1 - - [31/Dec/2026:23:59:59 +0300] "GET /api/orders/4711 HTTP/1.1" 200 81 "-" "Mozilla/5.0" rt=0.063`)
		template("2026-12-31 23:59:59.100 INFO request 7f3c9a21-1111-4222-8333-444455556666 of user 42 done in 13ms")
	}
}

// A search whose time is over ends within a chunk, however many lines the
// chunk has, with what it found so far.
func TestSearchEndsWithinAChunk(t *testing.T) {
	const lines = 150_000
	c := &clock{now: t0.Add(time.Hour)}
	s := open(t, t.TempDir(), c, Options{ChunkBytes: 512 << 20})
	entries := make([]Entry, lines)
	for i := range entries {
		entries[i] = Entry{Time: at(i % 600), Text: `request of 10.0.0.1 took 12ms by "ayse", code 200, id 7f3a9c21`}
	}
	if _, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: "busy"}, Entries: entries}}); err != nil {
		t.Fatal(err)
	}
	all := Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(600)), Text: `/r[aeiou]+q.*(tooks|took).*[a-f0-9]{8}$/`}
	soon := func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(2*time.Millisecond, cancel)
		return ctx
	}
	p, err := s.Patterns(soon(), all)
	if err != nil || !p.Truncated || p.Lines >= lines {
		t.Errorf("patterns of %d lines, truncated %t, %v", p.Lines, p.Truncated, err)
	}
	r, err := s.Search(soon(), all)
	if err != nil || !r.Truncated || r.Total >= lines {
		t.Errorf("a search of %d lines, truncated %t, %v", r.Total, r.Truncated, err)
	}
	if r, err := s.Search(context.Background(), all); err != nil || r.Truncated || r.Total != lines {
		t.Errorf("with the time it takes: %d lines, truncated %t, %v", r.Total, r.Truncated, err)
	}
}

func TestSearchesTakeTurns(t *testing.T) {
	ctx, gone := context.WithCancel(context.Background())
	turn := make(turns, 2)
	for range 2 {
		if err := turn.take(ctx, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := turn.take(ctx, time.Millisecond); !errors.Is(err, errBusy) {
		t.Errorf("a third: %v", err)
	}
	time.AfterFunc(5*time.Millisecond, turn.leave)
	if err := turn.take(ctx, time.Minute); err != nil {
		t.Errorf("once one ended: %v", err)
	}
	gone()
	if err := turn.take(ctx, time.Minute); !errors.Is(err, context.Canceled) {
		t.Errorf("of one who left: %v", err)
	}
	if searchWait+searchTimeout > 38*time.Second {
		t.Error("the server gives up before the store answers")
	}
}

// syncs is a streams file that says when it was synced.
type syncs struct {
	io.WriteCloser
	n    int
	fail bool
}

func (f *syncs) Sync() error {
	if f.fail {
		return errors.New("input/output error")
	}
	f.n++
	return nil
}

// A stream's name reaches the disk before its first lines do: lines whose
// stream a power cut took could never be read again.
func TestStreamsReachTheDiskFirst(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{})
	f := &syncs{WriteCloser: s.sw}
	s.sw = f
	line := func(pod string, sec int) {
		t.Helper()
		if _, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: pod}, Entries: []Entry{{Time: at(sec), Text: "x"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	chunks := func() (n int) {
		for _, g := range s.segs {
			n += len(g.chunks)
		}
		return n
	}
	line("a", 1)
	f.fail = true
	if s.Flush(true) == nil || chunks() != 0 {
		t.Errorf("%d chunks of a stream that is not on the disk", chunks())
	}
	f.fail = false
	for i, want := range []int{1, 1, 2} {
		if err := s.Flush(true); err != nil {
			t.Fatal(err)
		}
		if f.n != want || chunks() != i+1 {
			t.Errorf("flush %d: synced %d times, want %d; %d chunks", i, f.n, want, chunks())
		}
		// No new name, no sync.
		line([]string{"a", "b", "b"}[i], 2+i)
	}
}

// A store whose names cannot be written anew, as on a full disk, opens all
// the same: only then can it let old hours go.
func TestOpenWithoutRoom(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	line := func(pod string) {
		t.Helper()
		if _, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: pod}, Entries: []Entry{{Time: at(1), Text: "of " + pod}}}}); err != nil {
			t.Fatal(err)
		}
	}
	line("a")
	s.Close()
	path := filepath.Join(dir, "streams.jsonl")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"id":9,"lab`)
	f.Close()
	// Nothing can be written aside where a directory is.
	if err := os.MkdirAll(filepath.Join(path+".tmp", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, pod := range []string{"b", "c"} {
		s = open(t, dir, c, Options{})
		line(pod)
		s.Close()
	}
	s = open(t, dir, c, Options{})
	got := texts(search(t, s, Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(10))}))
	slices.Sort(got)
	if !slices.Equal(got, []string{"of a", "of b", "of c"}) {
		t.Errorf("after the restarts: %v", got)
	}
}

// A power cut can leave zeros where the last entries of an hour's index
// were (ext4 does). The hour's other lines are there, those written after
// it too, and it is compacted all the same.
func TestZerosInAnIndex(t *testing.T) {
	for _, before := range []int{0, 2} {
		dir := t.TempDir()
		c := &clock{now: t0}
		s := open(t, dir, c, Options{})
		line := func(n int) {
			t.Helper()
			if _, _, err := s.Append("prod", []Push{{Labels: Labels{Pod: "a"}, Entries: []Entry{{Time: at(n), Text: fmt.Sprint("line ", n)}}}}); err != nil {
				t.Fatal(err)
			}
			if err := s.Flush(true); err != nil {
				t.Fatal(err)
			}
		}
		var want []string
		for n := range before {
			line(n + 1)
			want = append(want, fmt.Sprint("line ", n+1))
		}
		if before == 0 {
			line(1)
		}
		s.Close()
		idx := filepath.Join(dir, "segments", t0.UTC().Format("2006010215")+".idx")
		b, err := os.ReadFile(idx)
		if err != nil {
			t.Fatal(err)
		}
		zeros := make([]byte, 2*metaSize)
		// The first of them only from its second word on.
		zeros[0] = 1
		// At its end, as a power cut leaves them.
		if err := os.WriteFile(idx, append(b[:before*metaSize:before*metaSize], zeros...), 0o644); err != nil {
			t.Fatal(err)
		}
		s = open(t, dir, c, Options{})
		if st := s.Stats(); st.Chunks != before || (before > 0) != (st.Oldest > 0) {
			t.Errorf("%d before: %+v", before, st)
		}
		line(5)
		want = append(want, "line 5")
		s.Close()
		// In its middle, as a version that took them for entries went on.
		if b, err = os.ReadFile(idx); err != nil {
			t.Fatal(err)
		}
		if len(b) != (before+1)*metaSize {
			t.Errorf("%d before: an index of %d bytes, %d entries", before, len(b), len(b)/metaSize)
		}
		b = append(append(bytes.Clone(b[:before*metaSize]), zeros...), b[before*metaSize:]...)
		if err := os.WriteFile(idx, b, 0o644); err != nil {
			t.Fatal(err)
		}
		s = open(t, dir, c, Options{})
		line(6)
		want = append(want, "line 6")
		s.Close()
		s = open(t, dir, c, Options{})
		check := func(when string) {
			t.Helper()
			got := texts(search(t, s, Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(10))}))
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%d before, %s: %v, want %v", before, when, got, want)
			}
			if st := s.Stats(); st.Oldest < at(0) {
				t.Errorf("%d before, %s: the oldest line is of %d", before, when, st.Oldest)
			}
		}
		check("after a restart")
		c.now = t0.Add(5 * time.Hour)
		if n, err := s.Compact(); n != 1 || err != nil {
			t.Errorf("%d before: compacted %d: %v", before, n, err)
		}
		check("compacted")
	}
}

// A batch sent again under its name is not kept again; one that could not
// be kept is, and so is another source's of the same name. Old names go.
func TestAppendBatch(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{})
	push := func(source, batch string, n int) (int, error) {
		got, _, err := s.AppendBatch(source, batch, []Push{{Labels: Labels{Pod: "a"}, Entries: []Entry{{Time: at(n), Text: fmt.Sprint(source, n)}}}})
		return got, err
	}
	for _, x := range []struct {
		source, batch string
		n             int
	}{{"prod", "x", 1}, {"prod", "x", 1}, {"test", "x", 2}, {"prod", "y", 3}, {"prod", "", 4}, {"prod", "", 4}, {"prod", "x", 1}} {
		if got, err := push(x.source, x.batch, x.n); got != 1 || err != nil {
			t.Errorf("%+v: %d %v", x, got, err)
		}
	}
	w := &halfWriter{WriteCloser: s.sw, full: true}
	s.sw = w
	late := []Push{{Labels: Labels{Pod: "new"}, Entries: []Entry{{Time: at(5), Text: "late"}}}}
	if _, _, err := s.AppendBatch("prod", "z", late); err == nil {
		t.Error("a full disk took a new stream")
	}
	w.full = false
	if got, _, err := s.AppendBatch("prod", "z", late); got != 1 || err != nil {
		t.Errorf("again: %d %v", got, err)
	}
	got := texts(search(t, s, Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(10))}))
	slices.Sort(got)
	if want := []string{"late", "prod1", "prod3", "prod4", "prod4", "test2"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	for i := range batchesKept + 5 {
		push("prod", fmt.Sprint("n", i), 6)
	}
	if len(s.took) != batchesKept || len(s.tookOrder) != batchesKept {
		t.Errorf("%d names, %d in order", len(s.took), len(s.tookOrder))
	}
}

// A body that did not come whole is to be sent again, which a shipper does
// for all but 400 and 413; one that is no push, or too large, is not.
func TestIngestCutBody(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{})
	h := Ingest(s, map[string]string{"token-0123456789": "prod"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	push := func(gz bool, body io.Reader) int {
		r := httptest.NewRequest(http.MethodPost, "/logs/v1/push", body)
		r.Header.Set("Authorization", "Bearer token-0123456789")
		if gz {
			r.Header.Set("Content-Encoding", "gzip")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	text := `{"streams": [{"labels": {"pod": "a"}, "entries": [{"m": "x"}]}]}`
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	io.WriteString(zw, text)
	zw.Close()
	cut := func(s string) io.Reader {
		return io.MultiReader(strings.NewReader(s), iotest.ErrReader(io.ErrUnexpectedEOF))
	}
	for name, x := range map[string]struct {
		gz   bool
		body io.Reader
		want int
	}{
		"whole":             {false, strings.NewReader(text), 200},
		"whole, gzipped":    {true, bytes.NewReader(z.Bytes()), 200},
		"cut":               {false, cut(text[:20]), 408},
		"cut in the header": {true, cut(z.String()[:5]), 408},
		"cut, gzipped":      {true, cut(z.String()[:20]), 408},
		"half a file":       {true, strings.NewReader(z.String()[:20]), 400},
		"no push":           {false, strings.NewReader("x"), 400},
		"too large":         {false, io.LimitReader(endless{}, maxPushBody+1), 400},
	} {
		if got := push(x.gz, x.body); got != x.want {
			t.Errorf("%s: %d, want %d", name, got, x.want)
		}
	}
}

type endless struct{}

func (endless) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = ' '
	}
	return len(b), nil
}
