package logstore

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// one appends lines to one file's stream, all of the time given.
func one(t *testing.T, s *Store, time int64, lines ...string) {
	t.Helper()
	p := Push{Labels: Labels{Host: "app1", File: "/var/log/app.log"}}
	for _, l := range lines {
		p.Entries = append(p.Entries, Entry{Time: time, Text: l})
	}
	if n, _, err := s.Append("servers", []Push{p}); err != nil || n != len(lines) {
		t.Fatalf("%d lines kept, %v", n, err)
	}
}

// TestLinesOfOneMoment has a file write hundreds of lines within a second
// it names no finer: a search answers with the last of them, or the first,
// in the order they were written, wherever they are kept.
func TestLinesOfOneMoment(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	var all []string
	add := func(sec, n int) {
		var l []string
		for range n {
			l = append(l, fmt.Sprintf("line %d", len(all)+len(l)))
		}
		all = append(all, l...)
		one(t, s, at(sec), l...)
	}
	add(1, 40)
	add(2, 150)
	s.Flush(true)
	add(2, 150)
	s.Flush(true)
	add(2, 60) // in memory
	check := func(state string) {
		t.Helper()
		for _, limit := range []int{7, 100, 390, 1000} {
			q := Query{From: Nanos(at(0)), To: Nanos(at(60)), Limit: limit}
			want := slices.Clone(all)
			slices.Reverse(want)
			if got := texts(search(t, s, q)); !slices.Equal(got, want[:min(limit, len(want))]) {
				t.Errorf("%s, the newest %d: %.300q", state, limit, got)
			}
			q.Asc = true
			if got := texts(search(t, s, q)); !slices.Equal(got, all[:min(limit, len(all))]) {
				t.Errorf("%s, the oldest %d: %.300q", state, limit, got)
			}
		}
	}
	check("as written")
	c.now = c.now.Add(3 * time.Hour)
	if err := s.Flush(true); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Compact(); n != 1 || err != nil {
		t.Fatalf("compacted %d, %v", n, err)
	}
	check("compacted")
}

// TestSearchOfWhatIsGone asks for a time older than what is kept: there is
// nothing, and that is no error.
func TestSearchOfWhatIsGone(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{Retention: 24 * time.Hour})
	one(t, s, at(-1), "kept")
	if r := search(t, s, Query{From: Nanos(at(-90000)), To: Nanos(at(-89000)), Buckets: 60, Facets: true}); len(r.Lines) != 0 || r.Total != 0 {
		t.Errorf("found %v", texts(r))
	}
	if r := search(t, s, Query{From: Nanos(at(-90000))}); len(r.Lines) != 1 {
		t.Errorf("from before it: %v", texts(r))
	}
}

func TestQuotedBackslashes(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	lines := []string{`cannot open C:\temp\new files\a.txt`, `user said "hello there" twice`, `cannot open C:tempnew files`}
	one(t, s, at(1), lines...)
	for text, want := range map[string][]int{
		`"c:\temp\new files"`:       {0},
		`"C:\\temp\\new files"`:     {0},
		`"said \"hello there\" tw"`: {1},
		`"cannot open"`:             {0, 2},
	} {
		var expect []string
		for _, i := range want {
			expect = append(expect, lines[i])
		}
		if got := texts(search(t, s, Query{Text: text, From: Nanos(at(0)), To: Nanos(at(60)), Asc: true})); !slices.Equal(got, expect) {
			t.Errorf("%s finds %q, not %q", text, got, expect)
		}
	}
}

// TestClockPutBack starts with a clock hours ahead, as of a machine that
// takes its hardware clock's time for UTC, and has the hour it is in truth
// compacted before the clock is put right: what is written then is still
// there after a restart.
func TestClockPutBack(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	one(t, s, at(0), "before")
	s.Flush(true)
	c.now = t0.Add(3 * time.Hour)
	one(t, s, at(3*3600), "ahead")
	s.Flush(true)
	if n, err := s.Compact(); n != 1 || err != nil {
		t.Fatalf("compacted %d, %v", n, err)
	}
	c.now = t0.Add(10 * time.Minute)
	one(t, s, at(600), "put right")
	s.Flush(true)
	one(t, s, at(601), "and on")
	want := []string{"before", "put right", "and on", "ahead"}
	q := Query{From: Nanos(at(0)), To: Nanos(at(4 * 3600)), Asc: true}
	if got := texts(search(t, s, q)); !slices.Equal(got, want) {
		t.Errorf("before the restart: %q", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir, c, Options{})
	if got := texts(search(t, s, q)); !slices.Equal(got, want) {
		t.Errorf("after it: %q", got)
	}
}

// TestSearchWhileAnHourGoesOn searches while the first line after a restart
// is written, which opens the hour's files again: the search reads on.
func TestSearchWhileAnHourGoesOn(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	one(t, s, at(0), "before")
	s.Close()
	s = open(t, dir, c, Options{})
	q := Query{Everything: true}
	p, err := s.plan(q)
	if err != nil {
		t.Fatal(err)
	}
	found := s.candidates(q, p, false)
	one(t, s, at(1), "after")
	if err := s.Flush(true); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Fatalf("%d chunks", len(found))
	}
	if _, err := found[0].read(); err != nil {
		t.Errorf("the chunk a search had found: %v", err)
	}
}

// TestNothingLeftOfAnHour opens a store with the files of an hour of which
// a crash left nothing that can be read: they go.
func TestNothingLeftOfAnHour(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	one(t, s, at(0), "kept")
	s.Close()
	base := filepath.Join(dir, "segments", "2026112803")
	os.WriteFile(base+".seg", []byte("half a chunk"), 0o644)
	os.WriteFile(base+".idx", nil, 0o644)
	s = open(t, dir, c, Options{})
	for _, ext := range []string{".seg", ".idx"} {
		if _, err := os.Stat(base + ext); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", ext, err)
		}
	}
	if r := search(t, s, Query{}); len(r.Lines) != 1 {
		t.Errorf("found %v", texts(r))
	}
}

// Long whole numbers, as IDs are, are told apart to the last digit; short
// ones are compared as numbers, however they are written.
func TestFieldsThatAreNumbers(t *testing.T) {
	const id = "1764410400123456789"
	for _, c := range []struct {
		query, line string
		want        bool
	}{
		{"id=" + id, `{"id":` + id + `}`, true},
		{"id=" + id, `{"id":"` + id + `"}`, true},
		{"id=" + id, `{"id":1764410400123456790}`, false},
		{"id!=" + id, `{"id":1764410400123456790}`, true},
		{"id=" + id, "level=info id=1764410400123456790", false},
		{"id=" + id, "level=info id=" + id, true},
		{"id~789$", `{"id":` + id + `}`, true},
		{"code=200", `{"code":200.0}`, true},
		{"code=200", `{"code":2e2}`, true},
		{"code=200", "level=info code=0200", true},
		{"took>1.5", `{"took":1.50}`, false},
		{"took>=1.5", `{"took":"1500ms"}`, true},
		{"took>1.5", "level=info took=2s", true},
		{"list=[1,2]", `{"list":[1,2]}`, true},
		// Not a JSON object to its end: the pair as text.
		{"a=1", `{"a":1} and more`, false},
		{"a=1", `{"a":1}   `, true},
	} {
		m, err := parseText(c.query)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.match(c.line); got != c.want {
			t.Errorf("%s in %s: %v", c.query, c.line, got)
		}
	}
}
