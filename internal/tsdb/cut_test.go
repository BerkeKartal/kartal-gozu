package tsdb

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// one is the points of the only series of a pod, by their minute of the
// day.
func one(t *testing.T, db *DB, pod string) map[int]float64 {
	t.Helper()
	got, err := db.Select(0, farFuture, Selector{Matchers: []*Matcher{mustMatch(t, MatchEqual, "pod", pod)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 1 {
		t.Fatalf("%s: %d series", pod, len(got))
	}
	out := map[int]float64{}
	for _, s := range got {
		for _, p := range s.Points {
			out[int(p.T%86400_000)/60_000] = p.V
		}
	}
	return out
}

// A power cut can leave zeros in the middle of what was not synced yet.
// The series of the day after it neither lose their names at the next
// start, nor get the samples of those whose names are gone.
func TestZerosInTheSeriesFile(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	add := func(v float64, pod string, from, n int) {
		t.Helper()
		for m := from; m < from+n; m++ {
			if err := db.Append(day(5, 0).Add(time.Duration(m)*time.Minute), samples(v, pod)); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(1, "a", 0, 10)
	add(2, "b", 10, maxChunkSamples+5) // a chunk of it is in the file
	add(3, "c", 200, maxChunkSamples+5)
	db.Close()
	path := filepath.Join(dir, "2026-10-05", seriesFile)
	b, _ := os.ReadFile(path)
	at := bytes.Index(b, []byte("\n1\t")) + 1
	for i := at; i < at+20; i++ {
		b[i] = 0
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	for i, pod := range []string{"d", "e"} {
		if db, err = openAt(dir, day(5, 0)); err != nil {
			t.Fatal(err)
		}
		add(float64(4+i), pod, 400+i*10, 7)
		db.Close()
	}
	if db, err = openAt(dir, day(5, 0)); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, c := range []struct {
		pod     string
		v       float64
		from, n int
	}{{"a", 1, 0, 10}, {"b", 0, 0, 0}, {"c", 0, 0, 0}, {"d", 4, 400, 7}, {"e", 5, 410, 7}} {
		got := one(t, db, c.pod)
		if len(got) != c.n {
			t.Errorf("%s: %d points, want %d: %v", c.pod, len(got), c.n, got)
		}
		for m := c.from; m < c.from+c.n; m++ {
			if got[m] != c.v {
				t.Errorf("%s: %v at minute %d, want %v", c.pod, got[m], m, c.v)
			}
		}
	}
}

// A chunk damaged on the disk is left out, today and in a day that is
// over; the others are there, and the day can be deleted from.
func TestDamagedChunk(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	for m := range 3 * maxChunkSamples {
		if err := db.Append(day(5, 0).Add(time.Duration(m)*time.Minute), samples(float64(m), "a")); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	path := filepath.Join(dir, "2026-10-05", chunksFile)
	whole, _ := os.ReadFile(path)
	series, _, err := readSeries(filepath.Join(dir, "2026-10-05", seriesFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := scanChunks(path, series); err != nil || len(series[0].chunks) != 3 {
		t.Fatalf("%v: %+v", err, series)
	}
	refs := series[0].chunks
	hurt := func(n int) {
		b := bytes.Clone(whole)
		b[refs[n].off+5] ^= 0xff
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, without int) {
		t.Helper()
		got := one(t, db, "a")
		if len(got) != 2*maxChunkSamples {
			t.Errorf("%s: %d points, want %d", when, len(got), 2*maxChunkSamples)
		}
		for m, v := range got {
			if v != float64(m) || m/maxChunkSamples == without {
				t.Errorf("%s: %v at minute %d", when, v, m)
			}
		}
	}
	for n := range 3 {
		// Read as today, twice, as opening may write the file.
		hurt(n)
		for range 2 {
			if db, err = openAt(dir, day(5, 12)); err != nil {
				t.Fatal(err)
			}
			check("today", n)
			db.Close()
		}
		// And as a day that is over, with the index made before.
		if err := os.WriteFile(path, whole, 0o644); err != nil {
			t.Fatal(err)
		}
		if db, err = openAt(dir, day(6, 12)); err != nil {
			t.Fatal(err)
		}
		one(t, db, "a")
		db.Close()
		hurt(n)
		if db, err = openAt(dir, day(6, 12)); err != nil {
			t.Fatal(err)
		}
		check("yesterday", n)
		db.Close()
	}
	// The time of the last chunk, damaged, can be written anew.
	if db, err = openAt(dir, day(5, 12)); err != nil {
		t.Fatal(err)
	}
	if err := db.Append(day(5, 0).Add((2*maxChunkSamples+5)*time.Minute), samples(7, "a")); err != nil {
		t.Fatal(err)
	}
	if got := one(t, db, "a"); got[2*maxChunkSamples+5] != 7 {
		t.Error("a sample in the damaged chunk's time was not taken")
	}
	db.Close()
	if db, err = openAt(dir, day(6, 12)); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	last := day(5, 0).Add(10 * time.Minute).UnixMilli()
	if _, err := db.Delete(day(5, 0).UnixMilli(), last); err != nil {
		t.Fatalf("deleting: %v", err)
	}
	if got := one(t, db, "a"); len(got) != 2*maxChunkSamples+1-11 {
		t.Errorf("%d points after deleting 11", len(got))
	}
}

// Files a crash left half written go at the next start.
func TestLeftoversGo(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Append(day(5, 1), samples(1, "a")); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for _, name := range []string{"2026-10-05/.open-1", "2026-10-05/.index-2", "2026-10-04.tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if db, err = openAt(dir, day(6, 0)); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, p := range []string{"*/.*", "*.tmp"} {
		if left, _ := filepath.Glob(filepath.Join(dir, p)); len(left) > 0 {
			t.Errorf("left: %v", left)
		}
	}
	if len(one(t, db, "a")) != 1 {
		t.Error("the sample went too")
	}
}

// A line of the series file that lacks nothing but its end is not taken
// for whole: the next series' would be written on the same line.
func TestSeriesLineWithoutItsEnd(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	for i, pod := range []string{"a", "b"} {
		if err := db.Append(day(5, i+1), samples(1, pod)); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	path := filepath.Join(dir, "2026-10-05", seriesFile)
	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, b[:len(b)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	for i, pod := range []string{"c", "d"} {
		if db, err = openAt(dir, day(5, 0)); err != nil {
			t.Fatal(err)
		}
		if err := db.Append(day(5, i+4), samples(2, pod)); err != nil {
			t.Fatal(err)
		}
		db.Close()
	}
	if db, err = openAt(dir, day(5, 12)); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for pod, n := range map[string]int{"a": 1, "b": 0, "c": 1, "d": 1} {
		if got := one(t, db, pod); len(got) != n {
			t.Errorf("%s: %v, want %d points", pod, got, n)
		}
	}
}
