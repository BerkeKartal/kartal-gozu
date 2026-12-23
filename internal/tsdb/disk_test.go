package tsdb

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fullDisk takes half of each write while it is full, then fails, as a
// disk with a little room left does; a stuck one cannot cut a file short
// then either.
type fullDisk struct {
	*os.File
	full  *bool
	stuck bool
}

func (f fullDisk) Truncate(size int64) error {
	if *f.full && f.stuck {
		return errors.New("input/output error")
	}
	return f.File.Truncate(size)
}

func (f fullDisk) Write(b []byte) (int, error) {
	if !*f.full {
		return f.File.Write(b)
	}
	n, _ := f.File.Write(b[:len(b)/2])
	return n, errors.New("no space left on device")
}

func pointsOf(t *testing.T, db *DB, pod string) []float64 {
	t.Helper()
	sel, err := db.Select(0, farFuture, Match(mustMatch(t, MatchEqual, "pod", pod)))
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != 1 {
		t.Fatalf("%d series of %s", len(sel), pod)
	}
	return values(sel[0])
}

// Once a full disk has room again, the day goes on as if nothing had
// happened: neither a half record nor half a series' line stays between
// what came before and after.
func TestFullDisk(t *testing.T) {
	t.Run("full", func(t *testing.T) { testFullDisk(t, false) })
	t.Run("stuck", func(t *testing.T) { testFullDisk(t, true) })
}

func testFullDisk(t *testing.T, stuck bool) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	full := false
	db.head.chunksW.f = fullDisk{db.head.chunksW.f.(*os.File), &full, stuck}
	db.head.seriesW.f = fullDisk{db.head.seriesW.f.(*os.File), &full, stuck}
	at, n := day(5, 0), 0
	step := func(pods ...string) error {
		at, n = at.Add(15*time.Second), n+1
		return db.Append(at, samples(float64(n), pods...))
	}
	for range 100 {
		if err := step("a", "b"); err != nil {
			t.Fatal(err)
		}
	}
	full = true
	var failed int
	for range 100 {
		if step("a", "new", "b") != nil {
			failed++
		}
	}
	full = false
	if failed != 100 {
		t.Errorf("%d of 100 writes to a full disk failed", failed)
	}
	for range 400 {
		if err := step("a", "new", "b"); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string) {
		t.Helper()
		// b comes after the series that could not be stored.
		for _, pod := range []string{"a", "b"} {
			if got := pointsOf(t, db, pod); len(got) != 600 || got[599] != 600 {
				t.Errorf("%s: %d samples of %s", when, len(got), pod)
			}
		}
		if got := pointsOf(t, db, "new"); len(got) != 400 {
			t.Errorf("%s: %d samples of the new series", when, len(got))
		}
	}
	check("running")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = openAt(dir, at); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	check("opened again")
}

// A server that crashes in the evening and is up again only after midnight
// (UTC) still has what the last flush wrote.
func TestCrashOverMidnight(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 20))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		if err := db.Append(day(5, 20).Add(time.Duration(i)*15*time.Second), samples(float64(i), "a")); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Flush(); err != nil {
		t.Fatal(err)
	}
	// It is not closed.
	after, err := openAt(dir, day(6, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	if got := pointsOf(t, after, "a"); len(got) != 200 || got[199] != 199 {
		t.Errorf("%d samples of the day before are left", len(got))
	}
	if _, err := os.Stat(filepath.Join(dir, "2026-10-05", openFile)); !os.IsNotExist(err) {
		t.Error("the day's open chunks are still aside")
	}
}

// Compacting today on a full disk leaves it as it was: once there is room
// again, samples reach the disk, those taken meanwhile too.
func TestCompactOnAFullDisk(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	at, n := day(5, 0), 0
	step := func() error {
		at, n = at.Add(15*time.Second), n+1
		return db.Append(at, samples(float64(n), "a"))
	}
	for range 50 {
		if err := errors.Join(step(), db.head.cutOpen()); err != nil {
			t.Fatal(err)
		}
	}
	step()
	full := true
	db.head.chunksW.f = fullDisk{db.head.chunksW.f.(*os.File), &full, false}
	if done, err := db.Compact(); err == nil || len(done) > 0 {
		t.Fatalf("compacted %v on a full disk: %v", done, err)
	}
	full = false
	for range 249 {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = openAt(dir, at); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := pointsOf(t, db, "a"); len(got) != 300 || got[299] != 300 {
		t.Errorf("%d samples", len(got))
	}
}

// Deleting all of today makes room on a full disk; deleting a part of it
// needs some, and leaves it as it was without.
func TestDeleteOnAFullDisk(t *testing.T) {
	db, err := openAt(t.TempDir(), day(5, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	for i := range 50 {
		if err := db.Append(day(5, 0).Add(time.Duration(i+1)*time.Minute), samples(float64(i), "a")); err != nil {
			t.Fatal(err)
		}
	}
	full := true
	db.head.chunksW.f = fullDisk{db.head.chunksW.f.(*os.File), &full, false}
	if _, err := db.Delete(day(5, 0).UnixMilli(), day(5, 0).Add(10*time.Minute).UnixMilli()); err == nil {
		t.Error("a part of today was deleted on a full disk")
	}
	if got := pointsOf(t, db, "a"); len(got) != 50 {
		t.Errorf("%d samples after a deletion that failed", len(got))
	}
	res, err := db.Delete(day(5, 0).UnixMilli(), day(6, 0).UnixMilli())
	if err != nil || len(res.Removed) != 1 {
		t.Fatalf("today could not be deleted: %+v, %v", res, err)
	}
	if err := db.Append(day(5, 2), samples(1, "a")); err != nil {
		t.Fatal(err)
	}
	if got := pointsOf(t, db, "a"); len(got) != 1 {
		t.Errorf("%d samples after all were deleted", len(got))
	}
}

// When a day ends while the disk is full, what is in memory alone is not
// given up: the day goes on until it can be written.
func TestMidnightOnAFullDisk(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 23))
	if err != nil {
		t.Fatal(err)
	}
	full := false
	db.head.chunksW.f = fullDisk{File: db.head.chunksW.f.(*os.File), full: &full}
	at := day(5, 23).Add(45 * time.Minute)
	for i := range 40 {
		if err := db.Append(at.Add(time.Duration(i)*15*time.Second), samples(float64(i), "a", "b")); err != nil {
			t.Fatal(err)
		}
	}
	full = true
	if err := db.Append(day(6, 0), samples(100, "a", "b")); err == nil {
		t.Error("the day ended on a full disk")
	}
	full = false
	if err := db.Append(day(6, 0).Add(time.Minute), samples(101, "a", "b")); err != nil {
		t.Fatal(err)
	}
	for _, pod := range []string{"a", "b"} {
		if got := pointsOf(t, db, pod); len(got) != 41 || got[39] != 39 || got[40] != 101 {
			t.Errorf("%d samples of %s", len(got), pod)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// A server that crashed on a full disk, and was up again only the next
// day, shows the end of the day before once there is room.
func TestDayFinishedLater(t *testing.T) {
	dir := t.TempDir()
	db, err := openAt(dir, day(5, 20))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		if err := db.Append(day(5, 20).Add(time.Duration(i)*15*time.Second), samples(float64(i), "a")); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Flush(); err != nil {
		t.Fatal(err)
	}
	db.head.seriesW.f.Close()
	db.head.chunksW.f.Close()
	db.head.block.close()
	// The day's file cannot be written: a directory is in its place.
	chunks := filepath.Join(dir, "2026-10-05", chunksFile)
	if err := os.Rename(chunks, chunks+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(chunks, 0o755); err != nil {
		t.Fatal(err)
	}
	if db, err = openAt(dir, day(6, 9)); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := os.Remove(chunks); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(chunks+".aside", chunks); err != nil {
		t.Fatal(err)
	}
	if err := db.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := pointsOf(t, db, "a"); len(got) != 40 {
		t.Errorf("%d of 40 samples", len(got))
	}
}
