package tsdb

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A new day that cannot be opened (no room on the disk for its directory)
// is tried again: samples are taken as soon as it can, not only once the
// server is started again. The day before stays readable meanwhile.
func TestNewDayThatCannotOpen(t *testing.T) {
	root := t.TempDir()
	day1 := time.Date(2026, 12, 1, 23, 59, 0, 0, time.UTC)
	db, err := OpenAt(root, day1)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	up := []Sample{{Labels: Labels{{MetricName, "up"}}, Type: "gauge", Value: 1}}
	points := func() int {
		t.Helper()
		got, err := db.Select(day1.UnixMilli(), day1.Add(24*time.Hour).UnixMilli(), Selector{})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range got {
			n += len(s.Points)
		}
		return n
	}
	if err := db.Append(day1, up); err != nil {
		t.Fatal(err)
	}
	inTheWay := filepath.Join(root, "2026-12-02")
	if err := os.WriteFile(inTheWay, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if err := db.Append(day1.Add(time.Duration(i)*time.Minute), up); err == nil {
			t.Fatal("the new day opened over a file")
		}
	}
	if n := points(); n != 1 {
		t.Errorf("%d samples of the day before", n)
	}
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	if err := db.Append(day1.Add(4*time.Minute), up); err != nil {
		t.Fatalf("once there is room: %v", err)
	}
	if err := db.Flush(); err != nil {
		t.Error(err)
	}
	if n := points(); n != 2 {
		t.Errorf("%d samples in all", n)
	}
}

// So is today, where it could not be opened again after a deletion.
func TestTodayOpensAgain(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	db, err := OpenAt(root, now)
	if err != nil {
		t.Fatal(err)
	}
	up := []Sample{{Labels: Labels{{MetricName, "up"}}, Type: "gauge", Value: 1}}
	if err := db.Append(now, up); err != nil {
		t.Fatal(err)
	}
	// As a deletion leaves it when opening today again fails.
	if err := db.head.closeWriters(); err != nil {
		t.Fatal(err)
	}
	if err := db.Append(now.Add(time.Minute), up); err != nil {
		t.Fatalf("today did not open again: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Error(err)
	}
	if db, err = OpenAt(root, now); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.Select(now.UnixMilli(), now.Add(time.Hour).UnixMilli(), Selector{})
	if err != nil || len(got) != 1 || len(got[0].Points) != 2 {
		t.Errorf("%+v %v", got, err)
	}
}
