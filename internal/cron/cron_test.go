package cron

import (
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	ist, err := Zone("")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, ist)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct{ expr, from, want string }{
		{"0 3 * * *", "2026-11-26 02:59", "2026-11-26 03:00"},
		{"0 3 * * *", "2026-11-26 03:00", "2026-11-27 03:00"},
		{"*/15 * * * *", "2026-11-26 10:07", "2026-11-26 10:15"},
		{"30 8-18/2 * * mon-fri", "2026-11-27 19:00", "2026-11-30 08:30"}, // Friday evening: Monday
		{"0 4 * * 0", "2026-11-26 12:00", "2026-11-29 04:00"},             // Sunday
		{"0 4 * * 7", "2026-11-26 12:00", "2026-11-29 04:00"},
		{"0 0 1 * *", "2026-11-26 12:00", "2026-12-01 00:00"},
		{"0 0 29 2 *", "2026-03-01 00:00", "2028-02-29 00:00"},
		{"0 12 1 * mon", "2026-11-26 12:00", "2026-11-30 12:00"}, // either day field
		{"@daily", "2026-12-31 23:59", "2027-01-01 00:00"},
		{"15 10 * jan,jul *", "2026-11-26 12:00", "2027-01-01 10:15"},
		{"0,30 1 * * *", "2026-11-26 01:10", "2026-11-26 01:30"},
		{"0/1 * * * *", "2026-11-26 10:07", "2026-11-26 10:08"}, // every minute
		{"0 4 * * 1/2", "2026-11-28 12:00", "2026-11-30 04:00"}, // Saturday: Monday, not Sunday as 7
		{"5/9223372036854775807 * * * *", "2026-11-26 01:00", "2026-11-26 01:05"},
	} {
		s, err := Parse(c.expr)
		if err != nil {
			t.Errorf("%s: %v", c.expr, err)
			continue
		}
		if got := s.Next(at(c.from), ist); !got.Equal(at(c.want)) {
			t.Errorf("%s after %s: %s, want %s", c.expr, c.from, got.In(ist).Format("2006-01-02 15:04 Mon"), c.want)
		}
	}
	// In a zone that changes its clocks, the hour skipped is skipped and
	// the hour repeated runs once.
	berlin, _ := time.LoadLocation("Europe/Berlin")
	s, _ := Parse("30 2 * * *")
	from := time.Date(2026, 3, 29, 0, 0, 0, 0, berlin)
	if got := s.Next(from, berlin); got.Day() != 30 || got.Hour() != 2 {
		t.Errorf("over the spring change: %s", got)
	}
	from = time.Date(2026, 10, 25, 2, 31, 0, 0, berlin)
	if got := s.Next(from, berlin); !got.After(from) || got.Day() != 26 {
		t.Errorf("over the autumn change: %s", got)
	}
	if never, _ := Parse("0 0 30 2 *"); !never.Next(at("2026-01-01 00:00"), ist).IsZero() {
		t.Error("30 February came")
	}
}

func TestParseRefuses(t *testing.T) {
	for _, expr := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
		"*/0 * * * *", "5-1 * * * *", "a * * * *", "* * * * * *"} {
		if _, err := Parse(expr); err == nil {
			t.Errorf("%q was taken", expr)
		}
	}
}

// within fails the test when f does not end soon.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s does not end", what)
	}
}

// A step may be larger than its field: the first value is all it gives,
// however large.
func TestLargeSteps(t *testing.T) {
	for _, step := range []string{"90", "9223372036854775807"} {
		within(t, "a step of "+step, func() {
			s, err := Parse("0 0 */" + step + " * *")
			if err != nil {
				t.Error(err)
				return
			}
			from := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
			if got := s.Next(from, time.UTC); !got.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("a step of %s: %s", step, got)
			}
		})
	}
}

// Every day is every day, however it is written: the day of the week then
// decides alone.
func TestEveryDayInSteps(t *testing.T) {
	for _, expr := range []string{"0 3 */1 * mon", "0 3 1,* * mon", "0 3 *,*/10 * mon"} {
		s, err := Parse(expr)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Next(time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), time.UTC); got.Weekday() != time.Monday {
			t.Errorf("%s: on a %s", expr, got.Weekday())
		}
	}
}

// In some zones the clocks change at midnight, so that a day begins at
// one: looking for the next time goes on past such a day.
func TestDaysWithoutMidnight(t *testing.T) {
	for _, zone := range []string{"Africa/Cairo", "Asia/Beirut", "America/Santiago", "America/Havana", "Asia/Tehran", "America/Sao_Paulo", "America/Asuncion", "Europe/Istanbul"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		for _, expr := range []string{"0 12 * * mon", "0 12 1 * *", "30 0 * * *", "0 0 * * fri,sun"} {
			s, err := Parse(expr)
			if err != nil {
				t.Fatal(err)
			}
			within(t, expr+" in "+zone, func() {
				at := time.Date(2014, 1, 1, 0, 0, 0, 0, loc)
				for n := 0; at.Year() < 2027; n++ {
					next := s.Next(at, loc)
					if !next.After(at) || next.Sub(at) > 32*24*time.Hour {
						t.Errorf("%s in %s: %s after %s", expr, zone, next, at)
						return
					}
					at = next
				}
			})
		}
	}
}
