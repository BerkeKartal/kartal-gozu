package tsdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

// longStore has more days than stay loaded, with a sample of each series
// every six hours. Some values are such that JSON writes them differently.
func longStore(t *testing.T) (*DB, string, []Labels, int64, int64) {
	t.Helper()
	dir := t.TempDir()
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	end := start.Add(20 * 24 * time.Hour) // over the new year
	db, err := OpenAt(dir, start)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var all []Labels
	for _, app := range []string{"web", "web-2", `we"b`, `we\b`, "<web>", "a&b", "büro", "we\tb", `","web`, "", "bad\xffbyte"} {
		for _, name := range []string{"requests_total", "up"} {
			all = append(all, FromMap(name, map[string]string{"app": app, "pod": app + "-1"}))
		}
	}
	for i, at := 0, start; !at.After(end); i, at = i+1, at.Add(6*time.Hour) {
		var in []Sample
		for j, ls := range all {
			if day := i / 4; day%3 == j%3 { // not every series every day
				in = append(in, Sample{Labels: ls, Type: "gauge", Value: float64(i*100 + j)})
			}
		}
		if err := db.Append(at, in); err != nil {
			t.Fatal(err)
		}
	}
	return db, dir, all, start.UnixMilli(), end.UnixMilli()
}

// daily is what sel picks, read a day at a time.
func daily(t *testing.T, db *DB, from, to int64, sel Selector) map[string][]Point {
	t.Helper()
	out := map[string][]Point{}
	const day = int64(24 * time.Hour / time.Millisecond)
	for at := from; at <= to; at += day {
		got, err := db.Select(at, min(at+day-1, to), sel)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range got {
			out[s.Labels.String()] = append(out[s.Labels.String()], s.Points...)
		}
	}
	return out
}

func whole(t *testing.T, db *DB, from, to int64, sel Selector) map[string][]Point {
	t.Helper()
	out, each := map[string][]Point{}, map[string][]Point{}
	got, err := db.Select(from, to, sel)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range got {
		out[s.Labels.String()] = s.Points
	}
	if err := db.Each(from, to, sel, func(s Series) error {
		each[s.Labels.String()] = slices.Clone(s.Points)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, each) {
		t.Errorf("Select and Each differ:\n%v\n%v", out, each)
	}
	return out
}

func matcher(t *testing.T, typ MatchType, name, value string) *Matcher {
	t.Helper()
	m, err := NewMatcher(typ, name, value)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestLongQueryReadsTheSame(t *testing.T) {
	db, _, all, from, to := longStore(t)
	sels := map[string]Selector{
		"all":        {},
		"name":       Match(matcher(t, MatchEqual, MetricName, "up")),
		"none":       Match(matcher(t, MatchEqual, MetricName, "u")),
		"regexp":     Match(matcher(t, MatchEqual, MetricName, "up"), matcher(t, MatchRegexp, "app", "web.*")),
		"not":        Match(matcher(t, MatchEqual, MetricName, "up"), matcher(t, MatchNotEqual, "app", "web")),
		"without":    Match(matcher(t, MatchEqual, MetricName, "up"), matcher(t, MatchEqual, "app", "")),
		"only match": Match(matcher(t, MatchRegexp, "app", ".*b")),
		"kept": {Matchers: []*Matcher{matcher(t, MatchEqual, MetricName, "up")},
			Keep: func(ls Labels) bool { return ls.Get("app") == "web-2" }},
	}
	for _, ls := range all {
		app := ls.Get("app")
		sels[fmt.Sprintf("app %q", app)] = Match(matcher(t, MatchEqual, "app", app))
	}
	for name, sel := range sels {
		want := daily(t, db, from, to, sel)
		if got := whole(t, db, from, to, sel); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v\nwant %v", name, got, want)
		}
		if len(want) == 0 && name != "none" && name != `app "bad\xffbyte"` {
			t.Errorf("%s picks nothing", name)
		}
	}
}

// A month's query must not drop the days that dashboards look at.
func TestLongQueryLeavesLoadedDays(t *testing.T) {
	db, _, _, from, to := longStore(t)
	sel := Match(matcher(t, MatchEqual, MetricName, "up"))
	const day = int64(24 * time.Hour / time.Millisecond)
	if _, err := db.Select(to-3*day, to, sel); err != nil {
		t.Fatal(err)
	}
	loaded := slices.Clone(db.order)
	if len(loaded) != 3 {
		t.Fatalf("loaded %v", loaded)
	}
	for _, s := range []Selector{sel, {}} {
		whole(t, db, from, to, s)
		if !slices.Equal(db.order, loaded) {
			t.Errorf("loaded days are %v, were %v", db.order, loaded)
		}
	}
}

func TestLongQueryOfDamagedDays(t *testing.T) {
	db, dir, _, from, to := longStore(t)
	sel := Match(matcher(t, MatchEqual, "app", "web"))
	want := whole(t, db, from, to, sel)
	db.Close()

	// An index that is gone, or of other series, is made again.
	if err := os.Remove(filepath.Join(dir, "2026-12-22", indexFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "2026-12-23", indexFile), []byte("KGI1 no index"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A line that was cut short ends its day's series.
	f, err := os.OpenFile(filepath.Join(dir, "2026-12-24", seriesFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("99\tgauge\t[[\"app\",\"web\"],[\"po")
	f.Close()

	db, err = OpenAt(dir, time.UnixMilli(to))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := whole(t, db, from, to, sel); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
}

func TestStopEndsQuery(t *testing.T) {
	db, _, _, from, to := longStore(t)
	gone, asked := errors.New("nobody waits"), 0
	sel := Selector{Stop: func() error {
		if asked++; asked == 4 {
			return gone
		}
		return nil
	}}
	for name, f := range map[string]func() error{
		"Select":  func() error { _, err := db.Select(from, to, sel); return err },
		"Each":    func() error { return db.Each(from, to, sel, func(Series) error { return nil }) },
		"Metrics": func() error { _, err := db.Metrics(from, to, sel); return err },
	} {
		asked = 0
		if err := f(); !errors.Is(err, gone) || asked != 4 {
			t.Errorf("%s: %v after %d", name, err, asked)
		}
	}
}
