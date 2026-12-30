package slo

import (
	"context"
	"math"
	"math/rand"
	"strconv"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// Traffic whose requests are known one by one is counted as it was: with
// two Traefiks that restart now and then, reads that fail, and a short
// outage, much of which the counters of its errors are born with.
func TestCountsAreWhatHappened(t *testing.T) {
	const every = 10 * time.Second
	windows := []time.Duration{5 * time.Minute, 30 * time.Minute, time.Hour, 6 * time.Hour}
	var got, want [2]float64 // of the failed requests, and of all
	for seed := range int64(12) {
		r := rand.New(rand.NewSource(seed))
		begin := end.Add(-8 * time.Hour)
		db, err := tsdb.OpenAt(t.TempDir(), begin)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		type traefik struct {
			pod     string
			started time.Time
			count   map[string]float64
		}
		pods := 0
		start := func(at time.Time) *traefik {
			pods++
			return &traefik{"t" + strconv.Itoa(pods), at, map[string]float64{}}
		}
		// One has long been there, with errors of long ago.
		running := []*traefik{start(begin.Add(-500 * time.Hour)), start(begin.Add(-time.Hour))}
		running[0].count["200"], running[0].count["500"] = 1e6, 4000
		outage := end.Add(-time.Duration(3*60+r.Intn(3600)) * time.Second)
		perStep := 5 + r.Intn(100)
		var happened []Count
		for step, at := 0, begin; !at.After(end); step, at = step+1, at.Add(every) {
			if r.Intn(1000) == 0 {
				running[r.Intn(2)] = start(at)
			}
			var c Count
			for range perStep {
				code := []string{"200", "200", "200", "404"}[r.Intn(4)]
				if down := at.After(outage) && at.Before(outage.Add(time.Minute)); r.Intn(20000) == 0 || down && r.Intn(3) == 0 {
					code = []string{"500", "502", "503"}[r.Intn(3)]
					c.Bad++
				} else {
					c.Good++
				}
				running[r.Intn(2)].count[code]++
			}
			happened = append(happened, c)
			// Read every 30 seconds, but for some times that fail.
			if step%3 != 0 || r.Intn(50) == 0 {
				continue
			}
			var page []tsdb.Sample
			for _, x := range running {
				page = append(page, started(x.pod, x.started))
				for code, v := range x.count {
					page = append(page, requests(x.pod, "shop", code, v))
				}
			}
			if err := db.Append(at, page); err != nil {
				t.Fatal(err)
			}
		}
		for _, w := range windows {
			n, err := Store(db).Counts(context.Background(), "shop", end, w)
			if err != nil {
				t.Fatal(err)
			}
			var was Count
			for _, c := range happened[len(happened)-int(w/every):] {
				was.Good, was.Bad = was.Good+c.Good, was.Bad+c.Bad
			}
			// The first and the last read of a window are up to a minute
			// away from its ends, which matters in the shortest.
			if d := math.Abs(n.Bad/n.Total() - was.Bad/was.Total()); !(d < 0.01) {
				t.Errorf("seed %d, %v: %.5f of the requests failed, and it says %.5f", seed, w, was.Bad/was.Total(), n.Bad/n.Total())
			}
			if d := math.Abs(n.Total()/was.Total() - 1); !(d < 0.1) {
				t.Errorf("seed %d, %v: %v requests, and it says %v", seed, w, was.Total(), n.Total())
			}
			got[0], got[1], want[0], want[1] = got[0]+n.Bad, got[1]+n.Total(), want[0]+was.Bad, want[1]+was.Total()
		}
	}
	// Neither too many nor too few on the whole.
	for i, what := range []string{"failed", "of all"} {
		t.Logf("%s: %.0f requests, counted %.0f", what, want[i], got[i])
		if d := math.Abs(got[i]/want[i] - 1); !(d < 0.03) {
			t.Errorf("%s: %.0f requests, counted %.0f", what, want[i], got[i])
		}
	}
}
