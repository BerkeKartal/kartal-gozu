package tsdb

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Whatever is done to a store, in any order, it holds what a plain list of
// the samples would.
func TestAgainstAPlainList(t *testing.T) {
	for seed := range uint64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			againstAPlainList(t, seed)
		})
	}
}

func againstAPlainList(t *testing.T, seed uint64) {
	r := rand.New(rand.NewPCG(seed, 1))
	dir := t.TempDir()
	now := day(5, 0)
	db, err := openAt(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	pods := []string{"a", "b", "c", "d"}
	model := map[string][]Point{}
	var did []string
	moment := func() int64 {
		return day(5, 0).UnixMilli() + r.Int64N(now.Add(time.Hour).UnixMilli()-day(5, 0).UnixMilli())
	}
	reopen := func() {
		if db, err = openAt(dir, now); err != nil {
			t.Fatalf("seed %d: %v: %v", seed, did, err)
		}
	}
	for range 400 {
		switch op := r.IntN(100); {
		case op < 60:
			// A run of samples, or some long after the last.
			every, n := 15*time.Second, 1+r.IntN(200)
			if r.IntN(8) == 0 {
				every, n = time.Duration(1+r.IntN(400))*time.Minute, 1+r.IntN(4)
			}
			did = append(did, fmt.Sprintf("append %d every %s", n, every))
			for range n {
				now = now.Add(every)
				some := pods[r.IntN(2) : 2+r.IntN(3)]
				v := float64(r.IntN(50))
				if err := db.Append(now, samples(v, some...)); err != nil {
					t.Fatal(err)
				}
				for _, p := range some {
					model[p] = append(model[p], Point{now.UnixMilli(), v})
				}
			}
		case op < 68:
			did = append(did, "flush")
			if err := db.Flush(); err != nil {
				t.Fatal(err)
			}
		case op < 74:
			did = append(did, "crash after a flush")
			if err := db.Flush(); err != nil {
				t.Fatal(err)
			}
			db.head.seriesW.f.Close()
			db.head.chunksW.f.Close()
			db.head.block.close()
			reopen()
		case op < 80:
			did = append(did, "close")
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if r.IntN(3) == 0 {
				now = now.Add(time.Duration(r.IntN(30)) * time.Hour)
			}
			reopen()
		case op < 84:
			did = append(did, "compact")
			if _, err := db.Compact(); err != nil {
				t.Fatal(err)
			}
		case op < 86:
			did = append(did, "cut")
			if err := db.head.cutOpen(); err != nil {
				t.Fatal(err)
			}
		case op < 91:
			from, to := moment(), moment()
			if from > to {
				from, to = to, from
			}
			if r.IntN(3) > 0 {
				to = min(to, from+r.Int64N(6*3600_000))
			}
			did = append(did, fmt.Sprintf("delete %d to %d", from, to))
			if _, err := db.Delete(from, to); err != nil {
				t.Fatal(err)
			}
			for p, pts := range model {
				model[p] = slices.DeleteFunc(pts, func(x Point) bool { return x.T >= from && x.T <= to })
			}
		default:
			from, to := moment(), moment()
			if from > to {
				from, to = to, from
			}
			if r.IntN(3) == 0 {
				from, to = 0, farFuture
			}
			want := map[string][]Point{}
			for p, pts := range model {
				for _, x := range pts {
					if x.T >= from && x.T <= to {
						want[p] = append(want[p], x)
					}
				}
			}
			found, err := db.Select(from, to, Selector{})
			if err != nil {
				t.Fatal(err)
			}
			got, each := map[string][]Point{}, map[string][]Point{}
			for _, s := range found {
				got[s.Labels.Get("pod")] = s.Points
			}
			if err := db.Each(from, to, Selector{}, func(s Series) error {
				each[s.Labels.Get("pod")] = slices.Clone(s.Points)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(each, want) {
				for _, p := range pods {
					t.Errorf("%s: %d samples, Select has %d and Each %d", p, len(want[p]), len(got[p]), len(each[p]))
				}
				t.Fatalf("seed %d after %v", seed, did[max(0, len(did)-12):])
			}
		}
	}
}
