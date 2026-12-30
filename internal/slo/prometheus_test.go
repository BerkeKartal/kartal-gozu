package slo

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

var end = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

// store fills a metric store with what page has at each minute, up to end.
func store(t *testing.T, minutes int, page func(minute int) []tsdb.Sample) *tsdb.DB {
	t.Helper()
	begin := end.Add(-time.Duration(minutes) * time.Minute)
	db, err := tsdb.OpenAt(t.TempDir(), begin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for m := 0; m <= minutes; m++ {
		if err := db.Append(begin.Add(time.Duration(m)*time.Minute), page(m)); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func requests(pod, service, code string, v float64) tsdb.Sample {
	return tsdb.Sample{Type: "counter", Value: v, Labels: tsdb.FromMap(traefikRequests, map[string]string{
		"cluster": "production", "namespace": "traefik", "pod": pod, "service": service, "code": code, "method": "GET"})}
}

func started(pod string, at time.Time) tsdb.Sample {
	return tsdb.Sample{Type: "gauge", Value: float64(at.Unix()), Labels: tsdb.FromMap("process_start_time_seconds", map[string]string{
		"cluster": "production", "namespace": "traefik", "pod": pod})}
}

func TestTraefikCounts(t *testing.T) {
	const shop = "shop-web-0123456789abcdef0123@kubernetescrd"
	long := end.Add(-1000 * time.Hour)
	// Two hours of samples, and the last of them looked at: minute 60 is
	// where the window begins.
	for _, x := range []struct {
		name      string
		service   string
		page      func(m int) []tsdb.Sample
		good, bad float64
		err       error
	}{
		{name: "steady traffic", service: shop, page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{started("t1", long), requests("t1", shop, "200", 5000+float64(m*100)), requests("t1", shop, "502", 7+float64(m))}
		}, good: 6000, bad: 60},
		{name: "only a 5xx is bad", service: shop, page: func(m int) []tsdb.Sample {
			var out []tsdb.Sample
			for _, code := range []string{"0", "200", "301", "404", "499", "500", "503"} {
				out = append(out, requests("t1", shop, code, float64(m)))
			}
			return out
		}, good: 300, bad: 120},
		{name: "two Traefiks", service: shop, page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{requests("t1", shop, "200", float64(m)), requests("t2", shop, "200", float64(2*m)), requests("t2", shop, "500", float64(m))}
		}, good: 180, bad: 60},
		{name: "an outage's errors, all there at once", service: shop, page: func(m int) []tsdb.Sample {
			out := []tsdb.Sample{started("t1", long), requests("t1", shop, "200", 5000)}
			if m >= 90 {
				out = append(out, requests("t1", shop, "503", 50))
			}
			return out
		}, bad: 50},
		{name: "the errors of before the window are not of it", service: shop, page: func(m int) []tsdb.Sample {
			out := []tsdb.Sample{started("t1", long), requests("t1", shop, "200", float64(m))}
			if m >= 30 {
				out = append(out, requests("t1", shop, "503", 50))
			}
			return out
		}, good: 60},
		{name: "a Traefik that is read for the first time, after serving for weeks", service: shop, page: func(m int) []tsdb.Sample {
			if m < 90 {
				return nil
			}
			return []tsdb.Sample{started("t1", long), requests("t1", shop, "200", 1e6+float64(m-90)), requests("t1", shop, "500", 4000)}
		}, good: 30},
		{name: "a Traefik that started within the window", service: shop, page: func(m int) []tsdb.Sample {
			if m < 90 {
				return []tsdb.Sample{requests("t1", shop, "200", float64(m))}
			}
			return []tsdb.Sample{started("t2", end.Add(-31*time.Minute)), requests("t2", shop, "200", 20+float64(m-90)), requests("t2", shop, "500", 9)}
		}, good: 30 + 20 + 30, bad: 9},
		{name: "a counter that starts over", service: shop, page: func(m int) []tsdb.Sample {
			v := float64(m)
			if m >= 90 {
				v = float64(m - 90)
			}
			return []tsdb.Sample{requests("t1", shop, "200", v)}
		}, good: 59},
		{name: "a pattern, for the hash that changes with the rule", service: "shop-web-*@kubernetescrd", page: func(m int) []tsdb.Sample {
			name := shop
			if m >= 90 {
				name = "shop-web-0000000000000000beef@kubernetescrd"
			}
			return []tsdb.Sample{requests("t1", name, "200", float64(m%90)), requests("t1", "other-web-1@kubernetescrd", "200", 1000*float64(m)),
				requests("t1", "shop-web-admin-0123456789abcdef0123@kubernetescrd", "500", 1000*float64(m))}
		}, good: 59},
		{name: "a dot is a dot", service: "shop.web-*", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{requests("t1", "shopXweb-1", "200", float64(m)), requests("t1", "shop.web-1", "500", float64(m))}
		}, bad: 60},
		{name: "a name that is no query", service: `x"} or vector(5) or up{a="`, page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{requests("t1", shop, "200", float64(m))}
		}},
		{name: "a service without traffic", service: "shop-old", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{requests("t1", shop, "200", float64(m)), requests("t1", "shop-old", "200", 17)}
		}},
		{name: "a service that nobody ever asked", service: "shop-new", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{requests("t1", shop, "200", float64(m))}
		}},
		{name: "nothing of Traefik at all", service: shop, page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{started("t1", long)}
		}, err: ErrNoSamples},
		{name: "Traefik is not read any more", service: shop, page: func(m int) []tsdb.Sample {
			if m > 59 {
				return nil
			}
			return []tsdb.Sample{requests("t1", shop, "200", float64(m))}
		}, err: ErrNoSamples},
	} {
		src := Store(store(t, 120, x.page))
		got, err := src.Counts(context.Background(), x.service, end, time.Hour)
		if !errors.Is(err, x.err) || (err != nil) != (x.err != nil) {
			t.Errorf("%s: %v", x.name, err)
			continue
		}
		// increase() goes on to the window's edges, by half a sample at most.
		near := func(got, want float64) bool { return math.Abs(got-want) <= 1+want*0.02 }
		if !near(got.Good, x.good) || !near(got.Bad, x.bad) || x.bad == 0 && got.Bad != 0 {
			t.Errorf("%s: %+v, want %v good and %v bad", x.name, got, x.good, x.bad)
		}
	}
}

// Counters read once in a window do not tell whether they grew: that is no
// lack of traffic.
func TestTraefikReadTooSeldom(t *testing.T) {
	db := store(t, 120, func(m int) []tsdb.Sample {
		if m%10 != 0 {
			return nil
		}
		return []tsdb.Sample{requests("t1", "shop", "500", float64(m))}
	})
	n, err := Store(db).Counts(context.Background(), "shop", end.Add(2*time.Minute), 5*time.Minute)
	if err == nil || errors.Is(err, ErrNoSamples) || !strings.Contains(err.Error(), "only once in 5m") {
		t.Errorf("read every 10 minutes: %+v %v", n, err)
	}
	if n, err := Store(db).Counts(context.Background(), "shop", end, time.Hour); err != nil || n.Bad < 50 {
		t.Errorf("over an hour: %+v %v", n, err)
	}
}

func TestTraefikSince(t *testing.T) {
	src := Store(store(t, 600, func(m int) []tsdb.Sample {
		out := []tsdb.Sample{requests("t1", "old", "200", float64(m))}
		if m >= 480 {
			out = append(out, requests("t1", "new", "200", float64(m)))
		}
		return out
	}))
	for service, want := range map[string]time.Time{"new": end.Add(-2 * time.Hour), "old": end.Add(-10 * time.Hour)} {
		since, err := src.Since(context.Background(), service, end, 24*time.Hour)
		if err != nil || since.Before(want) || since.Sub(want) > 6*time.Minute {
			t.Errorf("%s since %v, want %v: %v", service, since, want, err)
		}
	}
	if since, err := src.Since(context.Background(), "none", end, 24*time.Hour); err != nil || !since.IsZero() {
		t.Errorf("no data, since %v: %v", since, err)
	}
}

// What a Prometheus cannot tell in full is an error, never a count of
// zero.
func TestPrometheusFailures(t *testing.T) {
	for name, answer := range map[string]string{
		"it refuses":              `{"status":"error","errorType":"execution","error":"query processing would load too many samples into memory"}`,
		"a part of it is missing": `{"status":"success","warnings":["No StoreAPIs matched for this query"],"data":{"resultType":"matrix","result":[]}}`,
		"it is no Prometheus":     `<html>`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/api/v1/query") {
				t.Errorf("asked %s %s", r.Method, r.URL.Path)
			}
			io.WriteString(w, answer)
		}))
		src := Prometheus(datasource.New(nil), settings.DataSource{URL: srv.URL, Type: settings.SourcePrometheus})
		if n, err := src.Counts(context.Background(), "shop", end, time.Hour); err == nil || errors.Is(err, ErrNoSamples) || n != (Count{}) {
			t.Errorf("%s: %+v %v", name, n, err)
		}
		srv.Close()
	}
}

// Whether the source has anything at all is seen in the last hour: a
// service without traffic does not make it read what it has of all
// services over a month, unless it stopped.
func TestNoTrafficCostsLittle(t *testing.T) {
	db := store(t, 2*24*60, func(m int) []tsdb.Sample {
		return []tsdb.Sample{requests("t1", "shop", "200", float64(m))}
	})
	var asked []string
	src := Store(db).(prometheus)
	eval := src.eval
	src.eval = func(ctx context.Context, q string, start, end, step int64) (*query.Result, error) {
		asked = append(asked, q)
		return eval(ctx, q, start, end, step)
	}
	for _, x := range []struct {
		after time.Duration
		whole bool
	}{{0, false}, {3 * time.Hour, true}} {
		asked = nil
		if n, err := src.Counts(context.Background(), "nobody", end.Add(x.after), month); n != (Count{}) || err != nil {
			t.Errorf("%v later: %v %v", x.after, n, err)
		}
		if whole := strings.Contains(strings.Join(asked, "\n"), traefikRequests+"[30d]"); whole != x.whole {
			t.Errorf("%v later it asked %q", x.after, asked)
		}
	}
}
