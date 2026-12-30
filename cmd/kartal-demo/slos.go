package main

import (
	"context"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/slo"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// sloHistory is how long before the demo its Traefik was read, and its
// SLOs measured.
const sloHistory = 8 * 24 * time.Hour

// demoService is a service behind the demo's Traefik, or the MinIO of a
// team, that apps ask directly. fails is the part of its requests that is
// answered with a 5xx so long before the demo began, or after it, when ago
// is below zero.
type demoService struct {
	name   string
	slo    string // the name of its SLO
	minio  bool
	minute float64 // requests a minute, at noon
	fails  func(ago time.Duration) float64
	// What it answered so far.
	good, bad float64
}

// demoTraefik makes up the requests of a few services.
type demoTraefik struct {
	services []*demoService
	// began is when the demo did; last how far the counts are, and minute
	// how many minutes of the history that is.
	began, last time.Time
	minute      int
	// totals are the counts at each minute of the history, by service.
	totals map[string][]slo.Count
}

func newDemoTraefik(now time.Time) *demoTraefik {
	return &demoTraefik{began: now, last: now.Add(-sloHistory), totals: map[string][]slo.Count{}, services: []*demoService{
		// Well, but for two short outages.
		{name: "shop-web-0123456789abcdef0123@kubernetescrd", slo: "Shop", minute: 900, fails: func(ago time.Duration) float64 {
			switch {
			case ago > 130*time.Hour && ago < 131*time.Hour:
				return 0.12
			case ago > 50*time.Hour && ago < 50*time.Hour+20*time.Minute:
				return 0.3
			}
			return 0.0002
		}},
		// It began to fail an hour and a half before the demo.
		{name: "shop-checkout-5b1d60c1f2a94e7788aa@kubernetescrd", slo: "Checkout", minute: 220, fails: func(ago time.Duration) float64 {
			if ago < 90*time.Minute {
				return 0.09
			}
			return 0.0008
		}},
		// Nobody asks it anything any more.
		{name: "shop-reports-0c9e4d7a61b25f8830dd@kubernetescrd", slo: "Reports"},
		// Its disk was full for a while.
		{name: "team-05/minio", slo: "Files", minio: true, minute: 40, fails: func(ago time.Duration) float64 {
			if ago > 75*time.Hour && ago < 76*time.Hour {
				return 0.4
			}
			return 0
		}},
	}}
}

// until goes on to a moment, and gives what Traefik counts then.
func (d *demoTraefik) until(at time.Time) []tsdb.Sample {
	var out []tsdb.Sample
	minutes := at.Sub(d.last).Minutes()
	d.last = at
	for _, s := range d.services {
		if s.fails != nil && minutes > 0 {
			hour := float64(at.UTC().Hour()) + float64(at.UTC().Minute())/60
			n := s.minute * minutes * (0.6 + 0.4*math.Sin((hour-6)/24*2*math.Pi))
			bad := n * s.fails(d.began.Sub(at))
			s.good, s.bad = s.good+n-bad, s.bad+bad
		}
		if s.minio {
			out = append(out, s.asMinIO(d.began)...)
			continue
		}
		for code, v := range map[string]float64{"200": math.Floor(s.good), "502": math.Floor(s.bad)} {
			out = append(out, tsdb.Sample{Type: "counter", Value: v, Labels: tsdb.FromMap("traefik_service_requests_total", map[string]string{
				"cluster": "production", "namespace": "traefik", "pod": "traefik-6c9f7d", "service": s.name, "code": code, "method": "GET", "protocol": "http"})})
		}
	}
	return out
}

// asMinIO is what a MinIO tells of its requests at /minio/v2/metrics/cluster.
func (s *demoService) asMinIO(began time.Time) []tsdb.Sample {
	ns, name, _ := strings.Cut(s.name, "/")
	sample := func(metric, typ, api string, v float64) tsdb.Sample {
		l := map[string]string{"cluster": "production", "namespace": ns, "pod": name + "-0", "workload": "StatefulSet/" + name, "server": "127.0.0.1:9000"}
		if api != "" {
			l["api"] = api
		}
		return tsdb.Sample{Type: typ, Value: v, Labels: tsdb.FromMap(metric, l)}
	}
	puts := (s.good + s.bad) / 4
	return []tsdb.Sample{
		sample("minio_node_process_starttime_seconds", "gauge", "", float64(began.Add(-sloHistory-24*time.Hour).Unix())),
		sample("minio_s3_requests_total", "counter", "getobject", math.Floor(3*puts)),
		sample("minio_s3_requests_total", "counter", "putobject", math.Floor(puts)),
		sample("minio_s3_requests_5xx_errors_total", "counter", "putobject", math.Floor(s.bad)),
	}
}

// demoSLOs are the demo's SLOs: well, burning, in Elastic APM, one without
// traffic, and one of a MinIO.
func demoSLOs(esID string) []settings.SLO {
	return []settings.SLO{
		{Name: "Shop", Service: "shop-web-*@kubernetescrd", Target: 99.8, Window: 30, Source: settings.SLOPrometheus},
		{Name: "Checkout", Service: "shop-checkout-*@kubernetescrd", Target: 99.5, Window: 7, Source: settings.SLOPrometheus},
		{Name: "Payments", Service: "shop-payments", Target: 96, Window: 2, Source: settings.SLOElasticAPM, DataSource: esID},
		{Name: "Reports", Service: "shop-reports-*@kubernetescrd", Target: 99, Window: 30, Source: settings.SLOPrometheus},
		{Name: "Files", Service: "team-05/minio", Target: 99, Window: 30, Source: settings.SLOMinIO},
	}
}

// fill keeps the history up to a moment, a sample a minute.
func (d *demoTraefik) fill(db *tsdb.DB, to time.Time) error {
	for at := d.last.Add(time.Minute); !at.After(to); at = at.Add(time.Minute) {
		samples := append(d.until(at), d.history(d.minute)...)
		d.minute++
		if err := db.Append(at, samples); err != nil {
			return err
		}
	}
	return nil
}

// history gives the results that measuring the SLOs of these services
// at a minute of the history would have had.
func (d *demoTraefik) history(minute int) []tsdb.Sample {
	var out []tsdb.Sample
	slos := demoSLOs("")
	for _, s := range d.services {
		if s.fails == nil {
			continue
		}
		o := slos[slices.IndexFunc(slos, func(o settings.SLO) bool { return o.Name == s.slo })]
		now := slo.Count{Good: s.good, Bad: s.bad}
		d.totals[s.name] = append(d.totals[s.name], now)
		over := func(w time.Duration) (slo.Budget, bool) {
			var then slo.Count
			if at := minute - int(w.Minutes()); at >= 0 {
				then = d.totals[s.name][at]
			}
			return slo.Compute(slo.Count{Good: now.Good - then.Good, Bad: now.Bad - then.Bad}, o.Target)
		}
		add := func(metric string, v float64, more ...string) {
			l := map[string]string{"slo": o.Name, "service": o.Service}
			if len(more) == 1 {
				l["window"] = more[0]
			}
			out = append(out, tsdb.Sample{Type: "gauge", Value: v, Labels: tsdb.FromMap(metric, l)})
		}
		if b, ok := over(time.Duration(o.Window) * 24 * time.Hour); ok {
			add(slo.MetricSLI, b.SLI)
			add(slo.MetricRemaining, b.Remaining)
		}
		for name, w := range map[string]time.Duration{"5m": 5 * time.Minute, "30m": 30 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour} {
			if b, ok := over(w); ok {
				add(slo.MetricBurnRate, b.Burn, name)
			}
		}
	}
	return out
}

// run goes on counting, as reading the Traefik every 10 seconds would.
func (d *demoTraefik) run(ctx context.Context, db *tsdb.DB) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if now.After(d.last) {
				db.Append(now, d.until(now))
			}
		}
	}
}
