package slo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/fakees"
	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// told is a source that answers what a test tells it to, by window.
type told struct {
	mu     sync.Mutex
	counts map[time.Duration]Count
	errs   map[time.Duration]error
	since  time.Time
	asked  int
}

func (s *told) Counts(_ context.Context, _ string, _ time.Time, w time.Duration) (Count, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	return s.counts[w], s.errs[w]
}

func (s *told) Since(context.Context, string, time.Time, time.Duration) (time.Time, error) {
	return s.since, nil
}

const month = 30 * 24 * time.Hour

// failing is a source with so many of a thousand requests failed in each
// window.
func failing(m5, h1, m30, h6, all float64) *told {
	c := func(bad float64) Count { return Count{Good: 1000 - bad, Bad: bad} }
	return &told{counts: map[time.Duration]Count{5 * time.Minute: c(m5), time.Hour: c(h1), 30 * time.Minute: c(m30), 6 * time.Hour: c(h6), month: c(all)}}
}

type fixture struct {
	*Monitor
	alerts *alert.Manager
	now    time.Time
}

func newMonitor(t *testing.T, src *told) *fixture {
	t.Helper()
	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, nil)
	f := &fixture{alerts: alert.NewManager(0, nil), now: end}
	db := store(t, 0, func(int) []tsdb.Sample { return nil })
	f.Monitor = New(keeper, datasource.NewManager(keeper), db, f.alerts, nil)
	f.Now = func() time.Time { return f.now }
	f.Open = func(settings.SLO, settings.DataSource) Source { return src }
	return f
}

// later is a round so much later that nothing is cached any more.
func (f *fixture) later() {
	f.now = f.now.Add(6 * time.Minute)
	f.Round(context.Background())
}

func (f *fixture) sloAlert() string {
	for _, a := range f.alerts.State().Active {
		if a.Kind == alert.SLOBurn {
			return a.Severity + " " + a.Object
		}
	}
	return ""
}

// kept is a result's metric now, or NaN when there is none.
func (f *fixture) kept(t *testing.T, q string) float64 {
	t.Helper()
	e := query.NewEngine(f.db)
	e.Lookback = time.Second
	ms := f.now.UnixMilli()
	res, err := e.Range(context.Background(), q, ms, ms, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Series) == 0 {
		return math.NaN()
	}
	return res.Series[0].Values.V[0]
}

func TestAnSLOIsMeasured(t *testing.T) {
	src := failing(20, 20, 20, 20, 0.25)
	f := newMonitor(t, src)
	ctx := context.Background()
	o, err := f.Add(ctx, settings.SLO{Name: "Shop", Service: "shop", Target: 99.9, Source: settings.SLOPrometheus})
	if err != nil || o.Window != 30 {
		t.Fatalf("add: %+v %v", o, err)
	}
	if l := f.List(); len(l) != 1 || l[0].Last != nil || l[0].Firing != "" {
		t.Fatalf("before the first round: %+v", l)
	}
	f.Round(ctx)
	l := f.List()[0]
	if l.Last == nil || l.Last.Error != "" || *l.Last.SLI != 0.99975 || *l.Last.Remaining != 0.75 || *l.Last.Burn != 0.25 || l.Last.Since != nil ||
		len(l.Last.Burns) != 4 || l.Last.Burns[0].Window != "5m" || l.Last.Burns[3].Window != "6h" || *l.Last.Burns[2].Rate != 20 {
		t.Errorf("measured: %+v", l.Last)
	}
	if l.Firing != "critical" || f.sloAlert() != "critical Shop" {
		t.Errorf("a burn rate of 20: %q, alert %q", l.Firing, f.sloAlert())
	}
	for q, want := range map[string]float64{
		`kartal_slo_sli{slo="Shop",service="shop"}`:        0.99975,
		`kartal_slo_budget_remaining{slo="Shop"}`:          0.75,
		`kartal_slo_burn_rate{slo="Shop",window="1h"}`:     20,
		`count(kartal_slo_burn_rate{slo="Shop"})`:          4,
		`count({__name__=~"kartal_slo_.*",slo!~"Shop.*"})`: math.NaN(),
	} {
		if got := f.kept(t, q); got != want && !(math.IsNaN(got) && math.IsNaN(want)) {
			t.Errorf("%s = %v, want %v", q, got, want)
		}
	}

	// The short window is well again: it is over.
	src.counts[5*time.Minute], src.counts[30*time.Minute] = Count{Good: 1000}, Count{Good: 1000}
	f.later()
	if f.List()[0].Firing != "" || f.sloAlert() != "" {
		t.Errorf("after it: %q, alert %q", f.List()[0].Firing, f.sloAlert())
	}

	// A changed SLO is not shown with what was measured before, and one
	// that is gone takes its alert along.
	src.counts[5*time.Minute] = Count{Good: 900, Bad: 100}
	f.later()
	if f.sloAlert() == "" {
		t.Fatal("no alert")
	}
	o.Target = 50
	if _, err := f.Change(ctx, o.ID, o); err != nil || f.List()[0].Last != nil || f.List()[0].Firing != "" {
		t.Errorf("changed: %+v %v", f.List()[0], err)
	}
	if _, err := f.Remove(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	f.later()
	if f.sloAlert() != "" || len(f.List()) != 0 {
		t.Errorf("removed, and still %q %+v", f.sloAlert(), f.List())
	}
	if _, err := f.Remove(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
	if _, err := f.Change(ctx, o.ID, o); !errors.Is(err, ErrNotFound) {
		t.Errorf("changed after it was removed: %v", err)
	}
}

// Without traffic there is nothing to tell, and nothing to alert about: it
// is not 100%.
func TestNoTrafficIsNoData(t *testing.T) {
	f := newMonitor(t, &told{})
	if _, err := f.Add(context.Background(), settings.SLO{Name: "Quiet", Service: "q", Target: 99.9, Source: settings.SLOPrometheus}); err != nil {
		t.Fatal(err)
	}
	f.Round(context.Background())
	if r := f.List()[0].Last; r.SLI != nil || r.Remaining != nil || r.Burn != nil || r.Error != "" || len(r.Burns) != 4 || r.Burns[0].Rate != nil {
		t.Errorf("measured: %+v", r)
	}
	if v := f.kept(t, `count({__name__=~"kartal_slo_.*"})`); !math.IsNaN(v) {
		t.Errorf("%v metrics of no traffic", v)
	}
	if f.sloAlert() != "" {
		t.Error("an alert without traffic")
	}
}

// A source that does not answer neither raises an alert nor resolves one,
// and its silence is no count of zero errors.
func TestAnUnreachableSource(t *testing.T) {
	src := failing(20, 20, 20, 20, 0)
	f := newMonitor(t, src)
	ctx := context.Background()
	if _, err := f.Add(ctx, settings.SLO{Name: "Shop", Service: "shop", Target: 99.9, Source: settings.SLOPrometheus}); err != nil {
		t.Fatal(err)
	}
	f.Round(ctx)
	if f.sloAlert() != "critical Shop" {
		t.Fatalf("alert %q", f.sloAlert())
	}
	away := errors.New("connection refused")
	src.errs = map[time.Duration]error{5 * time.Minute: away}
	before := src.asked
	f.later()
	r := f.List()[0]
	if r.Last.Error != "connection refused" || r.Last.SLI != nil || r.Firing != "critical" || f.sloAlert() != "critical Shop" {
		t.Errorf("while it is away: %+v, alert %q", r, f.sloAlert())
	}
	if src.asked != before+1 {
		t.Errorf("a source that is away was asked %d times", src.asked-before)
	}
	if v := f.kept(t, `count({__name__=~"kartal_slo_.*"})`); !math.IsNaN(v) {
		t.Errorf("%v metrics of a source that is away", v)
	}

	// Only the 30 days are too much for it: the alerts go on.
	src.errs = map[time.Duration]error{month: errors.New("too many samples")}
	src.counts[5*time.Minute], src.counts[30*time.Minute] = Count{Good: 1000}, Count{Good: 1000}
	f.later()
	if r := f.List()[0]; r.Last.Error != "too many samples" || len(r.Last.Burns) != 4 || r.Firing != "" || f.sloAlert() != "" {
		t.Errorf("without the whole window: %+v, alert %q", r.Last, f.sloAlert())
	}

	// Traefik is not read any more: that says nothing of the service.
	src.counts[5*time.Minute], src.counts[30*time.Minute], src.errs = Count{Good: 980, Bad: 20}, Count{Good: 980, Bad: 20}, nil
	f.later()
	src.counts[5*time.Minute], src.errs = Count{}, map[time.Duration]error{5 * time.Minute: ErrNoSamples}
	f.later()
	if r := f.List()[0]; !strings.Contains(r.Last.Error, "no metric of Traefik for 5m") || r.Firing != "critical" || f.sloAlert() != "critical Shop" || r.Last.SLI == nil {
		t.Errorf("without samples: %+v %q, alert %q", r.Last, r.Firing, f.sloAlert())
	}
}

// While the fast windows are unknown and the slow ones say warning, what
// was critical may still be: it is not called a warning meanwhile, and
// what was well is warned of.
func TestAnUnknownFastWindow(t *testing.T) {
	src := failing(0, 0, 0, 0, 0)
	f := newMonitor(t, src)
	if _, err := f.Add(context.Background(), settings.SLO{Name: "Shop", Service: "shop", Target: 99.9, Source: settings.SLOPrometheus}); err != nil {
		t.Fatal(err)
	}
	bad := Count{Good: 980, Bad: 20}
	for _, w := range burnWindows[1:] {
		src.counts[w] = bad
	}
	src.errs = map[time.Duration]error{5 * time.Minute: ErrNoSamples}
	f.later()
	if f.sloAlert() != "warning Shop" {
		t.Errorf("after all was well: %q", f.sloAlert())
	}
	src.counts[5*time.Minute], src.errs = bad, nil
	f.later()
	if f.sloAlert() != "critical Shop" {
		t.Fatalf("alert %q", f.sloAlert())
	}
	src.errs = map[time.Duration]error{5 * time.Minute: ErrNoSamples}
	f.later()
	f.later()
	if f.sloAlert() != "critical Shop" || f.List()[0].Firing != "critical" {
		t.Errorf("after critical: %q", f.sloAlert())
	}
}

func TestDataShorterThanTheWindow(t *testing.T) {
	src := failing(0, 0, 0, 0, 0)
	f := newMonitor(t, src)
	o := settings.SLO{Service: "shop", Target: 99.9, Source: settings.SLOPrometheus}
	for _, x := range []struct {
		name  string
		since time.Time
		warn  bool
	}{
		{"only a week", end.Add(-7 * 24 * time.Hour), true},
		{"all but some hours", end.Add(-month + 10*time.Hour), false},
		{"all of it", end.Add(-month), false},
		{"none", time.Time{}, false},
	} {
		src.since = x.since
		f.cache = newCache()
		r, err := f.Try(context.Background(), o)
		if err != nil || r.Error != "" || (r.Since != nil) != x.warn || x.warn && !r.Since.Equal(x.since) {
			t.Errorf("%s: %+v %v", x.name, r, err)
		}
	}
}

func TestSLOsThatAreRefused(t *testing.T) {
	f := newMonitor(t, &told{})
	ctx := context.Background()
	es, err := f.sources.Add(ctx, settings.DataSource{Name: "Logs", Type: settings.SourceElasticsearch, URL: "http://es.example.org:9200", Index: "x"})
	if err != nil {
		t.Fatal(err)
	}
	prom, err := f.sources.Add(ctx, settings.DataSource{Name: "Metrics", Type: settings.SourcePrometheus, URL: "http://prometheus.example.org:9090"})
	if err != nil {
		t.Fatal(err)
	}
	ok := settings.SLO{Name: "Shop", Service: "shop", Target: 99.9, Source: settings.SLOPrometheus}
	with := func(change func(*settings.SLO)) settings.SLO {
		o := ok
		change(&o)
		return o
	}
	first, err := f.Add(ctx, ok)
	if err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]settings.SLO{
		"a target of 100":            with(func(o *settings.SLO) { o.Name, o.Target = "a", 100 }),
		"a target of 0":              with(func(o *settings.SLO) { o.Name, o.Target = "a", 0 }),
		"the same name":              with(func(o *settings.SLO) { o.Name = "shop" }),
		"a data source that is gone": with(func(o *settings.SLO) { o.Name, o.DataSource = "a", "nowhere" }),
		"Traefik in Elasticsearch":   with(func(o *settings.SLO) { o.Name, o.DataSource = "a", es.ID }),
		"APM in a Prometheus":        with(func(o *settings.SLO) { o.Name, o.Source, o.DataSource = "a", settings.SLOElasticAPM, prom.ID }),
	} {
		var invalid *settings.InvalidError
		if _, err := f.Add(ctx, o); !errors.As(err, &invalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Its own name is not another's.
	if _, err := f.Change(ctx, first.ID, with(func(o *settings.SLO) { o.DataSource = prom.ID })); err != nil {
		t.Errorf("changed: %v", err)
	}
	if l := f.List(); l[0].DataSourceName != "Metrics" {
		t.Errorf("list: %+v", l)
	}
	// Its data source is taken away under it.
	if _, err := f.sources.Remove(ctx, prom.ID); err != nil {
		t.Fatal(err)
	}
	f.later()
	if r := f.List()[0].Last; !strings.Contains(r.Error, "data source is gone") {
		t.Errorf("without its data source: %+v", r)
	}
	for i := len(f.List()); i < settings.MaxSLOs; i++ {
		if _, err := f.Add(ctx, with(func(o *settings.SLO) { o.Name = fmt.Sprint("n", i) })); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Add(ctx, with(func(o *settings.SLO) { o.Name = "one more" })); err == nil {
		t.Error("more than may be")
	}
	// A server without a metric store cannot count in it.
	f.db = nil
	if _, err := f.Try(ctx, ok); err == nil || !strings.Contains(err.Error(), "keeps no metrics") {
		t.Errorf("no metric store: %v", err)
	}
}

// SLOs of one service share what was counted, for a while; a failure is
// asked again.
func TestCountsAreCached(t *testing.T) {
	src := failing(0, 0, 0, 0, 0)
	c := cachedSource{src, newCache(), settings.DataSource{ID: "a"}}
	ask := func(c cachedSource, after, window time.Duration) {
		t.Helper()
		if _, err := c.Counts(context.Background(), "shop", end.Add(after), window); err != nil && src.errs == nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct {
		name          string
		after, window time.Duration
		asked         int
	}{
		{"at first", 0, time.Hour, 1},
		{"soon after", 20 * time.Second, time.Hour, 1},
		{"another window", 20 * time.Second, 6 * time.Hour, 2},
		{"a round later", time.Minute, time.Hour, 3},
		{"30 days", time.Minute, month, 4},
		{"30 days, some rounds later", 5 * time.Minute, month, 4},
		{"30 days, after more of them", 6 * time.Minute, month, 5},
	} {
		if ask(c, x.after, x.window); src.asked != x.asked {
			t.Errorf("%s: asked %d times, want %d", x.name, src.asked, x.asked)
		}
	}
	// Another data source, or one that was changed, is another one.
	c.data.URL = "http://other.example.org"
	if ask(c, 6*time.Minute, month); src.asked != 6 {
		t.Errorf("a changed data source: asked %d times", src.asked)
	}
	src.errs = map[time.Duration]error{time.Hour: errors.New("away")}
	ask(c, 7*time.Minute, time.Hour)
	if ask(c, 7*time.Minute, time.Hour); src.asked != 8 {
		t.Errorf("a failure was kept: asked %d times", src.asked)
	}
	if n := len(c.cache.all); n > 3 {
		t.Errorf("%d answers are kept, also old ones", n)
	}
}

// Both kinds of source from end to end, with what a server has.
func TestTheSourcesOfAServer(t *testing.T) {
	ctx := context.Background()
	es := httptest.NewServer(&fakees.Server{Now: func() time.Time { return end }})
	defer es.Close()
	keeper := settings.NewKeeper(ctx, settings.Memory{}, nil)
	sources := datasource.NewManager(keeper)
	logs, err := sources.Add(ctx, settings.DataSource{Name: "Elastic", Type: settings.SourceElasticsearch, URL: es.URL, Index: "logs-*"})
	if err != nil {
		t.Fatal(err)
	}
	db := store(t, 8*60, func(m int) []tsdb.Sample {
		return []tsdb.Sample{requests("t1", "shop-1@kubernetescrd", "200", float64(100*m)), requests("t1", "shop-1@kubernetescrd", "500", float64(m))}
	})
	alerts := alert.NewManager(0, nil)
	m := New(keeper, sources, db, alerts, nil)
	m.Now = func() time.Time { return end }
	for _, o := range []settings.SLO{
		{Name: "Requests", Service: "shop-*", Target: 99.9, Window: 1, Source: settings.SLOPrometheus},
		{Name: "Transactions", Service: "shop-payments", Target: 99, Window: 2, Source: settings.SLOElasticAPM, DataSource: logs.ID},
	} {
		if _, err := m.Add(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	m.Round(ctx)
	l := m.List()
	if r := l[0].Last; r.Error != "" || r.SLI == nil || math.Abs(*r.SLI-100.0/101) > 1e-6 || r.Since == nil || l[0].Firing != "warning" {
		t.Errorf("Traefik: %+v, firing %q", r, l[0].Firing)
	}
	// 3% of the payments fail, where 1% may.
	if r := l[1].Last; r.Error != "" || r.SLI == nil || *r.SLI < 0.96 || *r.SLI > 0.98 || *r.Remaining > -1 || r.Since != nil || l[1].DataSourceName != "Elastic" {
		t.Errorf("APM: %+v", r)
	}
}
