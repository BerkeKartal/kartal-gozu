package slo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

const (
	// maxConcurrent bounds the SLOs that are measured at once.
	maxConcurrent = 5
	tryTimeout    = 45 * time.Second
)

// The metrics the results are kept as, with the labels slo and service,
// and for the burn rate window.
const (
	MetricSLI       = "kartal_slo_sli"
	MetricRemaining = "kartal_slo_budget_remaining"
	MetricBurnRate  = "kartal_slo_burn_rate"
)

// burnWindows are the windows burn rates are measured over: what alerts
// soonest comes first.
var burnWindows = []time.Duration{5 * time.Minute, time.Hour, 30 * time.Minute, 6 * time.Hour}

// ErrNotFound is an SLO that does not exist (any more).
var ErrNotFound = errors.New("no such SLO")

// Result is how an SLO was doing when it was last measured.
type Result struct {
	Time time.Time `json:"time"`
	// Good and Bad are the requests of the SLO's window.
	Good float64 `json:"good"`
	Bad  float64 `json:"bad"`
	// SLI, Remaining (of the error budget) and Burn (the burn rate) are of
	// the SLO's window too, and missing when it had no traffic.
	SLI       *float64 `json:"sli,omitempty"`
	Remaining *float64 `json:"remaining,omitempty"`
	Burn      *float64 `json:"burn,omitempty"`
	// Burns are the burn rates of the last while.
	Burns []BurnRate `json:"burns,omitempty"`
	// Since is when the source's data begins, if that is so late that the
	// numbers are of less than the window.
	Since *time.Time `json:"since,omitempty"`
	// Error is why something could not be measured, if it could not.
	Error string `json:"error,omitempty"`

	severity, detail string
	sure             bool
}

// BurnRate is the burn rate over a window such as 1h; its rate is missing
// when there was no traffic.
type BurnRate struct {
	Window string   `json:"window"`
	Rate   *float64 `json:"rate,omitempty"`
}

type firing struct{ severity, detail string }

// Monitor measures the SLOs.
type Monitor struct {
	keeper  *settings.Keeper
	sources *datasource.Manager
	db      *tsdb.DB       // nil: no metric store
	alerts  *alert.Manager // nil: no alerts
	log     *slog.Logger
	cache   *cache
	// Every is how often the SLOs are measured; Now and Open can be
	// replaced in tests.
	Every time.Duration
	Now   func() time.Time
	// Open gives the source that counts an SLO's requests.
	Open func(o settings.SLO, d settings.DataSource) Source

	// round keeps the rounds in order, so an older picture never replaces a
	// newer one; edit, the changes to the SLOs.
	round sync.Mutex
	edit  sync.Mutex

	mu  sync.Mutex
	ctx context.Context
	// By SLO ID: the SLO as it was last measured, how it was doing, and
	// the alert it makes, if it does.
	measured map[string]settings.SLO
	last     map[string]Result
	firing   map[string]firing
}

// New makes a monitor. db is the server's own metric store: SLOs can count
// in it, and their results are kept there; it may be nil.
func New(keeper *settings.Keeper, sources *datasource.Manager, db *tsdb.DB, alerts *alert.Manager, log *slog.Logger) *Monitor {
	m := &Monitor{keeper: keeper, sources: sources, db: db, alerts: alerts, log: log, cache: newCache(), Every: time.Minute, Now: time.Now,
		measured: map[string]settings.SLO{}, last: map[string]Result{}, firing: map[string]firing{}}
	m.Open = func(o settings.SLO, d settings.DataSource) Source {
		switch {
		case o.Source == settings.SLOElasticAPM:
			return APM(sources.Client, d)
		case o.Source == settings.SLOMinIO:
			return MinIO(db)
		case o.DataSource == "":
			return Store(db)
		}
		return Prometheus(sources.Client, d)
	}
	return m
}

// Start measures the SLOs until ctx ends, the first time a little after
// the start, when the agents some sources are reached through are back.
func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	go func() {
		wait := min(m.Every, 20*time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = m.Every
			m.Round(ctx)
		}
	}()
}

// again measures the SLOs once more, soon, after they changed.
func (m *Monitor) again() {
	m.mu.Lock()
	ctx := m.ctx
	m.mu.Unlock()
	if ctx != nil {
		go m.Round(ctx)
	}
}

// dataSource finds what an SLO counts in among the data sources: none, for
// the server's own metric store.
func (m *Monitor) dataSource(all []settings.DataSource, o settings.SLO) (settings.DataSource, error) {
	if o.DataSource == "" && o.Source != settings.SLOElasticAPM {
		switch {
		case m.db != nil:
			return settings.DataSource{}, nil
		case o.Source == settings.SLOMinIO:
			return settings.DataSource{}, errors.New("this server keeps no metrics itself, which a MinIO's requests are counted in")
		}
		return settings.DataSource{}, errors.New("this server keeps no metrics itself; choose a Prometheus data source")
	}
	i := slices.IndexFunc(all, func(d settings.DataSource) bool { return d.ID == o.DataSource })
	switch {
	case i < 0:
		return settings.DataSource{}, errors.New("its data source is gone; choose another")
	case all[i].Type == o.DataSourceType():
		return all[i], nil
	case o.Source == settings.SLOElasticAPM:
		return settings.DataSource{}, fmt.Errorf("the data source %s is not an Elasticsearch", all[i].Name)
	}
	return settings.DataSource{}, fmt.Errorf("the data source %s is not a Prometheus", all[i].Name)
}

// measure tells how an SLO is doing now.
func (m *Monitor) measure(ctx context.Context, o settings.SLO, now time.Time) Result {
	res := Result{Time: now.UTC()}
	// Settings that were changed by hand are not checked when they are read.
	if err := o.Normalize(); err != nil {
		res.Error = err.Error()
		return res
	}
	d, err := m.dataSource(m.sources.List(), o)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	src := cachedSource{m.Open(o, d), m.cache, d, o.Source}

	// First what alerts, the shortest window first: a source that is not
	// reached for that is not asked for more.
	var burns []Burn
	for _, w := range burnWindows {
		n, err := src.Counts(ctx, o.Service, now, w)
		b := Burn{Window: w, Unknown: errors.Is(err, ErrNoSamples)}
		if err != nil && !b.Unknown {
			res.Error = err.Error()
			break
		}
		if x, ok := Compute(n, o.Target); ok {
			b.Rate = &x.Burn
		}
		burns = append(burns, b)
		res.Burns = append(res.Burns, BurnRate{span(w), b.Rate})
		// Traefik and MinIO have metrics without a request too, and APM
		// writes nothing when nobody asks anything.
		if c, ok := counting(o.Source); ok && b.Unknown && res.Error == "" {
			res.Error = "the source has had no metric of " + c.who(o.Service) + " for " + span(w)
		}
	}
	res.severity, res.detail, res.sure = Severity(burns)
	sort.SliceStable(res.Burns, func(i, j int) bool { return burnOrder(res.Burns[i].Window) < burnOrder(res.Burns[j].Window) })
	if len(burns) < len(burnWindows) {
		return res
	}

	window := time.Duration(o.Window) * 24 * time.Hour
	n, err := src.Counts(ctx, o.Service, now, window)
	if err != nil {
		if res.Error == "" || !errors.Is(err, ErrNoSamples) {
			res.Error = err.Error()
		}
		return res
	}
	res.Good, res.Bad = n.Good, n.Bad
	if b, ok := Compute(n, o.Target); ok {
		res.SLI, res.Remaining, res.Burn = &b.SLI, &b.Remaining, &b.Burn
	}
	since, err := src.Since(ctx, o.Service, now, window)
	switch {
	case err != nil:
		if res.Error == "" {
			res.Error = "how far back the data goes is not known: " + err.Error()
		}
	case !since.IsZero() && since.Sub(now.Add(-window)) > window/50:
		res.Since = &since
	}
	return res
}

func burnOrder(window string) int { return slices.Index([]string{"5m", "30m", "1h", "6h"}, window) }

// samples are a result's metrics. What was not measured, or had no
// traffic, has none: a dashboard shows nothing for it, rather than 100%.
func samples(o settings.SLO, r Result) []tsdb.Sample {
	var out []tsdb.Sample
	add := func(metric string, v *float64, more ...string) {
		if v == nil {
			return
		}
		labels := map[string]string{"slo": o.Name, "service": o.Service}
		for i := 0; i+1 < len(more); i += 2 {
			labels[more[i]] = more[i+1]
		}
		out = append(out, tsdb.Sample{Labels: tsdb.FromMap(metric, labels), Type: "gauge", Value: *v})
	}
	add(MetricSLI, r.SLI)
	add(MetricRemaining, r.Remaining)
	for _, b := range r.Burns {
		add(MetricBurnRate, b.Rate, "window", b.Window)
	}
	return out
}

// Round measures every SLO once, keeps the results as metrics and brings
// the alerts up to date. An SLO whose burn rates are not known keeps the
// alert it has: a source that does not answer neither raises alerts nor
// resolves them.
func (m *Monitor) Round(ctx context.Context) {
	m.round.Lock()
	defer m.round.Unlock()
	slos := m.keeper.Get().SLOs
	now := m.Now()
	results := make([]Result, len(slos))
	sem := make(chan struct{}, maxConcurrent)
	var wg sync.WaitGroup
	for i, o := range slos {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := guard.Do(m.log, "measuring an SLO", func() { results[i] = m.measure(ctx, o, now) }); err != nil {
				results[i] = Result{Time: now.UTC(), Error: err.Error()}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return // stopping: the questions were cut short
	}
	measured, last, fires := map[string]settings.SLO{}, map[string]Result{}, map[string]firing{}
	var found []alert.Alert
	var unsure []string
	var metrics []tsdb.Sample
	m.mu.Lock()
	for i, o := range slos {
		res := results[i]
		// Said once, not every minute a source stays away.
		if res.Error != "" && res.Error != m.last[o.ID].Error && m.log != nil {
			m.log.Warn("an SLO could not be measured", "slo", o.Name, "err", res.Error)
		}
		var was firing
		if m.measured[o.ID] == o {
			was = m.firing[o.ID]
		}
		f := firing{res.severity, res.detail}
		if !res.sure && (f.severity == "" || was.severity == "critical") {
			// It may be as bad as it was.
			f = was
			unsure = append(unsure, o.Name)
		} else if f.severity != "" {
			found = append(found, alert.Alert{Severity: f.severity, Object: o.Name, Detail: f.detail})
		}
		if f.severity != "" {
			fires[o.ID] = f
		}
		measured[o.ID], last[o.ID] = o, res
		metrics = append(metrics, samples(o, res)...)
	}
	m.measured, m.last, m.firing = measured, last, fires
	m.mu.Unlock()
	if m.db != nil && len(metrics) > 0 {
		if err := m.db.Append(now, metrics); err != nil && m.log != nil {
			m.log.Warn("the SLOs' results could not be kept as metrics", "err", err)
		}
	}
	if m.alerts != nil {
		m.alerts.ObserveSLOs(found, unsure, now)
	}
}

// Status is an SLO with how it is doing.
type Status struct {
	settings.SLO
	// DataSourceName is the data source's name, for the list; empty for
	// the server's own metric store.
	DataSourceName string  `json:"dataSourceName,omitempty"`
	Last           *Result `json:"last,omitempty"`
	// Firing is the severity of the alert it makes, if it does.
	Firing string `json:"firing,omitempty"`
}

// List describes every SLO, by name.
func (m *Monitor) List() []Status {
	all := m.keeper.Get()
	names := map[string]string{}
	for _, d := range all.DataSources {
		names[d.ID] = d.Name
	}
	out := make([]Status, 0, len(all.SLOs))
	m.mu.Lock()
	for _, o := range all.SLOs {
		st := Status{SLO: o, DataSourceName: names[o.DataSource]}
		// An SLO changed since it was measured has no result yet.
		if m.measured[o.ID] == o {
			if res, ok := m.last[o.ID]; ok {
				st.Last = &res
			}
			st.Firing = m.firing[o.ID].severity
		}
		out = append(out, st)
	}
	m.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

// Kept tells whether the results are kept as metrics, for dashboards.
func (m *Monitor) Kept() bool { return m.db != nil }

// Where names the store the SLOs are kept in; empty means memory.
func (m *Monitor) Where() string { return m.keeper.Where() }

// LoadError is why the saved SLOs could not be read, if they could not.
func (m *Monitor) LoadError() string { return m.keeper.LoadError() }

func invalid(err error) error { return &settings.InvalidError{Err: err} }

// prepare checks an SLO by itself, against the others and its data source.
// It reads the settings it is given: while they are being changed, asking
// the keeper for them would wait for itself.
func (m *Monitor) prepare(o *settings.SLO, all *settings.Settings) error {
	if err := o.Normalize(); err != nil {
		return invalid(err)
	}
	for _, x := range all.SLOs {
		if x.ID != o.ID && strings.EqualFold(x.Name, o.Name) {
			return invalid(fmt.Errorf("there is already an SLO named %q", x.Name))
		}
	}
	if _, err := m.dataSource(all.DataSources, *o); err != nil {
		return invalid(err)
	}
	return nil
}

// Add saves a new SLO; it is measured at once.
func (m *Monitor) Add(ctx context.Context, o settings.SLO) (settings.SLO, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	o.ID = settings.NewCheckID()
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		if len(s.SLOs) >= settings.MaxSLOs {
			return invalid(fmt.Errorf("at most %d SLOs", settings.MaxSLOs))
		}
		if err := m.prepare(&o, s); err != nil {
			return err
		}
		s.SLOs = append(s.SLOs, o)
		return nil
	})
	if err != nil {
		return settings.SLO{}, err
	}
	m.again()
	return o, nil
}

// Change saves an SLO's new settings; it is measured again at once.
func (m *Monitor) Change(ctx context.Context, id string, o settings.SLO) (settings.SLO, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	o.ID = id
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.SLOs, func(x settings.SLO) bool { return x.ID == id })
		if i < 0 {
			return ErrNotFound
		}
		if err := m.prepare(&o, s); err != nil {
			return err
		}
		s.SLOs[i] = o
		return nil
	})
	if err != nil {
		return settings.SLO{}, err
	}
	m.again()
	return o, nil
}

// Remove deletes an SLO, with its alert. Its metrics stay for as long as
// the metric store keeps them.
func (m *Monitor) Remove(ctx context.Context, id string) (settings.SLO, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	var gone settings.SLO
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.SLOs, func(x settings.SLO) bool { return x.ID == id })
		if i < 0 {
			return ErrNotFound
		}
		gone = s.SLOs[i]
		s.SLOs = slices.Delete(s.SLOs, i, i+1)
		return nil
	})
	if err != nil {
		return settings.SLO{}, err
	}
	m.again()
	return gone, nil
}

// Try measures an SLO once, without saving it.
func (m *Monitor) Try(ctx context.Context, o settings.SLO) (Result, error) {
	// A name is not needed yet to see its numbers.
	if strings.TrimSpace(o.Name) == "" {
		o.Name = "new"
	}
	if err := o.Normalize(); err != nil {
		return Result{}, invalid(err)
	}
	if _, err := m.dataSource(m.sources.List(), o); err != nil {
		return Result{}, invalid(err)
	}
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	return m.measure(ctx, o, m.Now()), nil
}
