package slo

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// Source counts a service's requests, wherever they are counted. It only
// reads.
type Source interface {
	// Counts are the requests of the window that ends at a moment. No
	// request at all is a count of zero, and no error; ErrNoSamples says
	// that the source has nothing for the window, of any service.
	Counts(ctx context.Context, service string, at time.Time, window time.Duration) (Count, error)
	// Since is when the source's data of the service begins within the
	// window; zero when it has none.
	Since(ctx context.Context, service string, at time.Time, window time.Duration) (time.Time, error)
}

// ErrNoSamples is a source that has nothing for a window, of any service:
// what fills it stopped, or never began. That is not a lack of traffic.
var ErrNoSamples = errors.New("the source has no request of any service in this window")

// lately are the windows to look for other services in: mostly the last
// hour tells enough, and all services over a month are a lot to read.
func lately(window time.Duration) []time.Duration {
	if window <= time.Hour {
		return []time.Duration{window}
	}
	return []time.Duration{time.Hour, window}
}

const (
	// queryTimeout bounds each question to a source.
	queryTimeout = 20 * time.Second
	// What was counted is good for a while, a longer one for longer
	// windows, which change less and cost the source more. That there was
	// nothing is not: it changes with the first request.
	shortTTL = 30 * time.Second
	longTTL  = 5 * time.Minute
	longFrom = 24 * time.Hour
)

// cache keeps what sources answered for a short while: SLOs of the same
// service share it, also those that are measured at the same time, and
// trying one again costs the source nothing. Failures are not kept.
type cache struct {
	mu  sync.Mutex
	all map[cacheKey]cached
	// asked are the questions being asked now.
	asked map[cacheKey]*question
}

// question is one being asked; its answer is there when done is closed.
type question struct {
	done   chan struct{}
	answer cached
}

type cacheKey struct {
	// The whole data source: one that was changed is asked again. What it
	// is asked for (Traefik's requests, MinIO's) differs by the SLO's source.
	source  settings.DataSource
	of      string
	kind    string
	service string
	window  time.Duration
}

type cached struct {
	at    time.Time
	count Count
	since time.Time
	err   error
}

func newCache() *cache {
	return &cache{all: map[cacheKey]cached{}, asked: map[cacheKey]*question{}}
}

// ask gives a question's answer: the one that is kept, the one somebody
// else is waiting for, or that of f, which has queryTimeout for it.
func (c *cache) ask(ctx context.Context, k cacheKey, at time.Time, f func(context.Context) cached) cached {
	for {
		c.mu.Lock()
		if x, ok := c.all[k]; ok && fresh(k, x, at) {
			c.mu.Unlock()
			return x
		}
		q := c.asked[k]
		if q == nil {
			q = &question{done: make(chan struct{}), answer: cached{err: context.Canceled}}
			c.asked[k] = q
			c.mu.Unlock()
			return c.answer(ctx, k, q, f)
		}
		c.mu.Unlock()
		select {
		case <-q.done:
		case <-ctx.Done():
			return cached{err: ctx.Err()}
		}
		// Whoever asked may have given up, which is not the source's answer.
		if !errors.Is(q.answer.err, context.Canceled) {
			return q.answer
		}
	}
}

func (c *cache) answer(ctx context.Context, k cacheKey, q *question, f func(context.Context) cached) cached {
	defer func() {
		c.mu.Lock()
		delete(c.asked, k)
		c.mu.Unlock()
		close(q.done)
	}()
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	x := f(ctx)
	switch {
	case x.err == nil || errors.Is(x.err, ErrNoSamples):
		c.put(k, x)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		x.err = errors.New("the source did not answer in time")
	}
	q.answer = x
	return x
}

func fresh(k cacheKey, x cached, at time.Time) bool {
	ttl := shortTTL
	if nothing := x.count == (Count{}) && x.since.IsZero(); k.window >= longFrom && !nothing {
		ttl = longTTL
	}
	age := at.Sub(x.at)
	return age >= 0 && age < ttl
}

func (c *cache) put(k cacheKey, x cached) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for old, y := range c.all {
		if !fresh(old, y, x.at) {
			delete(c.all, old)
		}
	}
	c.all[k] = x
}

// cachedSource is a source behind the cache, with each question bounded in
// time.
type cachedSource struct {
	Source
	cache *cache
	data  settings.DataSource
	of    string // the SLO's source
}

func (s cachedSource) Counts(ctx context.Context, service string, at time.Time, window time.Duration) (Count, error) {
	x := s.cache.ask(ctx, cacheKey{s.data, s.of, "counts", service, window}, at, func(ctx context.Context) cached {
		n, err := s.Source.Counts(ctx, service, at, window)
		return cached{at: at, count: n, err: err}
	})
	return x.count, x.err
}

func (s cachedSource) Since(ctx context.Context, service string, at time.Time, window time.Duration) (time.Time, error) {
	x := s.cache.ask(ctx, cacheKey{s.data, s.of, "since", service, window}, at, func(ctx context.Context) cached {
		since, err := s.Source.Since(ctx, service, at, window)
		return cached{at: at, since: since, err: err}
	})
	return x.since, x.err
}
