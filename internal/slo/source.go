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

const (
	// queryTimeout bounds each question to a source.
	queryTimeout = 20 * time.Second
	// What was counted is good for a while, a longer one for longer
	// windows, which change less and cost the source more.
	shortTTL = 30 * time.Second
	longTTL  = 5 * time.Minute
	longFrom = 24 * time.Hour
)

// cache keeps what sources answered for a short while: SLOs of the same
// service share it, and trying one again costs the source nothing.
// Failures are not kept.
type cache struct {
	mu  sync.Mutex
	all map[cacheKey]cached
}

type cacheKey struct {
	// The whole data source: one that was changed is asked again.
	source  settings.DataSource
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

func newCache() *cache { return &cache{all: map[cacheKey]cached{}} }

func (c *cache) get(k cacheKey, at time.Time) (cached, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	x, ok := c.all[k]
	return x, ok && fresh(k, x, at)
}

func fresh(k cacheKey, x cached, at time.Time) bool {
	ttl := shortTTL
	if k.window >= longFrom {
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
}

func (s cachedSource) Counts(ctx context.Context, service string, at time.Time, window time.Duration) (Count, error) {
	k := cacheKey{s.data, "counts", service, window}
	if x, ok := s.cache.get(k, at); ok {
		return x.count, x.err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	n, err := s.Source.Counts(ctx, service, at, window)
	if err == nil || errors.Is(err, ErrNoSamples) {
		s.cache.put(k, cached{at: at, count: n, err: err})
	}
	return n, err
}

func (s cachedSource) Since(ctx context.Context, service string, at time.Time, window time.Duration) (time.Time, error) {
	k := cacheKey{s.data, "since", service, window}
	if x, ok := s.cache.get(k, at); ok {
		return x.since, nil
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	since, err := s.Source.Since(ctx, service, at, window)
	if err == nil {
		s.cache.put(k, cached{at: at, since: since})
	}
	return since, err
}
