package slo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// traefikRequests counts the requests that Traefik passed to each service,
// by the status they were answered with.
const traefikRequests = "traefik_service_requests_total"

// prometheus counts Traefik's requests with PromQL: those answered with a
// 5xx are bad, all others good.
type prometheus struct {
	// eval evaluates a query at each step from start to end, in Unix
	// milliseconds.
	eval func(ctx context.Context, q string, start, end, step int64) (*query.Result, error)
}

// Store counts in the server's own metric store.
func Store(db query.Querier) Source {
	return prometheus{func(ctx context.Context, q string, start, end, step int64) (*query.Result, error) {
		return query.NewEngine(db).Range(ctx, q, start, end, step, nil)
	}}
}

// Prometheus counts in a Prometheus.
func Prometheus(c *datasource.Client, src settings.DataSource) Source {
	return prometheus{func(ctx context.Context, q string, start, end, step int64) (*query.Result, error) {
		res, err := c.PromRange(ctx, src, q, start, end, step)
		if err == nil && len(res.Warnings) > 0 {
			// Such as a Thanos of which a store is away: errors that are
			// missing are not errors that did not happen.
			return nil, errors.New("the source answered only in part: " + res.Warnings[0])
		}
		return res, err
	}}
}

// selector picks a service's series; * in its name stands for anything
// between two dashes. Traefik ends the names of an IngressRoute's services
// with a hash of its rule, which changes with the rule: shop-web-* is
// shop-web with any hash, and not shop-web-admin with one.
func selector(service string) string {
	op, value := "=", service
	if strings.Contains(service, "*") {
		parts := strings.Split(service, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		op, value = "=~", strings.Join(parts, "[^-]*")
	}
	return traefikRequests + "{service" + op + strconv.Quote(value) + "}"
}

// scraped are the labels that tell one scraped Traefik from another: the
// collector's and a Prometheus's.
const scraped = "cluster, namespace, pod, instance, job"

// countQuery gives the requests by status.
//
// increase() alone misses the first requests of each status: a counter is
// not there until it counts, and appears with the errors of an outage
// already in it, which then look as if they had always been there. So what
// a series that was not there when the window began had at first is added,
// where it surely began at zero within the window: its Traefik was read
// when the window began, or started within it.
func countQuery(service string, at time.Time, window time.Duration) string {
	sel, w := selector(service), "["+span(window)+"]"
	began := strconv.FormatInt(at.Add(-window).Unix(), 10)
	return `sum by (code) (` +
		`label_replace(increase(` + sel + w + `), "part", "grown", "", "")` +
		` or label_replace(` +
		`(min_over_time(` + sel + w + `) unless ` + sel + ` offset ` + span(window) + `)` +
		` and on (` + scraped + `) (count by (` + scraped + `) (` + traefikRequests + ` offset ` + span(window) + `)` +
		` or process_start_time_seconds >= ` + began + `)` +
		`, "part", "first", "", ""))`
}

func (p prometheus) Counts(ctx context.Context, service string, at time.Time, window time.Duration) (Count, error) {
	now := at.UnixMilli()
	res, err := p.eval(ctx, countQuery(service, at, window), now, now, 1000)
	if err != nil {
		return Count{}, err
	}
	var n Count
	for _, s := range res.Series {
		v, ok := last(s.Values)
		if !ok {
			continue
		}
		if code := s.Labels["code"]; len(code) == 3 && code[0] == '5' {
			n.Bad += v
		} else {
			n.Good += v
		}
	}
	if len(res.Series) > 0 {
		return n, nil
	}
	// Nothing of this service: is anything there of another? And is it read
	// often enough to see a counter grow?
	none := ErrNoSamples
	for _, w := range lately(window) {
		res, err = p.eval(ctx, "max(count_over_time("+traefikRequests+"["+span(w)+"]))", now, now, 1000)
		if err != nil {
			return Count{}, err
		}
		for _, s := range res.Series {
			if v, ok := last(s.Values); ok && v >= 2 {
				return Count{}, nil
			} else if ok {
				none = fmt.Errorf("Traefik's metrics were read only once in %s, and it takes two to see them grow: read them every minute or more often", span(w))
			}
		}
	}
	return Count{}, none
}

// last is a series' value at the last step.
func last(v query.Values) (float64, bool) {
	i := len(v.V) - 1
	if i < 0 || !v.OK[i] || math.IsNaN(v.V[i]) || math.IsInf(v.V[i], 0) || v.V[i] < 0 {
		return 0, false
	}
	return v.V[i], true
}

func (p prometheus) Since(ctx context.Context, service string, at time.Time, window time.Duration) (time.Time, error) {
	// Looked at so often that the first of them is near enough.
	step := max(window/240, time.Minute).Milliseconds()
	end := at.UnixMilli()
	start := end - window.Milliseconds()/step*step
	res, err := p.eval(ctx, "count("+selector(service)+")", start, end, step)
	if err != nil {
		return time.Time{}, err
	}
	for _, s := range res.Series {
		for i, ok := range s.Values.OK {
			if ok {
				return time.UnixMilli(start + int64(i)*step).UTC(), nil
			}
		}
	}
	return time.Time{}, nil
}
