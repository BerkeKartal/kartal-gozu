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

// counters are what a kind of server counts requests with.
type counters struct {
	// started is when such a server did, in Unix seconds; instance are the
	// labels that tell one of them from another.
	started, instance string
	// who names what is read for a service, and read picks what it says
	// whenever it is read, whether it had requests or not: any Traefik, as
	// each passes requests to all services, but only that one MinIO.
	who, read func(service string) string
	// of picks what is there of a service since its requests are counted.
	of func(service string) string
	// requests gives a service's requests by the label code: those of a
	// 5xx are bad. Where all of them are counted together with the bad
	// ones, their code is "all". grown is what a counter grew by.
	requests func(service string, grown func(selector string) string) string
}

var traefik = counters{
	started:  "process_start_time_seconds",
	instance: "cluster, namespace, pod, instance, job",
	who:      func(string) string { return "Traefik" },
	read:     func(string) string { return traefikRequests },
	of:       selector,
	requests: func(service string, grown func(string) string) string {
		return "sum by (code) (" + grown(selector(service)) + ")"
	},
}

// minio's metrics are those at /minio/v2/metrics/cluster. It has a counter
// of an API only once somebody called it, and one of errors only once there
// was one.
var minio = counters{
	started:  "minio_node_process_starttime_seconds",
	instance: "cluster, namespace, pod, server",
	who:      func(service string) string { return "the MinIO " + service },
	read:     minioRead,
	of:       minioRead,
	requests: func(service string, grown func(string) string) string {
		of := "{" + workload(service) + "}"
		return `label_replace(sum(` + grown("minio_s3_requests_total"+of) + `), "code", "all", "", "")` +
			` or label_replace(sum(` + grown("minio_s3_requests_5xx_errors_total"+of) + `), "code", "5xx", "", "")`
	},
}

// minioRead has the pattern of the metrics' names last: the store looks at
// every series there is, and most are of another namespace.
func minioRead(service string) string {
	return "{" + workload(service) + `,__name__=~"minio_s3_requests_total|minio_node_process_starttime_seconds"}`
}

// workload picks a workload's metrics by its namespace and name, such as
// storage/minio, whatever kind it is, in every cluster or in the one that
// is named before them: production/storage/minio.
func workload(service string) string {
	parts := strings.Split(service, "/")
	name := parts[len(parts)-1]
	of := "workload=~" + strconv.Quote("[^/]+/"+regexp.QuoteMeta(name))
	if len(parts) > 1 {
		of = "namespace=" + strconv.Quote(parts[len(parts)-2]) + "," + of
	}
	if len(parts) > 2 {
		of = "cluster=" + strconv.Quote(parts[0]) + "," + of
	}
	return of
}

// counting are the counters that an SLO's source has, if it is metrics.
func counting(source string) (counters, bool) {
	switch source {
	case settings.SLOPrometheus:
		return traefik, true
	case settings.SLOMinIO:
		return minio, true
	}
	return counters{}, false
}

// prometheus counts requests with PromQL: those answered with a 5xx are
// bad, all others good.
type prometheus struct {
	counters
	// eval evaluates a query at each step from start to end, in Unix
	// milliseconds.
	eval func(ctx context.Context, q string, start, end, step int64) (*query.Result, error)
}

// Store counts Traefik's requests in the server's own metric store.
func Store(db query.Querier) Source { return inStore(db, traefik) }

// MinIO counts a MinIO's requests in the server's own metric store.
func MinIO(db query.Querier) Source { return inStore(db, minio) }

func inStore(db query.Querier, c counters) Source {
	return prometheus{c, func(ctx context.Context, q string, start, end, step int64) (*query.Result, error) {
		return query.NewEngine(db).Range(ctx, q, start, end, step, nil)
	}}
}

// Prometheus counts Traefik's requests in a Prometheus.
func Prometheus(c *datasource.Client, src settings.DataSource) Source {
	return prometheus{traefik, func(ctx context.Context, q string, start, end, step int64) (*query.Result, error) {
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

// query gives the requests by status.
//
// increase() alone misses the first requests of each status: a counter is
// not there until it counts, and appears with the errors of an outage
// already in it, which then look as if they had always been there. So what
// a series that was not there when the window began had at first is added,
// where it surely began at zero within the window: its server was read
// when the window began, or started within it.
func (c counters) query(service string, at time.Time, window time.Duration) string {
	w, before := "["+span(window)+"]", " offset "+span(window)
	began := strconv.FormatInt(at.Add(-window).Unix(), 10)
	return c.requests(service, func(sel string) string {
		return `label_replace(increase(` + sel + w + `), "part", "grown", "", "")` +
			` or label_replace(` +
			`(min_over_time(` + sel + w + `) unless ` + sel + before + `)` +
			` and on (` + c.instance + `) (count by (` + c.instance + `) (` + c.read(service) + before + `)` +
			` or ` + c.started + ` >= ` + began + `)` +
			`, "part", "first", "", "")`
	})
}

func (p prometheus) Counts(ctx context.Context, service string, at time.Time, window time.Duration) (Count, error) {
	now := at.UnixMilli()
	res, err := p.eval(ctx, p.query(service, at, window), now, now, 1000)
	if err != nil {
		return Count{}, err
	}
	var n Count
	var all float64
	for _, s := range res.Series {
		v, ok := last(s.Values)
		if !ok {
			continue
		}
		switch code := s.Labels["code"]; {
		case code == "all":
			all += v
		case len(code) == 3 && code[0] == '5':
			n.Bad += v
		default:
			n.Good += v
		}
	}
	if all > 0 {
		n.Good = max(0, all-n.Bad)
	}
	if len(res.Series) > 0 {
		return n, nil
	}
	// Nothing of this service: is anything there of another? And is it read
	// often enough to see a counter grow?
	none := ErrNoSamples
	for _, w := range lately(window) {
		res, err = p.eval(ctx, "max(count_over_time("+p.read(service)+"["+span(w)+"]))", now, now, 1000)
		if err != nil {
			return Count{}, err
		}
		for _, s := range res.Series {
			if v, ok := last(s.Values); ok && v >= 2 {
				return Count{}, nil
			} else if ok {
				none = fmt.Errorf("%s's metrics were read only once in %s, and it takes two to see them grow: read them every minute or more often", p.who(service), span(w))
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
	res, err := p.eval(ctx, "count("+p.of(service)+")", start, end, step)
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
