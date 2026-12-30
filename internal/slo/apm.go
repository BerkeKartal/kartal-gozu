package slo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// apmIndex holds what APM counted of all transactions, a document for each
// minute and kind of them. The traces (traces-apm*) are not counted: they
// may be only a sample.
const apmIndex = "metrics-apm.transaction.1m-*"

// apm counts Elastic APM's transactions by event.outcome: success is good,
// failure bad, and unknown neither.
type apm struct {
	client *datasource.Client
	src    settings.DataSource
}

// APM counts in the Elasticsearch that APM's metrics are in.
func APM(c *datasource.Client, src settings.DataSource) Source {
	// The data source may be set up for logs, with other names.
	src.TimeField = "@timestamp"
	return apm{c, src}
}

// ofService is the Lucene query of a service's transactions. Within
// quotes, only quotes and backslashes mean something.
func ofService(service string) string {
	return `service.name:"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(service) + `"`
}

// series asks for one step as long as the window.
//
// A document stands for as many transactions as its _doc_count says, often
// thousands. The buckets of an aggregation, which ESSeries reads, add
// those up; the number of hits and the _count API count the documents.
func (a apm) series(ctx context.Context, q datasource.ESQuery, at time.Time, window time.Duration) (*query.Result, error) {
	q.Index, q.Start, q.End = apmIndex, at.Add(-window).UnixMilli(), at.UnixMilli()
	q.Step = q.End - q.Start + 1
	res, err := a.client.ESSeries(ctx, a.src, q, nil)
	if err == nil && len(res.Warnings) > 0 {
		// Failures that are missing are not failures that did not happen.
		return nil, errors.New(res.Warnings[0])
	}
	return res, err
}

func (a apm) Counts(ctx context.Context, service string, at time.Time, window time.Duration) (Count, error) {
	res, err := a.series(ctx, datasource.ESQuery{Query: ofService(service), GroupBy: "event.outcome"}, at, window)
	if err != nil {
		return Count{}, err
	}
	var n Count
	found := false
	for _, s := range res.Series {
		v, ok := last(s.Values)
		if !ok || v == 0 {
			continue
		}
		found = true
		switch s.Labels["event.outcome"] {
		case "success":
			n.Good += v
		case "failure":
			n.Bad += v
		}
	}
	if found {
		return n, nil
	}
	// Nothing of this service: is anything there of another?
	for _, w := range lately(window) {
		res, err = a.series(ctx, datasource.ESQuery{}, at, w)
		if err != nil {
			return Count{}, err
		}
		for _, s := range res.Series {
			if v, ok := last(s.Values); ok && v > 0 {
				return Count{}, nil
			}
		}
	}
	return Count{}, ErrNoSamples
}

func (a apm) Since(ctx context.Context, service string, at time.Time, window time.Duration) (time.Time, error) {
	res, err := a.series(ctx, datasource.ESQuery{Query: ofService(service), Metric: "min", Field: "@timestamp"}, at, window)
	if err != nil {
		return time.Time{}, err
	}
	for _, s := range res.Series {
		if v, ok := last(s.Values); ok && v > 0 {
			return time.UnixMilli(int64(v)).UTC(), nil
		}
	}
	return time.Time{}, nil
}
