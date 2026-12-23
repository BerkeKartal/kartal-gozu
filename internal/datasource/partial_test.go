package datasource

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

func answers(t *testing.T, body string) (*Client, settings.DataSource) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
	t.Cleanup(srv.Close)
	return New(nil), settings.DataSource{Name: "x", URL: srv.URL, Index: "logs-*", TimeField: "@timestamp", MessageField: "message"}
}

// Some of an Elasticsearch's shards failing is an answer of 200 with what
// the others have, which is not all.
func TestShardsThatFailed(t *testing.T) {
	ctx := context.Background()
	c, src := answers(t, `{"took":3,"timed_out":false,"_shards":{"total":5,"successful":3,"failed":2,"failures":[{"shard":0,"reason":{"type":"x","reason":"the disk is gone"}}]},
		"count":7,"hits":{"total":{"value":7,"relation":"eq"},"hits":[]},"aggregations":{"t":{"buckets":[{"key":0,"doc_count":7}]}}}`)
	n, err := c.ESCount(ctx, src, "", "*", 0, 1000, nil)
	if n != 7 || err == nil || !strings.Contains(err.Error(), "2 of 5 shards did not answer: the disk is gone") {
		t.Errorf("count: %d, %v", n, err)
	}
	res, err := c.ESSeries(ctx, src, ESQuery{Start: 0, End: 1000, Step: 1000}, nil)
	if err != nil || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "2 of 5 shards") {
		t.Errorf("series: %+v, %v", res, err)
	}
	logs, err := c.ESLogs(ctx, src, ESLogsQuery{Start: 0, End: 1000, Step: 1000}, nil)
	if err != nil || len(logs.Counts.Warnings) != 1 {
		t.Errorf("logs: %+v, %v", logs, err)
	}
	c, src = answers(t, `{"timed_out":true,"_shards":{"total":5,"successful":5,"failed":0},"aggregations":{"t":{"buckets":[]}}}`)
	if res, err := c.ESSeries(ctx, src, ESQuery{Start: 0, End: 1000, Step: 1000}, nil); err != nil || len(res.Warnings) != 1 {
		t.Errorf("out of time: %+v, %v", res, err)
	}
	c, src = answers(t, `{"timed_out":false,"_shards":{"total":5,"successful":5,"failed":0},"count":7,"aggregations":{"t":{"buckets":[]}}}`)
	if res, err := c.ESSeries(ctx, src, ESQuery{Start: 0, End: 1000, Step: 1000}, nil); err != nil || res.Warnings != nil {
		t.Errorf("all of it: %+v, %v", res, err)
	}
}

// Many series of a value or two each are a small answer, but take room for
// every step of the range: gigabytes, where the server has half a one.
func TestPromAnswerOfManySeries(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"status":"success","data":{"resultType":"matrix","result":[`)
	for i := range 2000 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"metric":{"a":"b"},"values":[[1,"1"]]}`)
	}
	b.WriteString(`]}}`)
	c, src := answers(t, b.String())
	_, err := c.PromRange(context.Background(), src, "up", 0, 10_000_000, 1000)
	var q *QueryError
	if !errors.As(err, &q) || !errors.Is(err, query.ErrTooMuch) {
		t.Errorf("2000 series of 10001 steps: %v", err)
	}
	if res, err := c.PromRange(context.Background(), src, "up", 0, 1_000_000, 1000); err != nil || len(res.Series) != 2000 {
		t.Errorf("2000 series of 1001 steps: %v", err)
	}
}

// An Elasticsearch before 7.0 writes "NaN" for the percentile of a step
// without documents, where later ones write null: it has no value there.
func TestPercentileOfNothing(t *testing.T) {
	c, src := answers(t, `{"_shards":{"total":1},"aggregations":{"t":{"buckets":[
		{"key":0,"doc_count":0,"m":{"values":{"95.0":"NaN"}}},
		{"key":1000,"doc_count":2,"m":{"values":{"95.0":12.5,"95.0_as_string":"12.5"}}},
		{"key":2000,"doc_count":0,"m":{"values":{"95.0":null}}},
		{"key":3000,"doc_count":0,"m":{"value":null}}]}}}`)
	res, err := c.ESSeries(context.Background(), src, ESQuery{Metric: "p95", Field: "took", Start: 0, End: 3000, Step: 1000}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v := res.Series[0].Values; v.OK[0] || !v.OK[1] || v.V[1] != 12.5 || v.OK[2] || v.OK[3] {
		t.Errorf("values %+v", v)
	}
}

// A time kept to the nanosecond (date_nanos) is sorted by nanoseconds.
func TestLinesOfNanoseconds(t *testing.T) {
	c, src := answers(t, `{"_shards":{"total":1},"hits":{"total":{"value":2,"relation":"eq"},"hits":[
		{"_id":"a","_source":{"message":"nanos"},"sort":[1797933600123456789]},
		{"_id":"b","_source":{"message":"millis"},"sort":[1797933600123]}]},"aggregations":{"t":{"buckets":[]}}}`)
	logs, err := c.ESLogs(context.Background(), src, ESLogsQuery{Start: 1797933600000, End: 1797933601000, Step: 1000}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range logs.Lines {
		if l.T != 1797933600123 {
			t.Errorf("%s is at %d", l.Message, l.T)
		}
	}
}
