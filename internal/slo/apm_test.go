package slo

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/fakees"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

func elastic(t *testing.T, h http.Handler) Source {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	d := settings.DataSource{Name: "e", Type: settings.SourceElasticsearch, URL: srv.URL, Index: "filebeat-*", TimeField: "time"}
	if err := d.Normalize(); err != nil {
		t.Fatal(err)
	}
	return APM(datasource.New(nil), d)
}

func TestAPMCounts(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 30, 0, time.UTC)
	ctx := context.Background()
	var asked []string
	fake := &fakees.Server{Now: func() time.Time { return now }}
	src := elastic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		fake.ServeHTTP(w, r)
	}))

	n, err := src.Counts(ctx, "shop-web", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Some 600 a minute, of which one in a thousand fails: a document
	// stands for hundreds of transactions.
	if n.Total() < 60*600 || n.Total() > 60*620 || n.Bad < 10 || n.Bad > 80 {
		t.Errorf("an hour of shop-web: %+v", n)
	}
	// Neither good nor bad are those whose outcome is unknown.
	all, err := src.(apm).series(ctx, datasource.ESQuery{Query: ofService("shop-web")}, now, time.Hour)
	if v, _ := last(all.Series[0].Values); err != nil || v <= n.Total() {
		t.Errorf("%v transactions, %v of them counted: %v", v, n.Total(), err)
	}

	if n, err := src.Counts(ctx, "nobody", now, time.Hour); err != nil || n != (Count{}) {
		t.Errorf("a service without traffic: %+v %v", n, err)
	}
	// Before APM kept anything.
	if _, err := src.Counts(ctx, "shop-web", now.Add(-100*24*time.Hour), time.Hour); !errors.Is(err, ErrNoSamples) {
		t.Errorf("a window without any metric: %v", err)
	}

	since, err := src.Since(ctx, "shop-web", now, 30*24*time.Hour)
	if want := now.Add(-3 * 24 * time.Hour); err != nil || since.Sub(want).Abs() > time.Minute {
		t.Errorf("data since %v, want %v: %v", since, want, err)
	}
	if since, err := src.Since(ctx, "nobody", now, time.Hour); err != nil || !since.IsZero() {
		t.Errorf("a service without data has some since %v: %v", since, err)
	}

	// Only searches, and only of the metrics: never of the traces.
	for _, a := range asked {
		if a != "POST /metrics-apm.transaction.1m-*/_search" {
			t.Errorf("asked %s", a)
		}
	}
}

// A service's name is no query: whatever is in it, it is one name.
func TestAPMQuotesTheService(t *testing.T) {
	var query string
	src := elastic(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if query == "" {
			query = string(b)
		}
		io.WriteString(w, `{"_shards":{"total":1,"failed":0},"aggregations":{"g":{"buckets":[]},"t":{"buckets":[]}}}`)
	}))
	src.Counts(context.Background(), `a" OR service.name:"b\`, time.Now(), time.Hour)
	want, _ := json.Marshal(`service.name:"a\" OR service.name:\"b\\"`)
	if !strings.Contains(query, `"query":`+string(want)) || !strings.Contains(query, `"@timestamp":{"format":"epoch_millis"`) {
		t.Errorf("asked %s", query)
	}
}

// What cannot be counted in full is an error, never a count of zero.
func TestAPMFailures(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"it refuses": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error":{"reason":"action [indices:data/read/search] is unauthorized"}}`)
		},
		"some shards failed": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"_shards":{"total":4,"failed":1},"aggregations":{"g":{"buckets":[]}}}`)
		},
		"it ran out of time": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"timed_out":true,"_shards":{"total":4,"failed":0},"aggregations":{"g":{"buckets":[]}}}`)
		},
		"it is no Elasticsearch": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>") },
	} {
		src := elastic(t, h)
		if n, err := src.Counts(context.Background(), "shop-web", time.Now(), time.Hour); err == nil || errors.Is(err, ErrNoSamples) || n != (Count{}) {
			t.Errorf("%s: %+v %v", name, n, err)
		}
		if _, err := src.Since(context.Background(), "shop-web", time.Now(), time.Hour); err == nil {
			t.Errorf("%s: no error for since when", name)
		}
	}
	gone := settings.DataSource{Name: "e", Type: settings.SourceElasticsearch, URL: "http://127.0.0.1:1", Index: "x"}
	if _, err := APM(datasource.New(nil), gone).Counts(context.Background(), "shop-web", time.Now(), time.Hour); err == nil {
		t.Error("nobody there, and no error")
	}
}
