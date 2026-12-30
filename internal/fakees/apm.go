package fakees

import (
	"strconv"
	"strings"
	"time"
)

// apmEvery is how often APM writes what it counted.
const apmEvery = time.Minute

// apmServices are the services whose transactions APM counts, with how
// many there are a minute and how many of a thousand fail.
var apmServices = []struct {
	name    string
	minute  int64
	failing uint64
}{{"shop-web", 600, 1}, {"shop-payments", 90, 30}}

// isAPM tells whether an index pattern is of APM's transaction metrics;
// any other is of the logs.
func isAPM(index string) bool { return strings.HasPrefix(index, "metrics-apm.transaction.1m") }

// apmDocs are what APM counted at a moment: a document for each service
// and outcome, which stands for many transactions.
func apmDocs(t time.Time) []doc {
	var out []doc
	for _, s := range apmServices {
		total := s.minute + int64(noise(t.Unix(), s.name)%20)
		var failed int64
		for i := range uint64(total) {
			if noise(t.Unix(), s.name, i)%1000 < s.failing {
				failed++
			}
		}
		for _, x := range []struct {
			outcome string
			n       int64
		}{{"success", total - failed}, {"failure", failed}, {"unknown", int64(noise(t.Unix(), s.name, "?") % 3)}} {
			if x.n == 0 {
				continue
			}
			fields := map[string]any{
				"@timestamp":  t.UTC().Format(time.RFC3339Nano),
				"service":     map[string]any{"name": s.name},
				"event":       map[string]any{"outcome": x.outcome},
				"metricset":   map[string]any{"name": "transaction", "interval": "1m"},
				"_doc_count":  x.n,
				"transaction": map[string]any{"type": "request"},
			}
			flat := map[string]string{}
			flatten("", fields, flat)
			// A date's statistics are in milliseconds.
			flat["@timestamp"] = strconv.FormatInt(t.UnixMilli(), 10)
			out = append(out, doc{t: t.UnixMilli(), n: x.n, fields: fields, flat: flat})
		}
	}
	return out
}

// weigh counts documents as an aggregation's buckets do: each for as many
// as its _doc_count says, for one without it.
func weigh(docs []doc) int64 {
	var n int64
	for _, d := range docs {
		n += max(d.n, 1)
	}
	return n
}
