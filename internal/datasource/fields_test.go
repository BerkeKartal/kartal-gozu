package datasource

import (
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// The fields of pods' labels have slashes in them, as Fluent Bit writes
// them: they are listed, so they must be taken too.
func TestFieldNames(t *testing.T) {
	for name, want := range map[string]bool{
		"kubernetes.labels.app.kubernetes.io/name": true, "@timestamp": true, "event.duration": true, "süre": true, "5xx": true,
		"": false, "a b": false, "a*": false, `a"b`: false, "a\nb": false, "{a}": false,
	} {
		q := ESQuery{Index: "logs", Metric: "avg", Field: name, Start: 0, End: 1000, Step: 1000}
		if _, err := q.check(settings.DataSource{}); (err == nil) != want {
			t.Errorf("a statistic of %q: %v", name, err)
		}
		q = ESQuery{Index: "logs", GroupBy: name, Start: 0, End: 1000, Step: 1000}
		if _, err := q.check(settings.DataSource{}); (err == nil) != want && name != "" {
			t.Errorf("by %q: %v", name, err)
		}
		if name == "" {
			continue
		}
		src := settings.DataSource{Name: "x", Type: settings.SourceElasticsearch, URL: "http://es:9200", Index: "logs", NamespaceLabel: name, MessageField: name}
		if err := src.Normalize(); (err == nil) != (want || strings.TrimSpace(name) != name) {
			t.Errorf("a source's %q: %v", name, err)
		}
	}
	prom := settings.DataSource{Name: "x", Type: settings.SourcePrometheus, URL: "http://p:9090", NamespaceLabel: "a/b"}
	if err := prom.Normalize(); err == nil {
		t.Error("Prometheus's labels have no slashes")
	}
}
