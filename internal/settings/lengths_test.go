package settings

import (
	"strings"
	"testing"
	"time"
)

// The limits are of characters, as the messages say, and as the fields of
// the UI count them: ş is one, though two bytes.
func TestLengthsAreInCharacters(t *testing.T) {
	now := time.Now()
	for most, check := range map[string]func(s string) error{
		"a silence's comment of 500": func(s string) error {
			return Silence{Cluster: "demo", Comment: strings.Repeat(s, 500), Starts: now, Ends: now.Add(time.Hour)}.Validate(now)
		},
		"a suppression's reason of 500": func(s string) error {
			return Suppression{Cluster: "demo", Check: "privileged", Reason: strings.Repeat(s, 500)}.Validate(now)
		},
		"a check's name of 100": func(s string) error {
			return Check{Name: strings.Repeat(s, 100), URL: "https://example.org", Interval: 60, Timeout: 10}.Validate()
		},
		"a source's name of 100": func(s string) error {
			d := DataSource{Name: strings.Repeat(s, 100), Type: SourcePrometheus, URL: "http://prometheus:9090"}
			return d.Normalize()
		},
		"a watch's name of 100 and label of 200": func(s string) error {
			w := Watch{Name: strings.Repeat(s, 100), Cluster: "demo", Namespace: "shop", Target: "Deployment/web", Port: "8080", Metric: "up",
				Labels: map[string]string{"path": strings.Repeat(s, 200)}}
			return w.Normalize()
		},
		"a log rule's name of 100 and query of 2000": func(s string) error {
			r := LogRule{Name: strings.Repeat(s, 100), Source: "es", Query: strings.Repeat(s, 2000)}
			return r.Normalize()
		},
		"an SLO's name of 100 and service of 300": func(s string) error {
			o := SLO{Name: strings.Repeat(s, 100), Service: strings.Repeat(s, 300), Target: 99, Source: SLOPrometheus}
			return o.Normalize()
		},
		"a dashboard's title of 120": func(s string) error {
			d := Dashboard{Title: strings.Repeat(s, 120)}
			return d.Normalize()
		},
	} {
		if err := check("s"); err != nil {
			t.Errorf("%s: the test is wrong: %v", most, err)
		}
		if err := check("ş"); err != nil {
			t.Errorf("%s: %v", most, err)
		}
	}
}
