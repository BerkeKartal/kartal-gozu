package slo

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/dashboard"
	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// The dashboard is one that can be saved, and each of its queries finds
// what a measured SLO keeps.
func TestTheDashboardShowsWhatIsKept(t *testing.T) {
	f := newMonitor(t, failing(1, 1, 1, 1, 0.5))
	if _, err := f.Add(context.Background(), settings.SLO{Name: "Shop", Service: "shop", Target: 99.9, Source: settings.SLOPrometheus}); err != nil {
		t.Fatal(err)
	}
	f.Round(context.Background())
	for _, lang := range []string{"en", "tr", ""} {
		d := Dashboard(lang)
		if err := d.Normalize(); err != nil {
			t.Fatalf("%s: %v", lang, err)
		}
		queries := 0
		for _, p := range d.Panels {
			for _, raw := range p.Queries {
				var q []any
				json.Unmarshal(raw, &q)
				expr := strings.ReplaceAll(q[0].(string), "$slo", "Shop|Other")
				if _, err := query.Parse(expr); err != nil {
					t.Fatalf("%s: %v", expr, err)
				}
				if v := f.kept(t, expr); !(v > 0) {
					t.Errorf("%s finds %v", expr, v)
				}
				queries++
			}
		}
		if queries != 7 {
			t.Errorf("%d queries", queries)
		}
		sel, err := query.ParseSelector(d.Variables[0].Match)
		if err != nil {
			t.Fatal(err)
		}
		if found, err := f.db.LabelValues(d.Variables[0].Label, f.now.Add(-time.Hour).UnixMilli(), f.now.UnixMilli(), tsdb.Match(sel.Matchers...)); err != nil || len(found) != 1 || found[0] != "Shop" {
			t.Errorf("the SLOs to pick from: %v %v", found, err)
		}
	}
}

// full keeps the settings until they hold the SLOs' dashboard's ID, which
// it has no room for.
type full struct{ settings.Memory }

func (full) Save(_ context.Context, s settings.Settings) error {
	if s.SLODashboard != "" {
		return errors.New("no room")
	}
	return nil
}

// A dashboard that is not known to be the SLOs' is not left behind: the
// next try would make another.
func TestADashboardThatCannotBeKept(t *testing.T) {
	f := newMonitor(t, failing(0, 0, 0, 0, 0))
	f.keeper = settings.NewKeeper(context.Background(), full{}, nil)
	all := dashboard.New(f.keeper)
	for range 2 {
		if _, made, err := f.MakeDashboard(context.Background(), all, "en", "ada", false); err == nil || made {
			t.Errorf("made %v, %v", made, err)
		}
	}
	if l := all.List(); len(l) != 0 {
		t.Errorf("%d dashboards are left behind", len(l))
	}
}
