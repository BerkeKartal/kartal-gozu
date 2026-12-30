package settings

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestSLONormalize(t *testing.T) {
	good := SLO{Name: " Shop ", Service: " shop-web-80@kubernetes ", Target: 99.9, Source: SLOPrometheus}
	if err := good.Normalize(); err != nil || good.Name != "Shop" || good.Service != "shop-web-80@kubernetes" || good.Window != 30 {
		t.Fatalf("%+v: %v", good, err)
	}
	for _, x := range []struct {
		name   string
		change func(*SLO)
		ok     bool
	}{
		{"a target of 0", func(o *SLO) { o.Target = 0 }, false},
		{"a target below 0", func(o *SLO) { o.Target = -1 }, false},
		{"a target of 100", func(o *SLO) { o.Target = 100 }, false},
		{"a target above 100", func(o *SLO) { o.Target = 100.1 }, false},
		{"a target that is no number", func(o *SLO) { o.Target = math.NaN() }, false},
		{"a target next to 100", func(o *SLO) { o.Target = 99.9999999999 }, false},
		{"a target just above 0", func(o *SLO) { o.Target = 0.1 }, true},
		{"five nines", func(o *SLO) { o.Target = 99.999 }, true},
		{"a window of 90 days", func(o *SLO) { o.Window = 90 }, true},
		{"a window of 91 days", func(o *SLO) { o.Window = 91 }, false},
		{"a window that goes ahead", func(o *SLO) { o.Window = -1 }, false},
		{"no name", func(o *SLO) { o.Name = " " }, false},
		{"a name of two lines", func(o *SLO) { o.Name = "a\nb" }, false},
		{"no service", func(o *SLO) { o.Service = "" }, false},
		{"a pattern of services", func(o *SLO) { o.Service = "shop-*@kubernetescrd" }, true},
		{"an unknown source", func(o *SLO) { o.Source = "graphite" }, false},
		{"no source", func(o *SLO) { o.Source = "" }, false},
		{"APM without a data source", func(o *SLO) { o.Source = SLOElasticAPM }, false},
		{"APM", func(o *SLO) { o.Source, o.DataSource = SLOElasticAPM, "es" }, true},
		{"a pattern in APM", func(o *SLO) { o.Source, o.DataSource, o.Service = SLOElasticAPM, "es", "shop-*" }, false},
		{"a MinIO", func(o *SLO) { o.Source, o.Service = SLOMinIO, "storage/minio" }, true},
		{"a MinIO's name with a dot", func(o *SLO) { o.Source, o.Service = SLOMinIO, "storage/minio.a-1" }, true},
		{"a MinIO of one cluster", func(o *SLO) { o.Source, o.Service = SLOMinIO, "Prod-1/storage/minio" }, true},
		{"a MinIO of too many parts", func(o *SLO) { o.Source, o.Service = SLOMinIO, "a/b/storage/minio" }, false},
		{"a MinIO in a data source", func(o *SLO) { o.Source, o.Service, o.DataSource = SLOMinIO, "storage/minio", "prom" }, false},
		{"a MinIO without its namespace", func(o *SLO) { o.Source, o.Service = SLOMinIO, "minio" }, false},
		{"a MinIO with its kind", func(o *SLO) { o.Source, o.Service = SLOMinIO, "storage/Deployment/minio" }, false},
		{"a pattern of MinIOs", func(o *SLO) { o.Source, o.Service = SLOMinIO, "storage/*" }, false},
		{"a MinIO of no name", func(o *SLO) { o.Source, o.Service = SLOMinIO, "storage/" }, false},
		{"a long data source", func(o *SLO) { o.DataSource = strings.Repeat("x", 65) }, false},
	} {
		o := good
		x.change(&o)
		if err := o.Normalize(); (err == nil) != x.ok {
			t.Errorf("%s: %v", x.name, err)
		}
	}
}

// A change to the settings under way does not reach the ones in use, and
// what is saved comes back.
func TestSLOsAreKept(t *testing.T) {
	k := NewKeeper(context.Background(), Memory{}, nil)
	o := SLO{ID: "a", Name: "Shop", Service: "shop", Target: 99.9, Window: 30, Source: SLOPrometheus}
	all, err := k.Update(context.Background(), func(s *Settings) error {
		s.SLOs, s.SLODashboard = append(s.SLOs, o), "d1"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	all.SLOs[0].Target = 1
	if got := k.Get().SLOs; len(got) != 1 || got[0] != o {
		t.Errorf("the kept SLO changed: %+v", got)
	}
	b, err := json.Marshal(k.Get())
	if err != nil {
		t.Fatal(err)
	}
	var back Settings
	if err := json.Unmarshal(b, &back); err != nil || len(back.SLOs) != 1 || back.SLOs[0] != o || back.SLODashboard != "d1" {
		t.Errorf("%s: %+v %v", b, back.SLOs, err)
	}
}
