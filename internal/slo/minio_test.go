package slo

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/collect"
	"github.com/BerkeKartal/kartal-gozu/internal/promtext"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// ofMinIO is a sample of storage/minio's metrics, or of another workload's.
func ofMinIO(name, pod, api string, v float64, workload ...string) tsdb.Sample {
	l := map[string]string{"cluster": "production", "namespace": "storage", "workload": "Deployment/minio", "pod": pod, "server": "127.0.0.1:9000"}
	if api != "" {
		l["api"] = api
	}
	if len(workload) == 2 {
		l["namespace"], l["workload"] = workload[0], workload[1]
	}
	return tsdb.Sample{Type: "counter", Value: v, Labels: tsdb.FromMap(name, l)}
}

func asked(pod, api string, v float64, workload ...string) tsdb.Sample {
	return ofMinIO("minio_s3_requests_total", pod, api, v, workload...)
}

func broke(pod, api string, v float64, workload ...string) tsdb.Sample {
	return ofMinIO("minio_s3_requests_5xx_errors_total", pod, api, v, workload...)
}

func running(pod string, since time.Time, workload ...string) tsdb.Sample {
	return ofMinIO("minio_node_process_starttime_seconds", pod, "", float64(since.Unix()), workload...)
}

func TestMinIOCounts(t *testing.T) {
	const minio = "storage/minio"
	long := end.Add(-1000 * time.Hour)
	twoClusters := func(m int) []tsdb.Sample {
		out := []tsdb.Sample{running("m1", long), asked("m1", "getobject", float64(m))}
		for _, s := range []tsdb.Sample{running("m1", long), asked("m1", "getobject", float64(m)), broke("m1", "getobject", float64(m))} {
			l := s.Labels.Map()
			l["cluster"] = "test"
			s.Labels = tsdb.FromMap(s.Labels.Get(tsdb.MetricName), l)
			out = append(out, s)
		}
		return out
	}
	// As in TestTraefikCounts: the window begins at minute 60 of 120.
	for _, x := range []struct {
		name      string
		service   string
		page      func(m int) []tsdb.Sample
		good, bad float64
		err       error
	}{
		{name: "steady traffic, of which all have the errors in them", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{running("m1", long), asked("m1", "getobject", 5000+float64(m*100)), asked("m1", "putobject", float64(m*10)), broke("m1", "putobject", 7+float64(m))}
		}, good: 6540, bad: 60},
		{name: "a 4xx is not bad", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{running("m1", long), asked("m1", "headobject", float64(m)),
				ofMinIO("minio_s3_requests_4xx_errors_total", "m1", "headobject", float64(m)), ofMinIO("minio_s3_requests_errors_total", "m1", "headobject", float64(m))}
		}, good: 60},
		{name: "every request fails", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{running("m1", long), asked("m1", "getobject", float64(m)), broke("m1", "getobject", float64(m))}
		}, bad: 60},
		{name: "an outage's errors, all there at once", page: func(m int) []tsdb.Sample {
			out := []tsdb.Sample{running("m1", long)}
			if m >= 90 {
				out = append(out, asked("m1", "putobject", 70), broke("m1", "putobject", 50))
			}
			return out
		}, good: 20, bad: 50},
		{name: "the errors of before the window are not of it", page: func(m int) []tsdb.Sample {
			out := []tsdb.Sample{running("m1", long), asked("m1", "putobject", 100+float64(m))}
			if m >= 30 {
				out = append(out, broke("m1", "putobject", 50))
			}
			return out
		}, good: 60},
		{name: "read for the first time, after serving for weeks", page: func(m int) []tsdb.Sample {
			if m < 90 {
				return nil
			}
			return []tsdb.Sample{running("m1", long), asked("m1", "getobject", 1e6+float64(m-90)), broke("m1", "getobject", 4000)}
		}, good: 30},
		{name: "a new pod within the window", page: func(m int) []tsdb.Sample {
			if m < 90 {
				return []tsdb.Sample{running("m1", long), asked("m1", "getobject", 900+float64(m))}
			}
			return []tsdb.Sample{running("m2", end.Add(-31*time.Minute)), asked("m2", "getobject", 29+float64(m-90)), broke("m2", "getobject", 9)}
		}, good: 30 + 20 + 30, bad: 9},
		{name: "one that starts over in its pod", page: func(m int) []tsdb.Sample {
			if m < 90 {
				return []tsdb.Sample{running("m1", long), asked("m1", "getobject", 900+float64(m)), broke("m1", "getobject", 40)}
			}
			return []tsdb.Sample{running("m1", end.Add(-30*time.Minute)), asked("m1", "getobject", float64(m-90))}
		}, good: 59},
		{name: "nobody asked anything yet", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{running("m1", long)}
		}},
		{name: "others are not it", page: func(m int) []tsdb.Sample {
			v := 1000 * float64(m)
			return []tsdb.Sample{running("m1", long), asked("m1", "getobject", float64(m)),
				broke("o1", "getobject", v, "other", "Deployment/minio"), asked("o1", "getobject", v, "other", "Deployment/minio"),
				broke("o2", "getobject", v, "storage", "Deployment/minio-old"), asked("o2", "getobject", v, "storage", "Deployment/minio-old"),
				broke("o3", "getobject", v, "storage", "Deployment/my-minio"), asked("o3", "getobject", v, "storage", "Deployment/my-minio")}
		}, good: 60},
		{name: "a StatefulSet, with a dot that is a dot", service: "storage/minio.a", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{asked("m1", "getobject", float64(m), "storage", "StatefulSet/minio.a"), broke("m2", "getobject", float64(m), "storage", "StatefulSet/minio-a")}
		}, good: 60},
		{name: "in every cluster", page: twoClusters, good: 60, bad: 60},
		{name: "in one cluster", service: "production/storage/minio", page: twoClusters, good: 60},
		{name: "in the other", service: "test/storage/minio", page: twoClusters, bad: 60},
		{name: "another one is read, and it is not any more", page: func(m int) []tsdb.Sample {
			out := []tsdb.Sample{running("o1", long, "other", "Deployment/minio"), asked("o1", "getobject", float64(m), "other", "Deployment/minio")}
			if m < 59 {
				out = append(out, running("m1", long), asked("m1", "getobject", float64(m)))
			}
			return out
		}, err: ErrNoSamples},
		{name: "only Traefik is read", page: func(m int) []tsdb.Sample {
			return []tsdb.Sample{requests("t1", minio, "200", float64(m))}
		}, err: ErrNoSamples},
		{name: "it is not read any more", page: func(m int) []tsdb.Sample {
			if m > 59 {
				return nil
			}
			return []tsdb.Sample{running("m1", long), asked("m1", "getobject", float64(m))}
		}, err: ErrNoSamples},
	} {
		if x.service == "" {
			x.service = minio
		}
		got, err := MinIO(store(t, 120, x.page)).Counts(context.Background(), x.service, end, time.Hour)
		if !errors.Is(err, x.err) || (err != nil) != (x.err != nil) {
			t.Errorf("%s: %v", x.name, err)
			continue
		}
		near := func(got, want float64) bool { return math.Abs(got-want) <= 1+want*0.02 }
		if !near(got.Good, x.good) || !near(got.Bad, x.bad) || x.bad == 0 && got.Bad != 0 {
			t.Errorf("%s: %+v, want %v good and %v bad", x.name, got, x.good, x.bad)
		}
	}
}

func TestMinIOReadTooSeldom(t *testing.T) {
	db := store(t, 120, func(m int) []tsdb.Sample {
		if m%10 != 0 {
			return nil
		}
		return []tsdb.Sample{running("m1", end.Add(-1000*time.Hour)), asked("m1", "getobject", float64(m))}
	})
	_, err := MinIO(db).Counts(context.Background(), "storage/minio", end.Add(2*time.Minute), 5*time.Minute)
	if err == nil || errors.Is(err, ErrNoSamples) || !strings.HasPrefix(err.Error(), "the MinIO storage/minio's metrics were read only once in 5m") {
		t.Errorf("read every 10 minutes: %v", err)
	}
}

// A MinIO is measured since it is read, also while nobody asks anything.
func TestMinIOSince(t *testing.T) {
	src := MinIO(store(t, 600, func(m int) []tsdb.Sample {
		out := []tsdb.Sample{running("o1", end, "other", "Deployment/minio")}
		if m >= 480 {
			out = append(out, running("m1", end))
		}
		if m >= 540 {
			out = append(out, asked("m1", "getobject", 1))
		}
		return out
	}))
	want := end.Add(-2 * time.Hour)
	if since, err := src.Since(context.Background(), "storage/minio", end, 24*time.Hour); err != nil || since.Before(want) || since.Sub(want) > 6*time.Minute {
		t.Errorf("since %v, want %v: %v", since, want, err)
	}
	if since, err := src.Since(context.Background(), "storage/none", end, 24*time.Hour); err != nil || !since.IsZero() {
		t.Errorf("no data, since %v: %v", since, err)
	}
}

// What a MinIO writes itself, before anybody asked it anything and after
// its disk was full, as the collector stores it.
func TestWhatMinIOWrites(t *testing.T) {
	const quiet = `# HELP minio_node_process_starttime_seconds Start time for MinIO process per node, time in seconds since Unix epoc
# TYPE minio_node_process_starttime_seconds gauge
minio_node_process_starttime_seconds{server="127.0.0.1:9000"} 1.79863135534e+09
# HELP minio_s3_requests_incoming_total Total number of incoming S3 requests
# TYPE minio_s3_requests_incoming_total gauge
minio_s3_requests_incoming_total{server="127.0.0.1:9000"} 0
# HELP minio_s3_requests_rejected_auth_total Total number of S3 requests rejected for auth failure
# TYPE minio_s3_requests_rejected_auth_total counter
minio_s3_requests_rejected_auth_total{server="127.0.0.1:9000"} 0
`
	const full = quiet + `# HELP minio_s3_requests_4xx_errors_total Total number of S3 requests with (4xx) errors
# TYPE minio_s3_requests_4xx_errors_total counter
minio_s3_requests_4xx_errors_total{api="getobject",server="127.0.0.1:9000"} 1
# HELP minio_s3_requests_5xx_errors_total Total number of S3 requests with (5xx) errors
# TYPE minio_s3_requests_5xx_errors_total counter
minio_s3_requests_5xx_errors_total{api="putobject",server="127.0.0.1:9000"} 3
# HELP minio_s3_requests_errors_total Total number of S3 requests with (4xx and 5xx) errors
# TYPE minio_s3_requests_errors_total counter
minio_s3_requests_errors_total{api="getobject",server="127.0.0.1:9000"} 1
minio_s3_requests_errors_total{api="putobject",server="127.0.0.1:9000"} 3
# HELP minio_s3_requests_total Total number of S3 requests
# TYPE minio_s3_requests_total counter
minio_s3_requests_total{api="getobject",server="127.0.0.1:9000"} 1
minio_s3_requests_total{api="putbucket",server="127.0.0.1:9000"} 1
minio_s3_requests_total{api="putobject",server="127.0.0.1:9000"} 10
`
	target := settings.CollectTarget{Cluster: "production", Namespace: "storage", Target: "Deployment/minio", Port: "9000", Path: "/minio/v2/metrics/cluster"}
	page := func(text string) []tsdb.Sample {
		fams, _, err := promtext.Parse(strings.NewReader(text), 1000)
		if err != nil {
			t.Fatal(err)
		}
		return collect.Samples(fams, "production", target, "minio-0", "Deployment/minio")
	}
	src := MinIO(store(t, 120, func(m int) []tsdb.Sample {
		if m < 100 {
			return page(quiet)
		}
		return page(full)
	}))
	if n, err := src.Counts(context.Background(), "storage/minio", end, time.Hour); err != nil || n != (Count{Good: 9, Bad: 3}) {
		t.Errorf("%+v %v, want 9 good and 3 bad", n, err)
	}
	if n, err := src.Counts(context.Background(), "storage/minio", end.Add(-30*time.Minute), time.Hour); err != nil || n != (Count{}) {
		t.Errorf("before the first request: %+v %v", n, err)
	}
}

// An SLO of a MinIO, from the settings to what is said of it.
func TestAnSLOOfAMinIO(t *testing.T) {
	f := newMonitor(t, nil)
	f.db = store(t, 7*60, func(m int) []tsdb.Sample {
		return []tsdb.Sample{running("m1", end.Add(-1000*time.Hour)), asked("m1", "getobject", 100*float64(m)), broke("m1", "getobject", float64(m)),
			requests("t1", "storage/minio", "200", 10*float64(m))}
	})
	open := New(settings.NewKeeper(context.Background(), settings.Memory{}, nil), nil, f.db, f.alerts, nil).Open
	f.Open = open
	o := settings.SLO{Name: "Files", Service: "storage/minio", Target: 99.5, Window: 30, Source: settings.SLOMinIO}
	res, err := f.Try(context.Background(), o)
	if err != nil || res.Error != "" || res.SLI == nil || math.Abs(*res.SLI-0.99) > 0.0005 || res.Since == nil {
		t.Fatalf("%+v %v", res, err)
	}
	// Traefik's service of the same name is another one, and so is what is
	// kept of it.
	o.Source = settings.SLOPrometheus
	if res, err := f.Try(context.Background(), o); err != nil || res.SLI == nil || *res.SLI != 1 {
		t.Errorf("Traefik's of that name: %+v %v", res, err)
	}
	// One that is not read is not one without traffic, though another is.
	o.Source, o.Service = settings.SLOMinIO, "storage/files"
	if res, err := f.Try(context.Background(), o); err != nil || res.SLI != nil || res.Error != "the source has had no metric of the MinIO storage/files for 5m" {
		t.Errorf("one without a metric, next to others: %+v %v", res, err)
	}
	f.db = store(t, 60, func(int) []tsdb.Sample { return nil })
	f.Open = New(settings.NewKeeper(context.Background(), settings.Memory{}, nil), nil, f.db, f.alerts, nil).Open
	f.now = end.Add(time.Hour)
	if res, err := f.Try(context.Background(), o); err != nil || !strings.Contains(res.Error, "no metric of the MinIO storage/files for 5m") {
		t.Errorf("nothing is read: %+v %v", res, err)
	}
	f.db = nil
	if _, err := f.Try(context.Background(), o); err == nil || !strings.Contains(err.Error(), "keeps no metrics") || strings.Contains(err.Error(), "Prometheus") {
		t.Errorf("no metric store: %v", err)
	}
}
