package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/collect"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
)

// runs is a cluster with two databases of one name, and a MinIO.
func runs(capabilities ...string) *protocol.Snapshot {
	snap := &protocol.Snapshot{Capabilities: capabilities, EndpointsKnown: true}
	add := func(ns, name, image string, port int32) {
		snap.Pods = append(snap.Pods, protocol.Pod{Namespace: ns, Name: name + "-0", Owner: "StatefulSet/" + name, Images: []string{image}, Phase: "Running", Ready: 1, Total: 1})
		snap.Services = append(snap.Services, protocol.Service{Namespace: ns, Name: name, Type: "ClusterIP",
			Ports: []protocol.ServicePort{{Port: port, EndpointPort: port, Protocol: "TCP"}}, Endpoints: []protocol.Endpoint{{Pod: name + "-0", Ready: true}}})
	}
	add("shop", "postgres", "postgres:16", 5432)
	add("test", "postgres", "postgres:18-alpine", 5432)
	add("shop", "minio", "minio/minio:1", 9000)
	return snap
}

func TestFoundDatabases(t *testing.T) {
	// The agent looks at no databases: what runs is seen all the same.
	e := newDatabaseServer(t, true)
	e.st.PutSnapshot("demo", runs(), time.Now())
	e.st.PutSnapshot("other", runs(), time.Now())
	db, err := tsdb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e.s.cfg.Collect = collect.New(e.keeper, db, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now()
	pod, at := "teller", now.Add(-10*time.Second)
	tell := func(metric, cluster, database, place string, v float64) {
		t.Helper()
		// "namespace" and "pod" are those of the pod that tells of it.
		m := map[string]string{"cluster": cluster, "namespace": "backups", "pod": pod, "database": database}
		if place != "" {
			m["place"] = place
		}
		if err := db.Append(at, []tsdb.Sample{{Labels: tsdb.FromMap(metric, m), Type: "gauge", Value: v}}); err != nil {
			t.Fatal(err)
		}
	}
	night := now.Add(-5 * time.Hour).Truncate(time.Second).UTC()
	// What the pod before this one said, hours ago, of the night before.
	pod, at = "teller-before", now.Add(-20*time.Hour)
	tell(metricBackupAt, "demo", "shop/postgres", "site-a", float64(night.Add(-24*time.Hour).Unix()))
	tell(metricBackupBytes, "demo", "shop/postgres", "site-a", 9999)
	// Metrics may be read once an hour.
	pod, at = "teller", now.Add(-50*time.Minute)
	tell(metricBackupAt, "demo", "shop/postgres", "site-b", float64(night.Add(-48*time.Hour).Unix()))
	tell(metricBackupAt, "demo", "shop/postgres", "site-a", float64(night.Unix()))
	tell(metricBackupBytes, "demo", "shop/postgres", "site-a", 4096)
	tell(metricBackupAt, "demo", "test/postgres", "", 0)
	tell(metricBackupAt, "other", "test/postgres", "site-o", float64(night.Unix()))
	tell(metricBackupAt, "demo", "shop/gone", "", float64(night.Unix()))
	tell(metricBackupAt, "demo", "nonsense", "", math.Inf(1))
	// Milliseconds, and a clock that is far ahead: neither is a time of a
	// backup, nor may it spoil the page.
	tell(metricBackupAt, "demo", "shop/postgres", "millis", float64(night.UnixMilli()))
	tell(metricBackupAt, "demo", "shop/postgres", "ahead", float64(now.Add(48*time.Hour).Unix()))

	list := func(tok string) (v databasesView) {
		t.Helper()
		e.call("GET", "/api/v1/databases", tok, "", 200, &v)
		return v
	}
	v := list(adminTok)
	if len(v.Found) != 4 || v.Clusters[0].Capable {
		t.Fatalf("found %+v", v.Found)
	}
	shop, test := v.Found[0], v.Found[1]
	if shop.Cluster != "demo" || shop.Namespace != "shop" || shop.Service != "postgres" || shop.Port != 5432 || shop.Added != nil {
		t.Errorf("%+v", shop)
	}
	older := night.Add(-48 * time.Hour)
	if want := []outerBackup{{Place: "site-a", At: &night, Bytes: 4096}, {Place: "site-b", At: &older, Late: true}}; !reflect.DeepEqual(shop.Backups, want) {
		t.Errorf("shop's backups %+v", shop.Backups)
	}
	if want := []outerBackup{{Late: true}}; test.Namespace != "test" || !reflect.DeepEqual(test.Backups, want) {
		t.Errorf("one never backed up: %+v", test)
	}
	if v.Found[2].Cluster != "other" || v.Found[2].Backups != nil || len(v.Found[3].Backups) != 1 || v.Found[3].Backups[0].Place != "site-o" {
		t.Errorf("another cluster's has the backups of this one: %+v", v.Found[2:])
	}

	// One that is added is told as such, and only that one.
	added, err := e.s.cfg.Databases.Add(context.Background(), settings.Database{Cluster: "demo", Name: "orders", Namespace: "test", Service: "postgres", Port: 5432,
		Database: "orders", User: "kartal", Secret: "db", PasswordKey: "password", TLS: "prefer"}, "me")
	if err != nil {
		t.Fatal(err)
	}
	if v = list(adminTok); v.Found[0].Added != nil || !slices.Equal(v.Found[1].Added, []string{added.Name}) || v.Found[3].Added != nil {
		t.Errorf("added: %v %v %v", v.Found[0].Added, v.Found[1].Added, v.Found[3].Added)
	}
	// Each admin sees what runs in their clusters, and nobody else does.
	if v = list(otherTok); len(v.Found) != 2 || v.Found[0].Cluster != "other" {
		t.Errorf("the other cluster's admin sees %+v", v.Found)
	}
	for _, tok := range []string{viewerTok, operatorTok} {
		e.call("GET", "/api/v1/databases", tok, "", 403, nil)
	}
	if v = list(teamAdmTok); len(v.Found) != 0 {
		t.Errorf("a team's admin sees %+v", v.Found)
	}
}

func TestFoundStores(t *testing.T) {
	e := newBucketServer(t, true)
	e.st.PutSnapshot("demo", runs(append(slices.Clone(allBuckets), allDB...)...), time.Now())
	var v bucketsView
	e.call("GET", "/api/v1/buckets", adminTok, "", 200, &v)
	if len(v.Found) != 1 || v.Found[0].Endpoint != "http://minio.shop.svc:9000" || v.Found[0].Buckets != 0 {
		t.Fatalf("found %+v", v.Found)
	}
	const c = "/api/v1/clusters/demo/buckets"
	const ask = `{"namespace":" shop ","secret":"minio","endpoint":"http://minio.shop.svc:9000/"}`
	var asked protocol.BucketRequest
	answer := func(cmd protocol.Command) (any, error) {
		if cmd.Bucket != nil && cmd.Bucket.Op == protocol.BucketNamesOp {
			asked = *cmd.Bucket
			return protocol.BucketNames{Names: []string{"backups-old", "files", "media"}, Others: 2}, cmd.Bucket.Check()
		}
		return bucketAnswers(cmd)
	}
	e.answer(answer)
	var got serviceBuckets
	e.call("POST", c+"/find", adminTok, ask, 200, &got)
	if want := (serviceBuckets{Buckets: []serviceBucket{{Bucket: "backups-old", Name: "shop-backups-old"}, {Bucket: "files", Name: "files"}, {Bucket: "media", Name: "media"}}, Others: 2}); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if asked.Namespace != "shop" || asked.Secret != "minio" || asked.Endpoint != "http://minio.shop.svc:9000" || asked.Bucket != "" {
		t.Errorf("asked %+v", asked)
	}
	// One of whose directories alone is looked at can still be added whole.
	e.call("POST", c, adminTok, `{"name":"media-tmp","namespace":"shop","secret":"minio","endpoint":"http://minio.shop.svc:9000","bucket":"media","prefix":"tmp","pathStyle":true}`, 201, nil)
	// Each can be added by the name that was given.
	for _, b := range got.Buckets[:2] {
		e.call("POST", c, adminTok, `{"name":"`+b.Name+`","namespace":"shop","secret":"minio","endpoint":"http://minio.shop.svc:9000","bucket":"`+b.Bucket+`","pathStyle":true}`, 201, nil)
	}
	got = serviceBuckets{}
	e.call("POST", c+"/find", adminTok, strings.Replace(ask, "minio.shop.svc:9000/", "MINIO.shop.svc:9000", 1), 200, &got)
	if got.Buckets[0].Added != "shop-backups-old" || got.Buckets[1].Added != "files" || got.Buckets[2].Added != "" {
		t.Errorf("after they were added: %+v", got)
	}
	// The same service by another of its names.
	got = serviceBuckets{}
	e.call("POST", c+"/find", adminTok, strings.Replace(ask, "minio.shop.svc:9000/", "minio.shop.svc.cluster.local:9000", 1), 200, &got)
	if got.Buckets[0].Added != "shop-backups-old" || got.Buckets[1].Added != "files" || got.Buckets[2].Added != "" {
		t.Errorf("asked by another name, after they were added: %+v", got)
	}
	v = bucketsView{}
	e.call("GET", "/api/v1/buckets", adminTok, "", 200, &v)
	if v.Found[0].Buckets != 3 {
		t.Errorf("%d of its buckets are here, want 3", v.Found[0].Buckets)
	}
	// An agent from before this was there.
	e.answer(func(protocol.Command) (any, error) {
		return nil, errors.New(`"" is not a bucket's name: 3 to 63 lower-case letters, digits, dots and dashes`)
	})
	if rec := do(e.s, "POST", c+"/find", adminTok, ask); rec.Code != 502 || !strings.Contains(rec.Body.String(), "older version") {
		t.Errorf("an old agent: %d %s", rec.Code, rec.Body)
	}
	e.answer(answer)
	// Another service's bucket of a name that is taken.
	got = serviceBuckets{}
	e.call("POST", c+"/find", adminTok, `{"namespace":"docs","secret":"minio","endpoint":"http://minio.docs.svc:9000"}`, 200, &got)
	if got.Buckets[1].Name != "docs-files" || got.Buckets[1].Added != "" {
		t.Errorf("%+v", got.Buckets[1])
	}

	for tok, code := range map[string]int{viewerTok: 403, operatorTok: 403, teamAdmTok: 403, otherTok: 403} {
		e.call("POST", c+"/find", tok, ask, code, nil)
	}
	e.call("POST", c+"/find", adminTok, `{"namespace":"shop","secret":"minio","endpoint":"minio:9000"}`, 400, nil)
	e.call("POST", c+"/find", adminTok, `{"namespace":"shop","endpoint":"http://minio.shop.svc:9000"}`, 400, nil)
	e.st.PutSnapshot("demo", runs(protocol.CapabilityDatabases), time.Now())
	e.call("POST", c+"/find", adminTok, ask, 409, nil)
	e.call("PUT", "/api/v1/modules/buckets", adminTok, `{"on":false}`, 200, nil)
	if rec := do(e.s, "POST", c+"/find", adminTok, ask); rec.Code < 400 {
		t.Errorf("the module is off: %d", rec.Code)
	}
}

func TestFreeName(t *testing.T) {
	long := strings.Repeat("a", 60)
	for _, c := range []struct {
		bucket string
		taken  []string
		want   string
	}{
		{"media", nil, "media"},
		{"a.b", nil, "a-b"},
		{"media", []string{"media"}, "shop-media"},
		{"media", []string{"media", "shop-media"}, "media-2"},
		{"media", []string{"media", "shop-media", "media-2"}, "media-3"},
		{long, nil, long[:37]},
		{long, []string{long[:37]}, long[:35] + "-2"},
		{"backups-x", nil, "shop-backups-x"},
		{"backups-x", []string{"shop-backups-x"}, "bucket-backups-x-2"},
		{"backups", nil, "backups"},
	} {
		taken := map[string]bool{}
		for _, x := range c.taken {
			taken[x] = true
		}
		got := freeName("shop", c.bucket, taken)
		if got != c.want {
			t.Errorf("%s with %v taken: %s, want %s", c.bucket, c.taken, got, c.want)
		}
		if protocol.CheckDatabaseName(got) != nil {
			t.Errorf("%s cannot be a name", got)
		}
	}
}
