package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/api"
	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// The demo's S3 service, which only its agents reach, and its keys, which
// are no secret.
const (
	demoS3        = "https://s3.example.org"
	demoAccessKey = "DEMOACCESSKEY"
	demoSecretKey = "demo-secret-key"
)

// putBucketSecret adds a Secret with the demo's S3 keys to a namespace.
func putBucketSecret(kube *fakekube.Server, ns, name string) {
	kube.PutAnnotatedSecret(ns, name, map[string]string{protocol.BucketLabel: "true"}, map[string]string{protocol.BucketEndpoints: demoS3},
		map[string]string{"accessKey": demoAccessKey, "secretKey": demoSecretKey})
}

// demoBuckets are the made-up S3 service's buckets: the one the databases
// are backed up to, and one of a shop's pictures.
type demoBuckets map[string]*s3test.Fake

func newDemoBuckets(ctx context.Context) demoBuckets {
	b := demoBuckets{}
	for _, name := range []string{"backups", "shop-media", "reports"} {
		f := s3test.Start()
		f.Bucket, f.Access, f.Secret = name, demoAccessKey, demoSecretKey
		b[name] = f
		context.AfterFunc(ctx, f.Close)
	}
	now := time.Now().UTC()
	b["backups"].Do(func(f *s3test.Fake) { f.Others = []string{"reports", "shop-media"} })
	b["reports"].Do(func(f *s3test.Fake) {
		for i := range 90 {
			at := now.AddDate(0, 0, -i)
			f.Objects[at.Format("2006/01/02")+"/sales.xlsx"] = s3test.Object{Data: []byte("made up"), Mod: at, Size: 380<<10 + int64(i*4099%90000)}
		}
	})
	b["backups"].Do(func(f *s3test.Fake) {
		// Two weeks of backups; the ones of legacy-invoices ended.
		for day := range 14 {
			at := time.Date(now.Year(), now.Month(), now.Day()-day, 0, 30, 0, 0, time.UTC)
			if at.After(now) {
				continue
			}
			key := "/" + at.Format("20060102T150405Z") + ".dump"
			f.Objects["databases/production/shop"+key] = s3test.Object{Data: []byte("PGDMP made up"), Mod: at.Add(3 * time.Minute), Size: 412<<20 - int64(day)*3<<20}
			if day >= 3 {
				f.Objects["databases/production/legacy-invoices"+key] = s3test.Object{Data: []byte("PGDMP made up"), Mod: at.Add(time.Minute), Size: 58<<20 - int64(day)<<18}
			}
		}
		// A rule that somebody made in the bucket's own console, and that
		// deletes the backups sooner than they are to be kept.
		f.Lifecycle = `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
			`<Rule><ID>old-dumps</ID><Filter><Prefix>databases/production/legacy-invoices/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>10</Days></Expiration></Rule>` +
			`</LifecycleConfiguration>`
	})
	b["shop-media"].Do(func(f *s3test.Fake) {
		f.Versioning = "Enabled"
		put := func(key string, size int64, age time.Duration, class string) {
			data := bytes.Repeat([]byte("Kartal Gozu demo\n"), int(min(size, 300<<10))/17+1)
			f.Objects[key] = s3test.Object{Data: data[:min(size, int64(len(data)))], Mod: now.Add(-age), Class: class, Size: size}
		}
		for i := range 640 {
			put(fmt.Sprintf("products/%04d/front.jpg", 1000+i), 180<<10+int64(i*7919%90000), time.Duration(i)*7*time.Hour, "")
		}
		for i := range 40 {
			put(fmt.Sprintf("invoices/2026/%02d/invoice-%05d.pdf", 1+i%12, 20260+i), 64<<10+int64(i*811), time.Duration(i)*31*time.Hour, "")
		}
		for i := range 25 {
			put(fmt.Sprintf("tmp/upload-%03d.part", i), int64(3+i%5)<<20, time.Duration(i)*26*time.Hour, "")
		}
		put("videos/spring-campaign.mp4", 1480<<20, 70*24*time.Hour, "")
		put("videos/how-to-return.mp4", 212<<20, 12*24*time.Hour, "")
		put("archive/2024-pictures.tar", 9<<30, 400*24*time.Hour, "GLACIER")
		put("robots.txt", 68, 200*24*time.Hour, "")
		put("Fiyat listesi (güncel).csv", 18<<10, 3*24*time.Hour, "")
		f.Lifecycle = `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
			`<Rule><ID>tmp</ID><Filter><Prefix>tmp/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>30</Days></Expiration>` +
			`<NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays></NoncurrentVersionExpiration></Rule>` +
			`<Rule><ID>archive-videos</ID><Filter><Prefix>videos/</Prefix></Filter><Status>Enabled</Status><Transition><Days>90</Days><StorageClass>GLACIER</StorageClass></Transition></Rule>` +
			`</LifecycleConfiguration>`
	})
	return b
}

// client asks the made-up service, whatever the address: only it is
// reached.
func (b demoBuckets) client() *http.Client { return &http.Client{Transport: b} }

func (b demoBuckets) RoundTrip(r *http.Request) (*http.Response, error) {
	name, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	f := b[name]
	if f == nil {
		f = b["backups"] // which says that there is no such bucket
	}
	to, err := url.Parse(f.URL)
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Host, r.URL.Scheme, r.URL.Host = r.URL.Host, to.Scheme, to.Host
	return http.DefaultTransport.RoundTrip(r)
}

// demoBucketModule switches the buckets on and adds one; the backups' is
// there by itself.
func demoBucketModule(ctx context.Context, keeper *settings.Keeper, m *buckets.Manager, kube *fakekube.Server) error {
	if err := keeper.SetModule(ctx, api.ModuleBuckets, true); err != nil {
		return err
	}
	putBucketSecret(kube, "team-04", "shop-media-keys")
	// The Secret that team-05's own MinIO is started with, which may be used
	// to look at its buckets.
	kube.PutAnnotatedSecret("team-05", "minio", map[string]string{protocol.BucketLabel: "true"}, map[string]string{protocol.BucketEndpoints: "http://minio.team-05.svc:9000"},
		map[string]string{"MINIO_ROOT_USER": demoAccessKey, "MINIO_ROOT_PASSWORD": demoSecretKey})
	_, err := m.Add(ctx, settings.Bucket{Cluster: "production", Name: "shop-media", Namespace: "team-04", Secret: "shop-media-keys",
		Endpoint: demoS3, Bucket: "shop-media", PathStyle: true}, "demo")
	return err
}
