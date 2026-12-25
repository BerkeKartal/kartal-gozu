package agent

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
)

func bucketAgent(t *testing.T) (*Executor, *fakekube.Server, *s3test.Fake) {
	t.Helper()
	f, k := NewFakeKube(t)
	s3 := s3test.New(t)
	s3.Secret = bucketKey
	f.PutAnnotatedSecret("shop", "files", bucketLabel, keysFor(s3.URL+"/, https://files.example.org"), map[string]string{"AWS_ACCESS_KEY_ID": s3.Access, "AWS_SECRET_ACCESS_KEY": bucketKey + "\n"})
	s3.Objects["reports/a.txt"] = s3test.Object{Data: []byte("hello"), Mod: time.Now()}
	return &Executor{Kube: k, AllowBuckets: true, AllowBucketFiles: true, AllowBucketRules: true}, f, s3
}

func askBucket(e *Executor, s3 *s3test.Fake, req protocol.BucketRequest, change ...func(*protocol.BucketRequest)) protocol.Result {
	req.BucketTarget = protocol.BucketTarget{Namespace: "shop", BucketPlace: protocol.BucketPlace{Endpoint: s3.URL, Bucket: s3.Bucket, PathStyle: true, Secret: "files"}}
	for _, c := range change {
		c(&req)
	}
	return e.Run(context.Background(), protocol.Command{Type: protocol.CommandBucket, Bucket: &req})
}

func TestBucketCommands(t *testing.T) {
	e, _, s3 := bucketAgent(t)
	ask := func(req protocol.BucketRequest, into any) {
		t.Helper()
		res := askBucket(e, s3, req)
		if !res.OK {
			t.Fatalf("%s: %s", req.Op, res.Error)
		}
		if strings.Contains(res.Output, bucketKey) {
			t.Errorf("%s: the answer has the secret key", req.Op)
		}
		if err := json.Unmarshal([]byte(res.Output), into); err != nil {
			t.Fatal(err)
		}
	}
	var l protocol.BucketListing
	ask(protocol.BucketRequest{Op: protocol.BucketList}, &l)
	if len(l.Dirs) != 1 || l.Dirs[0] != "reports/" || l.Files == nil {
		t.Errorf("%+v", l)
	}
	var u protocol.BucketUsage
	ask(protocol.BucketRequest{Op: protocol.BucketMeasure}, &u)
	if u.Files != 1 || u.Bytes != 5 {
		t.Errorf("%+v", u)
	}
	var f protocol.BucketFile
	ask(protocol.BucketRequest{Op: protocol.BucketStat, Name: "reports/a.txt"}, &f)
	var p protocol.BucketPart
	ask(protocol.BucketRequest{Op: protocol.BucketRead, Name: "reports/a.txt", Offset: 1, Length: 3, ETag: f.ETag}, &p)
	if f.Bytes != 5 || string(p.Data) != "ell" {
		t.Errorf("%+v, %q", f, p.Data)
	}
	var k protocol.BucketLink
	ask(protocol.BucketRequest{Op: protocol.BucketShare, Name: "reports/a.txt", Seconds: 600}, &k)
	if !strings.HasPrefix(k.URL, s3.URL+"/kartal/reports/a.txt?") || time.Until(k.Expires) > 10*time.Minute || time.Until(k.Expires) < 9*time.Minute {
		t.Errorf("%+v", k)
	}
	var r protocol.BucketRules
	ask(protocol.BucketRequest{Op: protocol.BucketRulesOp}, &r)
	ask(protocol.BucketRequest{Op: protocol.BucketAddRule, Version: r.Version, Rule: &protocol.BucketRule{Prefix: "reports/", Days: 30}}, &r)
	if len(r.Rules) != 1 || r.Rules[0].Days != 30 {
		t.Fatalf("%+v", r)
	}
	ask(protocol.BucketRequest{Op: protocol.BucketRemoveRule, Version: r.Version, Key: r.Rules[0].Key}, &r)
	if len(r.Rules) != 0 || r.Gone == nil || r.Gone.Prefix != "reports/" || s3.Lifecycle != "" {
		t.Errorf("%+v, %s", r, s3.Lifecycle)
	}
	// A link for people is at the address that people reach.
	res := askBucket(e, s3, protocol.BucketRequest{Op: protocol.BucketShare, Name: "reports/a.txt", Seconds: 600}, func(r *protocol.BucketRequest) { r.PublicEndpoint = "https://files.example.org" })
	if !res.OK || !strings.Contains(res.Output, `"url":"https://files.example.org/kartal/reports/a.txt?`) {
		t.Errorf("%+v", res)
	}
}

// The keys are used only where their Secret says, and only if it does: no
// request goes to an address that the server alone names.
func TestBucketSecret(t *testing.T) {
	e, f, s3 := bucketAgent(t)
	elsewhere := s3test.New(t)
	keys := map[string]string{"accessKey": s3.Access, "secretKey": bucketKey}
	f.PutSecret("shop", "plain", nil, keys)
	f.PutSecret("shop", "of-a-database", dbLabel, keys)
	f.PutSecret("shop", "for-nowhere", bucketLabel, keys)
	f.PutAnnotatedSecret("shop", "half", bucketLabel, keysFor(s3.URL), map[string]string{"accessKey": s3.Access, "password": bucketKey})
	f.PutAnnotatedSecret("shop", "twice", bucketLabel, keysFor(s3.URL), map[string]string{"accessKey": "a", "access-key": "b", "secretKey": bucketKey})
	f.PutAnnotatedSecret("shop", "bad-ca", bucketLabel, keysFor(s3.URL), map[string]string{"accessKey": s3.Access, "secretKey": bucketKey, "ca.crt": "no PEM"})
	for name, c := range map[string]struct {
		change func(*protocol.BucketRequest)
		want   string
	}{
		"another address":             {func(r *protocol.BucketRequest) { r.Endpoint = elsewhere.URL }, "does not say that its keys are for " + elsewhere.URL},
		"another address for links":   {func(r *protocol.BucketRequest) { r.PublicEndpoint = elsewhere.URL }, "does not say that its keys are for " + elsewhere.URL},
		"a Secret with no label":      {func(r *protocol.BucketRequest) { r.Secret = "plain" }, "not labelled kartal-gozu.io/bucket=true"},
		"a database's Secret":         {func(r *protocol.BucketRequest) { r.Secret = "of-a-database" }, "not labelled kartal-gozu.io/bucket=true"},
		"a Secret with no address":    {func(r *protocol.BucketRequest) { r.Secret = "for-nowhere" }, "annotate it with kartal-gozu.io/endpoints="},
		"a Secret with one key":       {func(r *protocol.BucketRequest) { r.Secret = "half" }, "needs the keys accessKey and secretKey"},
		"a Secret with two of a kind": {func(r *protocol.BucketRequest) { r.Secret = "twice" }, "has both access-key and accessKey"},
		"a CA that is none":           {func(r *protocol.BucketRequest) { r.Secret = "bad-ca" }, "the CA is not a PEM certificate"},
		"no such Secret":              {func(r *protocol.BucketRequest) { r.Secret = "nope" }, "does not exist"},
		"another namespace's":         {func(r *protocol.BucketRequest) { r.Namespace = "team" }, "does not exist"},
	} {
		res := askBucket(e, s3, protocol.BucketRequest{Op: protocol.BucketShare, Name: "reports/a.txt", Seconds: 600}, c.change)
		if res.OK || !strings.Contains(res.Error, c.want) {
			t.Errorf("%s: %+v", name, res)
		}
		if strings.Contains(res.Error, bucketKey) {
			t.Errorf("%s: the error has the secret key", name)
		}
	}
	if n := len(elsewhere.Requests()); n != 0 {
		t.Errorf("%d requests went to another address", n)
	}
	e.Namespaces = []string{"team"}
	if res := askBucket(e, s3, protocol.BucketRequest{Op: protocol.BucketList}); res.OK || !strings.Contains(res.Error, "outside this agent's scope") {
		t.Errorf("outside its namespaces: %+v", res)
	}
}

func TestBucketSwitches(t *testing.T) {
	e, _, s3 := bucketAgent(t)
	rule := protocol.BucketRequest{Op: protocol.BucketAddRule, Rule: &protocol.BucketRule{Prefix: "a/", Days: 1}}
	share := protocol.BucketRequest{Op: protocol.BucketShare, Name: "reports/a.txt", Seconds: 600}
	read := protocol.BucketRequest{Op: protocol.BucketRead, Name: "reports/a.txt", Length: 1, ETag: "x"}
	list := protocol.BucketRequest{Op: protocol.BucketList}
	caps := func() string { return strings.Join(e.Capabilities(), " ") }
	if caps() != "buckets bucketfiles bucketrules" {
		t.Error(caps())
	}
	e.AllowBucketFiles, e.AllowBucketRules = false, false
	for _, req := range []protocol.BucketRequest{share, read} {
		if res := askBucket(e, s3, req); res.OK || !strings.Contains(res.Error, "KARTAL_BUCKET_FILES") {
			t.Errorf("%s: %+v", req.Op, res)
		}
	}
	if res := askBucket(e, s3, rule); res.OK || !strings.Contains(res.Error, "KARTAL_BUCKET_RULES") {
		t.Errorf("%+v", res)
	}
	if res := askBucket(e, s3, list); !res.OK || caps() != "buckets" {
		t.Errorf("%+v, %s", res, caps())
	}
	e.AllowBuckets = false
	n := len(s3.Requests())
	if res := askBucket(e, s3, list); res.OK || !strings.Contains(res.Error, "KARTAL_BUCKETS") || caps() != "" || len(s3.Requests()) != n {
		t.Errorf("%+v, %s", res, caps())
	}
}

// What lets a file out, or changes a bucket, is worth a line in the log.
func TestBucketAltering(t *testing.T) {
	for op, want := range map[string]bool{protocol.BucketList: false, protocol.BucketMeasure: false, protocol.BucketStat: false, protocol.BucketRulesOp: false,
		protocol.BucketRead: true, protocol.BucketShare: true, protocol.BucketAddRule: true, protocol.BucketRemoveRule: true} {
		if got := altering(protocol.Command{Type: protocol.CommandBucket, Bucket: &protocol.BucketRequest{Op: op}}); got != want {
			t.Errorf("%s: %v", op, got)
		}
	}
}

// A service is asked for its buckets with the keys that a MinIO is started
// with, as with others, under the same rules.
func TestServiceBuckets(t *testing.T) {
	e, f, s3 := bucketAgent(t)
	elsewhere := s3test.New(t)
	s3.Others = []string{"media"}
	f.PutAnnotatedSecret("shop", "minio", bucketLabel, keysFor(s3.URL), map[string]string{"MINIO_ROOT_USER": s3.Access, "MINIO_ROOT_PASSWORD": bucketKey})
	f.PutSecret("shop", "plain", nil, map[string]string{"accessKey": s3.Access, "secretKey": bucketKey})
	service := func(secret, endpoint string) func(r *protocol.BucketRequest) {
		return func(r *protocol.BucketRequest) { r.Bucket, r.Secret, r.Endpoint = "", secret, endpoint }
	}
	names := protocol.BucketRequest{Op: protocol.BucketNamesOp}
	for _, secret := range []string{"minio", "files"} {
		if res := askBucket(e, s3, names, service(secret, s3.URL)); !res.OK || res.Output != `{"names":["kartal","media"]}` {
			t.Errorf("%s: %+v", secret, res)
		}
	}
	n := len(s3.Requests())
	for want, change := range map[string]func(*protocol.BucketRequest){
		"does not say that its keys are for " + elsewhere.URL: service("minio", elsewhere.URL),
		"not labelled kartal-gozu.io/bucket=true":             service("plain", s3.URL),
		"asked of a service, not of a bucket":                 func(*protocol.BucketRequest) {},
	} {
		if res := askBucket(e, s3, names, change); res.OK || !strings.Contains(res.Error, want) || strings.Contains(res.Error, bucketKey) {
			t.Errorf("want %q: %+v", want, res)
		}
	}
	e.AllowBuckets = false
	if res := askBucket(e, s3, names, service("minio", s3.URL)); res.OK || !strings.Contains(res.Error, "KARTAL_BUCKETS") {
		t.Errorf("switched off: %+v", res)
	}
	if len(elsewhere.Requests()) != 0 || len(s3.Requests()) != n {
		t.Error("keys were used where they may not be")
	}
}

// What says why a service cannot be asked says it once, and what to do.
func TestAServiceThatIsNotTrusted(t *testing.T) {
	e, f, _ := bucketAgent(t)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	keys := map[string]string{"accessKey": "a", "secretKey": bucketKey}
	f.PutAnnotatedSecret("shop", "tls", bucketLabel, keysFor(srv.URL), keys)
	host := strings.TrimPrefix(srv.URL, "https://")
	for _, req := range []protocol.BucketRequest{{Op: protocol.BucketNamesOp}, {Op: protocol.BucketList}, {Op: protocol.BucketStat, Name: "a.txt"}} {
		res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandBucket, Bucket: &protocol.BucketRequest{Op: req.Op, Name: req.Name,
			BucketTarget: protocol.BucketTarget{Namespace: "shop", BucketPlace: protocol.BucketPlace{Endpoint: srv.URL, PathStyle: true, Secret: "tls",
				Bucket: map[bool]string{false: "kartal"}[req.Op == protocol.BucketNamesOp]}}}})
		if res.OK || !strings.HasSuffix(res.Error, ": put the CA that signed it into the key ca.crt of Secret shop/tls") ||
			strings.Count(res.Error, host) != 1 || strings.Contains(res.Error, " :") {
			t.Errorf("%s: %+v", req.Op, res)
		}
	}
	// With the CA it is asked, and what is wrong then is no matter of it.
	keys["ca.crt"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	f.PutAnnotatedSecret("shop", "tls", bucketLabel, keysFor(srv.URL), keys)
	res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandBucket, Bucket: &protocol.BucketRequest{Op: protocol.BucketNamesOp,
		BucketTarget: protocol.BucketTarget{Namespace: "shop", BucketPlace: protocol.BucketPlace{Endpoint: srv.URL, PathStyle: true, Secret: "tls"}}}})
	if res.OK || strings.Contains(res.Error, "ca.crt") || !strings.Contains(res.Error, "404") {
		t.Errorf("with the CA: %+v", res)
	}
}

// A MinIO's own count stands in for a listing that takes too long.
func TestBucketMeasureOwn(t *testing.T) {
	e, _, s3 := bucketAgent(t)
	s3.MinIO, s3.Page = true, 1
	s3.Objects["reports/b.txt"] = s3test.Object{Data: []byte("more"), Mod: time.Now()}
	s3.Objects["reports/c.txt"] = s3test.Object{Data: []byte("!"), Mod: time.Now()}
	var slow atomic.Bool
	s3.Slow = func(q url.Values) time.Duration {
		if slow.Load() && q.Get("delimiter") == "" {
			return time.Minute
		}
		return 0
	}
	b, err := e.openBucket(context.Background(), protocol.BucketTarget{Namespace: "shop",
		BucketPlace: protocol.BucketPlace{Endpoint: s3.URL, Bucket: s3.Bucket, PathStyle: true, Secret: "files"}})
	if err != nil {
		t.Fatal(err)
	}
	quick := measureTimes{own: 5 * time.Second, enough: 0, known: 200 * time.Millisecond, unknown: 200 * time.Millisecond}
	u, err := measure(context.Background(), b, "", quick)
	if err != nil || u.Files != 1 || u.By != "" || u.Next == "" || u.Own == nil || u.Own.Files != 3 || u.Own.Bytes != 10 || u.Own.By != "MinIO" {
		t.Fatalf("a listing under way: %+v %v", u, err)
	}
	// It is asked for once, not with every round.
	if u, err = measure(context.Background(), b, u.Next, quick); err != nil || u.Files != 1 || u.Next == "" || u.Own != nil {
		t.Errorf("%+v %v", u, err)
	}
	// A listing that is done is all there is to say.
	s3.Do(func(f *s3test.Fake) { f.Page = 1000 })
	if u, err = measure(context.Background(), b, "", quick); err != nil || u.Files != 3 || u.By != "" || u.Own != nil {
		t.Errorf("%+v %v", u, err)
	}
	slow.Store(true)
	if u, err = measure(context.Background(), b, "", quick); err != nil || u.Files != 3 || u.Bytes != 10 || u.By != "MinIO" || u.Next != "" || u.Own != nil ||
		len(u.Dirs) != 1 || u.Dirs[0].Name != "reports/" {
		t.Errorf("a slow listing: %+v %v", u, err)
	}
	// Without a count of its own, why there is none is said in words.
	s3.Do(func(f *s3test.Fake) { f.MinIO = false })
	_, err = measure(context.Background(), b, "", quick)
	if err == nil {
		t.Fatal("counted")
	}
	req := protocol.BucketRequest{BucketTarget: protocol.BucketTarget{BucketPlace: protocol.BucketPlace{Endpoint: s3.URL}}}
	if text := bucketTrouble(req, err).Error(); !strings.Contains(text, "did not answer in time") || strings.Contains(text, "context") || !strings.Contains(text, s3.URL) {
		t.Error(text)
	}
	// Keys that may not list are a trouble to see, whatever it counted.
	slow.Store(false)
	s3.Do(func(f *s3test.Fake) {
		f.MinIO, f.Verify = true, func(r *http.Request) bool { return r.URL.Query().Get("list-type") == "" }
	})
	if u, err := measure(context.Background(), b, "", quick); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("%+v %v", u, err)
	}
}
