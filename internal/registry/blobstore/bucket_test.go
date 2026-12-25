package blobstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
)

func testBucket(t *testing.T, f *s3test.Fake, prefix string) *Bucket {
	t.Helper()
	b, err := NewBucket(S3Config{Endpoint: f.URL, Bucket: f.Bucket, Prefix: prefix, AccessKey: f.Access, SecretKey: f.Secret, PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example of Amazon S3's documentation of signing with a query
// ("Authenticating Requests: Using Query Parameters").
func TestPresignV4AsAmazonsExample(t *testing.T) {
	u, _ := url.Parse("https://examplebucket.s3.amazonaws.com/test.txt")
	got := presignV4(*u, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", 86400, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	if want := "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"; !strings.HasSuffix(got, want) {
		t.Errorf("%s", got)
	}
}

// Names that S3 takes and that XML, a URL or a header has trouble with.
var oddNames = []string{"a b+c%20.txt", "çağrı/ü ş.txt", "x/../y.txt", "x//z", "/lead", "q?a=1&b=2#f.txt", "new\nline", "ctl\x01.bin", `quo"te\.txt`, "<tag>&amp;.txt", "tab\t", "."}

func TestBucketNames(t *testing.T) {
	f := newFakeS3(t)
	b := testBucket(t, f, "team")
	f.Do(func(f *s3test.Fake) {
		f.Objects["other/secret"] = s3test.Object{Data: []byte("not below the prefix"), Mod: time.Now()}
		f.Objects["team/"] = s3test.Object{Mod: time.Now()}
		f.Objects["team/dir/"] = s3test.Object{Mod: time.Now()}
		for _, n := range oddNames {
			f.Objects["team/"+n] = s3test.Object{Data: []byte("of " + n), Mod: time.Now()}
		}
	})
	ctx := context.Background()
	u, err := b.Measure(ctx, "", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if u.Files != int64(len(oddNames))+1 || u.Next != "" {
		t.Errorf("counted %d files", u.Files)
	}
	seen := map[string]bool{}
	for _, x := range u.Largest {
		seen[x.Name] = true
	}
	for _, n := range oddNames {
		if !seen[n] {
			t.Errorf("%q was not listed", n)
		}
		file, err := b.Stat(ctx, n)
		if err != nil || file.Bytes != int64(len("of "+n)) || file.ETag == "" {
			t.Errorf("%q: %+v %v", n, file, err)
			continue
		}
		data, err := b.Read(ctx, n, 0, 1000, file.ETag)
		if err != nil || string(data) != "of "+n {
			t.Errorf("%q: read %q %v", n, data, err)
		}
		link, err := b.Link(n, "", 600)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(link.URL, f.Secret) || strings.Contains(link.URL, url.QueryEscape(f.Secret)) {
			t.Error("the link has the secret key")
		}
		resp, err := http.Get(link.URL)
		if err != nil {
			t.Errorf("%q: %v", n, err)
			continue
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(got) != "of "+n || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%q: the link gave %d %q %v", n, resp.StatusCode, got, resp.Header)
		}
	}
	top, err := b.List(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%q", top.Dirs) != `["/" "dir/" "x/" "çağrı/"]` {
		t.Errorf("directories %q", top.Dirs)
	}
	if l, err := b.List(ctx, "dir/", ""); err != nil || len(l.Files)+len(l.Dirs) != 0 {
		t.Errorf("an empty directory: %+v %v", l, err)
	}
	if _, err := b.Stat(ctx, "../other/secret"); err == nil {
		t.Error("a file outside the prefix was found")
	}
}

func TestBucketPages(t *testing.T) {
	f := newFakeS3(t)
	f.Page = 3
	b := testBucket(t, f, "")
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	f.Do(func(f *s3test.Fake) {
		for i := range 10 {
			f.Objects[fmt.Sprintf("logs/%02d.log", i)] = s3test.Object{Data: make([]byte, i), Mod: now.Add(time.Duration(i) * time.Hour)}
			f.Objects[fmt.Sprintf("d%02d/x", i)] = s3test.Object{Data: make([]byte, 100+i), Mod: now, Class: "GLACIER"}
		}
		f.Objects["root.txt"] = s3test.Object{Data: []byte("abc"), Mod: now}
	})
	ctx := context.Background()
	var dirs, files, pages int
	next := ""
	for {
		l, err := b.List(ctx, "", next)
		if err != nil {
			t.Fatal(err)
		}
		pages, dirs, files = pages+1, dirs+len(l.Dirs), files+len(l.Files)
		if next = l.Next; next == "" {
			break
		}
	}
	if pages != 4 || dirs != 11 || files != 1 {
		t.Errorf("%d pages, %d directories, %d files", pages, dirs, files)
	}
	// Measured in bits, it comes to the same as in one go.
	whole, err := b.Measure(ctx, "", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var sum protocol.BucketUsage
	bits := 0
	for {
		u, err := b.Measure(ctx, sum.Next, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		sum.Add(*u)
		if bits++; sum.Next == "" {
			break
		}
	}
	sum.Trim(protocol.MaxUsageDirs)
	if bits != 7 || sum.Files != 21 || sum.Bytes != 1093 || whole.Files != 21 || whole.Bytes != 1093 || len(sum.Dirs) != 12 || len(whole.Dirs) != 12 {
		t.Errorf("%d bits: %+v\nwhole %+v", bits, sum, whole)
	}
	if sum.Dirs[0].Name != "d09/" || sum.Largest[0].Name != "d09/x" || sum.Largest[0].Class != "GLACIER" || len(sum.Largest) != 20 || sum.Newest.Name != "logs/09.log" {
		t.Errorf("%+v", sum)
	}
	sum.Trim(5)
	if len(sum.Dirs) != 5 || sum.MoreDirs != 7 {
		t.Errorf("%d directories and %d more", len(sum.Dirs), sum.MoreDirs)
	}
}

func TestBucketRead(t *testing.T) {
	f := newFakeS3(t)
	b := testBucket(t, f, "")
	put := func(s string) {
		f.Do(func(f *s3test.Fake) { f.Objects["f"] = s3test.Object{Data: []byte(s), Mod: time.Now()} })
	}
	put("0123456789")
	ctx := context.Background()
	file, err := b.Stat(ctx, "f")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		off, n int64
		want   string
	}{{0, 4, "0123"}, {4, 4, "4567"}, {8, 4, "89"}} {
		if got, err := b.Read(ctx, "f", c.off, c.n, file.ETag); err != nil || string(got) != c.want {
			t.Errorf("%d+%d: %q %v", c.off, c.n, got, err)
		}
	}
	put("abcdefghij")
	if _, err := b.Read(ctx, "f", 4, 4, file.ETag); !errors.Is(err, ErrChanged) {
		t.Errorf("a file changed meanwhile: %v", err)
	}
	if _, err := b.Stat(ctx, "nope"); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("a missing file: %v", err)
	}
	f.Do(func(f *s3test.Fake) { f.Hidden = map[string]bool{"f": true} })
	if _, err := b.Stat(ctx, "f"); err == nil || !strings.Contains(err.Error(), "may not read") {
		t.Errorf("a file that is not for the keys: %v", err)
	}
	if _, err := b.Read(ctx, "f", 0, 4, file.ETag); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Errorf("reading one: %v", err)
	}
}

// A service that sends its clients elsewhere is not followed: the request
// would go to an address that nobody said the keys are for.
func TestBucketIsNotSentOn(t *testing.T) {
	asked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	b, err := NewBucket(S3Config{Endpoint: srv.URL, Bucket: "kartal", AccessKey: "a", SecretKey: "b", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.List(context.Background(), "", ""); err == nil || asked {
		t.Errorf("followed: %v, %v", asked, err)
	}
}

// A certificate that is not trusted is not tried again: it would be the
// same one.
func TestAnUntrustedCertificateIsTriedOnce(t *testing.T) {
	var tries atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			tries.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	_, err := BucketNames(context.Background(), S3Config{Endpoint: srv.URL, AccessKey: "a", SecretKey: "b", PathStyle: true})
	want := "S3 GET: " + strings.TrimPrefix(srv.URL, "https://") + ": tls: failed to verify certificate"
	if err == nil || !strings.HasPrefix(err.Error(), want) || tries.Load() != 1 {
		t.Errorf("%d tries: %v", tries.Load(), err)
	}
}

func TestBucketGivesUp(t *testing.T) {
	f := newFakeS3(t)
	f.Fail = 100
	b := testBucket(t, f, "")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := b.List(ctx, "", ""); err == nil || !strings.Contains(err.Error(), "InternalError") || time.Since(start) > 2*time.Second {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}

// ---------------------------------------------------------------- rules

const oldRules = `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule><ID>archive</ID><Filter><And><Prefix>team/video/</Prefix><Tag><Key>kind</Key><Value>raw &amp; big</Value></Tag><ObjectSizeGreaterThan>1024</ObjectSizeGreaterThan></And></Filter>
    <Status>Enabled</Status><Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition><Expiration><Days>365</Days></Expiration></Rule>
  <Rule><Prefix>elsewhere/</Prefix><Status>Disabled</Status><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays><NewerNoncurrentVersions>1</NewerNoncurrentVersions></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
</LifecycleConfiguration>`

func TestBucketRules(t *testing.T) {
	f := newFakeS3(t)
	b := testBucket(t, f, "team")
	ctx := context.Background()
	none, err := b.Rules(ctx)
	if err != nil || len(none.Rules) != 0 || none.Versioned == nil || *none.Versioned {
		t.Fatalf("a bucket with none: %+v %v", none, err)
	}
	f.Do(func(f *s3test.Fake) { f.NoContent = true })
	if r, err := b.Rules(ctx); err != nil || len(r.Rules) != 0 || r.Version != none.Version {
		t.Errorf("a service that says it with 204: %+v %v", r, err)
	}
	f.Do(func(f *s3test.Fake) {
		f.Lifecycle, f.Transition, f.Versioning = oldRules, "varies_by_storage_class", "Enabled"
	})
	if err := b.AddRule(ctx, protocol.BucketRule{Prefix: "team/tmp/", Days: 3}, none.Version); !errors.Is(err, ErrRulesChanged) {
		t.Errorf("rules that came since: %v", err)
	}
	r, err := b.Rules(ctx)
	if err != nil || len(r.Rules) != 2 || !*r.Versioned {
		t.Fatalf("%+v %v", r, err)
	}
	a, e := r.Rules[0], r.Rules[1]
	if a.ID != "archive" || !a.Enabled || a.Prefix != "team/video/" || a.Days != 365 || strings.Join(a.Only, "; ") != "tag kind=raw & big; larger than 1024 bytes" ||
		strings.Join(a.Also, "; ") != "moves files to GLACIER after 30 days" {
		t.Errorf("%+v", a)
	}
	if e.ID != "" || e.Enabled || e.Prefix != "elsewhere/" || e.Days != 0 || e.OldDays != 7 || strings.Join(e.Also, "; ") != "keeps the last 1 old version; drops unfinished uploads after 1 day" {
		t.Errorf("%+v", e)
	}

	add := func(rule protocol.BucketRule) error { return b.AddRule(ctx, rule, r.Version) }
	if err := add(protocol.BucketRule{Prefix: "elsewhere/x/", Days: 3}); err == nil || !strings.Contains(err.Error(), "outside team/") {
		t.Errorf("a rule outside the directory: %v", err)
	}
	if err := add(protocol.BucketRule{Everything: true, Days: 3}); err == nil {
		t.Error("a rule for the whole bucket, from a page of a directory")
	}
	if err := add(protocol.BucketRule{Prefix: `team/a&b <"x">/`, Days: 3, OldDays: 5}); err != nil {
		t.Fatal(err)
	}
	// What was there is there, to the letter.
	body, _, _ := strings.Cut(strings.SplitN(oldRules, ">", 2)[1], "</LifecycleConfiguration>")
	f.Do(func(f *s3test.Fake) {
		for _, rule := range strings.SplitAfter(body, "</Rule>") {
			if rule = strings.TrimSpace(rule); !strings.Contains(f.Lifecycle, rule) {
				t.Errorf("lost: %s\nin %s", rule, f.Lifecycle)
			}
		}
		if f.Transition != "varies_by_storage_class" {
			t.Errorf("the setting of the whole is %q", f.Transition)
		}
	})
	was := r.Version
	if r, err = b.Rules(ctx); err != nil || len(r.Rules) != 3 || r.Version == was {
		t.Fatalf("%+v %v", r, err)
	}
	n := r.Rules[2]
	if n.Prefix != `team/a&b <"x">/` || n.Days != 3 || n.OldDays != 5 || !n.Enabled || !strings.HasPrefix(n.ID, "kartal-") || len(n.Also)+len(n.Only) != 0 {
		t.Errorf("%+v", n)
	}
	if _, err := b.RemoveRule(ctx, n.Key, was); !errors.Is(err, ErrRulesChanged) {
		t.Errorf("removing by what was seen before: %v", err)
	}
	if _, err := b.RemoveRule(ctx, e.Key, r.Version); err == nil || !strings.Contains(err.Error(), "outside team/") {
		t.Errorf("removing one of another directory: %v", err)
	}
	if gone, err := b.RemoveRule(ctx, n.Key, r.Version); err != nil || gone.Days != 3 {
		t.Errorf("%+v %v", gone, err)
	}
	if r, err = b.Rules(ctx); err != nil || len(r.Rules) != 2 || r.Rules[0].Key != a.Key || r.Rules[1].Key != e.Key {
		t.Errorf("the others: %+v %v", r, err)
	}

	// The last one gone, the bucket has no rules.
	f.Do(func(f *s3test.Fake) {
		f.Lifecycle = `<LifecycleConfiguration><Rule><ID>x</ID><Filter/><Status>Enabled</Status><Expiration><Days>9</Days></Expiration></Rule></LifecycleConfiguration>`
	})
	root := testBucket(t, f, "")
	if r, err = root.Rules(ctx); err != nil || len(r.Rules) != 1 || r.Rules[0].Prefix != "" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := root.RemoveRule(ctx, r.Rules[0].Key, r.Version); err != nil || f.Lifecycle != "" {
		t.Errorf("%v, left %s", err, f.Lifecycle)
	}

	// A rule that would not be the same in another document is left alone.
	f.Do(func(f *s3test.Fake) {
		f.Lifecycle = `<s:LifecycleConfiguration xmlns:s="http://s3.amazonaws.com/doc/2006-03-01/"><s:Rule><s:ID>x</s:ID><s:Status>Enabled</s:Status></s:Rule></s:LifecycleConfiguration>`
	})
	before := f.Lifecycle
	if r, err = root.Rules(ctx); err != nil || len(r.Rules) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if err := root.AddRule(ctx, protocol.BucketRule{Prefix: "a/", Days: 1}, r.Version); err == nil || f.Lifecycle != before {
		t.Errorf("%v, now %s", err, f.Lifecycle)
	}
}

// Not every S3 service has rules; one that has none is asked once.
func TestBucketWithoutRules(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusNotImplemented)
		fmt.Fprint(w, "<Error><Code>NotImplemented</Code><Message>A header you provided implies functionality that is not implemented</Message></Error>")
	}))
	defer srv.Close()
	b, err := NewBucket(S3Config{Endpoint: srv.URL, Bucket: "files", PathStyle: true, AccessKey: "a", SecretKey: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Rules(context.Background()); err == nil || err.Error() != "this S3 service has no rules that delete old files" || asked.Load() != 1 {
		t.Errorf("%v, asked %d times", err, asked.Load())
	}
}

// A file of a size that is not said cannot be handed on: its reader would
// be told of -1 bytes.
func TestBucketFileOfUnknownSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"x"`)
		w.Header().Set("Transfer-Encoding", "chunked")
	}))
	defer srv.Close()
	b, err := NewBucket(S3Config{Endpoint: srv.URL, Bucket: "kartal", AccessKey: "a", SecretKey: "b", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := b.Stat(context.Background(), "f"); err == nil || !strings.Contains(err.Error(), "how large") {
		t.Errorf("%+v %v", f, err)
	}
}

// A MinIO says itself what a bucket holds, and its word for what is at the
// top of one is not taken for directories.
func TestBucketOwnCount(t *testing.T) {
	f := newFakeS3(t)
	f.Do(func(f *s3test.Fake) {
		for i := range 5 {
			f.Objects[fmt.Sprintf("docs/%d", i)] = s3test.Object{Size: 100}
			f.Objects[fmt.Sprintf("img/a/%d", i)] = s3test.Object{Size: 1000}
		}
		f.Objects["top.pdf"] = s3test.Object{Size: 7}
	})
	ctx := context.Background()
	b := testBucket(t, f, "")
	if u := b.OwnCount(ctx); u != nil {
		t.Errorf("another service's own count: %+v", u)
	}
	for _, r := range f.Requests() {
		if strings.Contains(r, "/admin/") {
			t.Errorf("one that is no MinIO was asked %s", r)
		}
	}
	f.Do(func(f *s3test.Fake) { f.MinIO = true })
	u := b.OwnCount(ctx)
	if u == nil || u.Files != 11 || u.Bytes != 5507 || u.By != "MinIO" || u.Next != "" || u.Largest == nil ||
		fmt.Sprint(u.Dirs) != "[{img/ 0 5000} {docs/ 0 500} { 0 7}]" {
		t.Fatalf("%+v", u)
	}
	if u := testBucket(t, f, "docs").OwnCount(ctx); u != nil {
		t.Errorf("of a directory: %+v", u)
	}
	// Where not all that is at the top fits a page, nothing is said of what
	// is in no directory.
	f.Do(func(f *s3test.Fake) { f.Page, f.Objects["a.pdf"] = 2, s3test.Object{Size: 1} })
	if u := b.OwnCount(ctx); u == nil || u.Files != 12 || fmt.Sprint(u.Dirs) != "[{docs/ 0 500}]" {
		t.Errorf("%+v", u)
	}
	// One that has not counted yet says 0.
	f.Do(func(f *s3test.Fake) { f.Objects = map[string]s3test.Object{} })
	if u := b.OwnCount(ctx); u != nil {
		t.Errorf("before it has counted: %+v", u)
	}
}

// What was counted before the service became too slow is not lost, and a
// directory that takes it too long comes in smaller pages.
func TestBucketSlowStore(t *testing.T) {
	f := newFakeS3(t)
	f.Page = 100
	f.Do(func(f *s3test.Fake) {
		for i := range 250 {
			f.Objects[fmt.Sprintf("a/%03d", i)] = s3test.Object{Size: 1}
		}
	})
	var slow atomic.Bool
	f.Slow = func(q url.Values) time.Duration {
		if n, _ := strconv.Atoi(q.Get("max-keys")); slow.Load() && n > smallPage || q.Get("continuation-token") != "" && q.Get("delimiter") == "" && slow.Load() {
			return time.Minute
		}
		if q.Get("continuation-token") == "" && q.Get("delimiter") == "" {
			// The pages after the first one are.
			slow.Store(true)
		}
		return 0
	}
	b := testBucket(t, f, "")
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	u, err := b.Measure(short(), "", time.Now().Add(time.Minute))
	if err != nil || u.Files != 100 || u.Next == "" || len(u.Dirs) != 1 {
		t.Fatalf("%+v %v", u, err)
	}
	if u, err := b.Measure(short(), u.Next, time.Now().Add(time.Minute)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("nothing was counted: %+v %v", u, err)
	}
	slow.Store(false)
	rest, err := b.Measure(context.Background(), u.Next, time.Now().Add(time.Minute))
	if err != nil || rest.Files != 150 || rest.Next != "" {
		t.Errorf("the rest: %+v %v", rest, err)
	}
	slow.Store(true)
	l, err := b.List(short(), "a/", "")
	if err != nil || len(l.Files) != smallPage || l.Next == "" {
		t.Errorf("%+v %v", l, err)
	}
}
