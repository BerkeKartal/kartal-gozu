package blobstore

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
)

func TestServiceBucketNames(t *testing.T) {
	s3 := s3test.New(t)
	s3.Others = []string{"media", "a.b", "Old_Bucket", "backups"}
	want := []string{"a.b", "backups", s3.Bucket, "media"}
	for _, page := range []int{0, 1, 2, 5} {
		s3.Do(func(f *s3test.Fake) { f.NamesPage = page })
		// The bucket of the settings has no part in it.
		got, err := BucketNames(context.Background(), S3Config{Endpoint: s3.URL + "/", Bucket: "nope", Prefix: "x", AccessKey: s3.Access, SecretKey: s3.Secret})
		if err != nil || !slices.Equal(got.Names, want) || got.Others != 1 {
			t.Errorf("%d a page: %+v, %v", page, got, err)
		}
	}
	for _, r := range s3.Requests() {
		if !strings.HasPrefix(r, "GET /?") {
			t.Errorf("asked %s", r)
		}
	}
	if _, err := BucketNames(context.Background(), S3Config{Endpoint: s3.URL, AccessKey: "someone", SecretKey: "x"}); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Errorf("wrong keys: %v", err)
	}
}

// What answers at the address may be something else, such as MinIO's
// console, or say that there is more for ever.
func TestServiceBucketNamesOfOthers(t *testing.T) {
	asked := 0
	answer := "<!doctype html><html><head><title>Console</title></head></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		fmt.Fprintf(w, strings.ReplaceAll(answer, "#", "%[1]d"), asked)
	}))
	defer srv.Close()
	ask := func() ([]string, error) {
		n, err := BucketNames(context.Background(), S3Config{Endpoint: srv.URL, AccessKey: "a", SecretKey: "b"})
		if err != nil {
			return nil, err
		}
		return n.Names, nil
	}
	if _, err := ask(); err == nil || !strings.Contains(err.Error(), "as an S3 service does") {
		t.Errorf("a page of HTML: %v", err)
	}
	answer = "<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult><!-- # -->"
	if n, err := ask(); err != nil || n == nil || len(n) != 0 {
		t.Errorf("no buckets: %v %v", n, err)
	}
	asked, answer = 0, "<ListAllMyBucketsResult><Buckets><Bucket><Name>b-#</Name></Bucket></Buckets><ContinuationToken>#</ContinuationToken></ListAllMyBucketsResult>"
	if n, err := ask(); err != nil || len(n) != maxNamePages || asked != maxNamePages {
		t.Errorf("more for ever: %v %v, asked %d times", n, err, asked)
	}
}
