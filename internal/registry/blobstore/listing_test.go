package blobstore

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A bucket that says there is more, and gives no way to it, or the same way
// again and again, must not be taken as listed whole (what is not in the
// list is taken for gone), nor be asked for ever.
func TestListingBreaksOff(t *testing.T) {
	for _, token := range []string{"", "again"} {
		asked := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if asked++; asked > 20 {
				http.Error(w, "enough", http.StatusForbidden)
				return
			}
			key := r.URL.Query().Get("prefix") + "aa/" + strings.Repeat("a", 64)
			io.WriteString(w, `<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>`+token+`</NextContinuationToken>`+
				`<Contents><Key>`+key+`</Key><Size>1</Size><LastModified>2026-12-01T00:00:00Z</LastModified></Contents></ListBucketResult>`)
		}))
		cfg := S3Config{Endpoint: srv.URL, Bucket: "blobs", AccessKey: "k", SecretKey: "s", PathStyle: true, Staging: t.TempDir()}
		o, err := NewObjects(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if l, err := o.List(""); err == nil || asked > 3 {
			t.Errorf("%q: listed %d objects, asked %d times, %v", token, len(l), asked, err)
		}
		st, err := NewS3(cfg)
		if err != nil {
			t.Fatal(err)
		}
		asked = 0
		if err := st.Walk(func(string, int64, time.Time) error { return nil }); err == nil || asked > 3 {
			t.Errorf("%q: walked, asked %d times, %v", token, asked, err)
		}
		srv.Close()
	}
}

// Asking for uploads that are not there leaves nothing behind.
func TestUploadNotThere(t *testing.T) {
	f, err := NewFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("0", 32)
	if _, err := f.Append(id, 0, strings.NewReader("x")); err != ErrNotFound {
		t.Error(err)
	}
	if _, err := f.Finish(id, Digest(nil)); err != ErrNotFound {
		t.Error(err)
	}
	if len(f.hashers) != 0 {
		t.Errorf("%d uploads kept in memory", len(f.hashers))
	}
}

// Nor does an upload that is over, finished or cancelled.
func TestUploadOver(t *testing.T) {
	f, err := NewFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, over := range []func(id string) error{
		func(id string) error { _, err := f.Finish(id, Digest([]byte("x"))); return err },
		f.Cancel,
	} {
		id, err := f.StartUpload()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Append(id, 0, strings.NewReader("x")); err != nil || len(f.hashers) != 1 {
			t.Fatalf("%d uploads under way, %v", len(f.hashers), err)
		}
		if err := over(id); err != nil || len(f.hashers) != 0 {
			t.Errorf("%d uploads kept in memory, %v", len(f.hashers), err)
		}
	}
}
