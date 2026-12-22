package blobstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
)

func TestObjects(t *testing.T) {
	f := s3test.New(t)
	f.Page = 2
	o, err := NewObjects(S3Config{Endpoint: f.URL, Bucket: f.Bucket, AccessKey: f.Access, SecretKey: f.Secret, PathStyle: true, Prefix: "db"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dump")
	data := strings.Repeat("x", 100_000)
	os.WriteFile(path, []byte(data), 0o600)
	sum := sha256.Sum256([]byte(data))
	sha := hex.EncodeToString(sum[:])
	for _, n := range []string{"a/1", "a/2", "a/3", "ab/1", "b"} {
		if err := o.PutFile(n, path, int64(len(data)), sha); err != nil {
			t.Fatal(n, err)
		}
	}
	names := func(prefix string) string {
		l, err := o.List(prefix)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range l {
			if x.Size != int64(len(data)) || x.Modified.IsZero() {
				t.Errorf("%+v", x)
			}
			out = append(out, x.Name)
		}
		return strings.Join(out, " ")
	}
	if a, all := names("a/"), names(""); a != "a/1 a/2 a/3" || all != "a/1 a/2 a/3 ab/1 b" {
		t.Errorf("listed %q and %q", a, all)
	}
	if k := f.Keys(); k[0] != "db/a/1" {
		t.Errorf("kept as %v", k)
	}
	r, size, got, err := o.Open("a/2")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if b, err := io.ReadAll(r); err != nil || string(b) != data || size != int64(len(data)) || got != sha {
		t.Errorf("read %d of %d, %s, %v", len(b), size, got, err)
	}
	if err := o.Remove("a/2"); err != nil {
		t.Error(err)
	}
	if err := o.Remove("a/2"); err != nil {
		t.Error("again:", err)
	}
	if _, _, _, err := o.Open("a/2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed one: %v", err)
	}
	for _, n := range []string{"", "/a", "../a", "a//b", "a b"} {
		if err := o.PutFile(n, path, 1, sha); err == nil {
			t.Errorf("%q was taken as a name", n)
		}
	}
}
