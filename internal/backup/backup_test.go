package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
)

func newJob(t *testing.T) (*Job, *s3test.Fake) {
	t.Helper()
	f := s3test.New(t)
	o, err := blobstore.NewObjects(blobstore.S3Config{Endpoint: f.URL, Bucket: f.Bucket, AccessKey: f.Access, SecretKey: f.Secret, PathStyle: true, Prefix: "db"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 3, 0, 7, 0, time.UTC)
	return &Job{Objects: o, Volume: t.TempDir(), Dir: "production/shop", KeepDays: 7, Now: func() time.Time { return now }}, f
}

func (j *Job) dump(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(j.Volume, DumpFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestUploadAndDownload(t *testing.T) {
	j, f := newJob(t)
	if _, err := j.Download(); err == nil || !strings.Contains(err.Error(), "no backup yet") {
		t.Errorf("an empty bucket: %v", err)
	}
	start := j.Now()
	for day := range 10 {
		now := start.AddDate(0, 0, day)
		j.Now = func() time.Time { return now }
		j.dump(t, "PGDMP of day "+string(rune('0'+day)))
		r, err := j.Upload()
		if err != nil || r.Note != "" || r.Kept != min(day+1, 8) || r.KeptBytes != int64(r.Kept)*r.Bytes {
			t.Fatalf("day %d: %+v %v", day, r, err)
		}
		if _, err := os.Stat(filepath.Join(j.Volume, DumpFile)); err == nil {
			t.Fatal("the dump stayed on the disk")
		}
	}
	if k := f.Keys(); len(k) != 8 || k[0] != "db/production/shop/20261224T030007Z.dump" || k[7] != "db/production/shop/20261231T030007Z.dump" {
		t.Errorf("kept %v", k)
	}
	r, err := j.Download()
	b, _ := os.ReadFile(filepath.Join(j.Volume, DumpFile))
	if err != nil || r.Key != "production/shop/20261231T030007Z.dump" || string(b) != "PGDMP of day 9" {
		t.Errorf("brought back %+v %q %v", r, b, err)
	}
	if p, _ := os.ReadFile(filepath.Join(j.Volume, PasswdFile)); !strings.HasPrefix(string(p), "postgres:x:65532:65532:") {
		t.Errorf("passwd: %q", p)
	}
	// The latest is the latest whatever order the store lists them in.
	f.Do(func(f *s3test.Fake) { f.Unsorted = true })
	if r, err := j.Download(); err != nil || r.Key != "production/shop/20261231T030007Z.dump" {
		t.Errorf("listed in another order: brought back %+v %v", r, err)
	}
}

// Only the backups of this database that are old enough go: not what
// somebody else keeps there, not another database's, and never the one
// just made, whatever the clock says.
func TestPruneLeavesTheRest(t *testing.T) {
	j, f := newJob(t)
	f.Do(func(f *s3test.Fake) {
		for _, k := range []string{"db/production/shop/20200101T000000Z.dump", "db/production/shop/20200101T000000Z.dump.keep", "db/production/shop/before-migration.dump",
			"db/production/shop/old/20200101T000000Z.dump", "db/production/shop2/20200101T000000Z.dump", "db/production/20200101T000000Z.dump"} {
			f.Objects[k] = s3test.Object{Data: []byte("PGDMP")}
		}
	})
	j.dump(t, "PGDMP new")
	if r, err := j.Upload(); err != nil || r.Kept != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	if k := f.Keys(); len(k) != 6 || strings.Contains(strings.Join(k, "\n")+"\n", "shop/20200101T000000Z.dump\n") {
		t.Errorf("left: %v", k)
	}
	j.KeepDays = 0
	j.dump(t, "PGDMP new")
	if _, err := j.Upload(); err != nil || len(f.Keys()) != 6 {
		t.Errorf("without a number of days, nothing is deleted: %v %v", f.Keys(), err)
	}
}

func TestUploadTrouble(t *testing.T) {
	j, f := newJob(t)
	if _, err := j.Upload(); err == nil || !strings.Contains(err.Error(), "left no file") {
		t.Errorf("no dump: %v", err)
	}
	for _, content := range []string{"", "PG", "pg_dump: error"} {
		j.dump(t, content)
		if _, err := j.Upload(); err == nil {
			t.Errorf("%q was stored as a dump", content)
		}
	}
	f.Do(func(f *s3test.Fake) { f.Bucket = "another" })
	j.dump(t, "PGDMP x")
	if _, err := j.Upload(); err == nil || !strings.Contains(err.Error(), "could not be stored") {
		t.Errorf("no such bucket: %v", err)
	}
	if len(f.Keys()) != 0 {
		t.Errorf("stored %v", f.Keys())
	}
}

// What comes back is what was stored, or an error.
func TestDownloadChecks(t *testing.T) {
	j, f := newJob(t)
	j.dump(t, "PGDMP as it was")
	r, err := j.Upload()
	if err != nil {
		t.Fatal(err)
	}
	f.Do(func(f *s3test.Fake) {
		o := f.Objects["db/"+r.Key]
		o.Data = []byte("PGDMP as it wAs")
		f.Objects["db/"+r.Key] = o
	})
	if _, err := j.Download(); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("a changed backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(j.Volume, DumpFile)); err == nil {
		t.Error("a changed backup stayed on the disk")
	}
}

func TestFinish(t *testing.T) {
	log := filepath.Join(t.TempDir(), "termination-log")
	said := func() string { b, _ := os.ReadFile(log); return string(b) }
	if code := Finish("db-upload", log, Report{Key: "a", Bytes: 5, Note: strings.Repeat("ü", 2000)}, nil); code != 0 {
		t.Error(code)
	}
	var r Report
	if err := json.Unmarshal([]byte(said()), &r); err != nil || r.Key != "a" || len(said()) > maxMessage {
		t.Errorf("said %d bytes, %v", len(said()), err)
	}
	if code := Finish("db-upload", log, Report{}, errors.New(strings.Repeat("ü", 4000))); code != 1 || len(said()) > maxMessage || !strings.HasPrefix(said(), "ü") {
		t.Errorf("failed: %d, %d bytes", code, len(said()))
	}
}
