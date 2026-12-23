// Package backup is what runs in the pods of a database's backup, next to
// PostgreSQL's own programs: it takes the file that pg_dump made to an S3
// bucket and deletes the ones kept long enough, and it brings the latest
// one back for a restore to be tried. The agent's program runs it
// ("kartal-agent db-upload", "kartal-agent db-download"), set up with
// environment variables; the agent reads what it says from the pod's
// status.
package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
)

// The files of a backup's volume: the dump, and a passwd file that names
// the user the pod runs as, whom PostgreSQL's programs look up.
const (
	Dir        = "/backup"
	DumpFile   = "dump"
	PasswdFile = "passwd"
	// UID is the user the pods run as.
	UID = 65532
)

// The environment variables that set it up.
const (
	EnvEndpoint  = "KARTAL_S3_ENDPOINT"
	EnvRegion    = "KARTAL_S3_REGION"
	EnvBucket    = "KARTAL_S3_BUCKET"
	EnvPrefix    = "KARTAL_S3_PREFIX"
	EnvPathStyle = "KARTAL_S3_PATH_STYLE"
	EnvAccessKey = "KARTAL_S3_ACCESS_KEY"
	EnvSecretKey = "KARTAL_S3_SECRET_KEY"
	EnvCA        = "KARTAL_S3_CA"
	EnvDir       = "KARTAL_BACKUP_DIR"
	EnvKeepDays  = "KARTAL_BACKUP_KEEP_DAYS"
)

// Report is what a pod says it did, in its termination message.
type Report struct {
	Key       string `json:"key,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Kept      int    `json:"kept,omitempty"`
	KeptBytes int64  `json:"keptBytes,omitempty"`
	// Note is trouble that did not keep the backup from being made: old
	// ones that could not be deleted.
	Note string `json:"note,omitempty"`
	// Tables and Rows are what a restore brought back (the script of the
	// restore says them).
	Tables int   `json:"tables,omitempty"`
	Rows   int64 `json:"rows,omitempty"`
}

// Job is a backup's or a restore's work.
type Job struct {
	Objects *blobstore.Objects
	// Volume is where the dump is; Dir the bucket's directory.
	Volume, Dir string
	KeepDays    int
	Now         func() time.Time
}

// FromEnv sets a job up from environment variables.
func FromEnv() (*Job, error) {
	dir := os.Getenv(EnvDir)
	if dir == "" {
		return nil, errors.New(EnvDir + " is not set")
	}
	pathStyle, _ := strconv.ParseBool(os.Getenv(EnvPathStyle))
	o, err := blobstore.NewObjects(blobstore.S3Config{
		Endpoint: os.Getenv(EnvEndpoint), Region: os.Getenv(EnvRegion), Bucket: os.Getenv(EnvBucket), Prefix: os.Getenv(EnvPrefix),
		AccessKey: strings.TrimSpace(os.Getenv(EnvAccessKey)), SecretKey: strings.TrimSpace(os.Getenv(EnvSecretKey)),
		PathStyle: pathStyle, CA: os.Getenv(EnvCA)})
	if err != nil {
		return nil, err
	}
	keep, err := strconv.Atoi(os.Getenv(EnvKeepDays))
	if err != nil {
		keep = 0
	}
	return &Job{Objects: o, Volume: Dir, Dir: dir, KeepDays: keep, Now: time.Now}, nil
}

// Backups are named for when they were made, so that their names sort by
// age; nothing else in the directory is touched.
const nameLayout = "20060102T150405Z"

var nameRE = regexp.MustCompile(`^([0-9]{8}T[0-9]{6}Z)\.dump$`)

// made is when a backup was made, by its name below the directory.
func made(name string) (time.Time, bool) {
	m := nameRE.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, false
	}
	at, err := time.Parse(nameLayout, m[1])
	return at, err == nil
}

// list is the directory's backups, oldest first.
func (j *Job) list() ([]blobstore.Object, error) {
	all, err := j.Objects.List(j.Dir + "/")
	if err != nil {
		return nil, err
	}
	var out []blobstore.Object
	for _, o := range all {
		if _, ok := made(strings.TrimPrefix(o.Name, j.Dir+"/")); ok {
			out = append(out, o)
		}
	}
	// S3 lists by name; not every store that speaks as it does.
	slices.SortFunc(out, func(a, b blobstore.Object) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Upload takes the dump to the bucket, then deletes the backups older than
// KeepDays; never the one just made. The dump does not stay on the disk,
// whether this works or not.
func (j *Job) Upload() (Report, error) {
	path := filepath.Join(j.Volume, DumpFile)
	defer os.Remove(path)
	size, sum, err := checkDump(path)
	if err != nil {
		return Report{}, err
	}
	now := j.Now().UTC()
	name := j.Dir + "/" + now.Format(nameLayout) + ".dump"
	if err := j.Objects.PutFile(name, path, size, sum); err != nil {
		return Report{}, fmt.Errorf("the backup could not be stored: %w", err)
	}
	r := Report{Key: name, Bytes: size, Kept: 1, KeptBytes: size}
	all, err := j.list()
	if err != nil {
		r.Note = "the older backups could not be looked at: " + err.Error()
		return r, nil
	}
	r.Kept, r.KeptBytes = 0, 0
	for _, o := range all {
		at, _ := made(strings.TrimPrefix(o.Name, j.Dir+"/"))
		if o.Name != name && j.KeepDays > 0 && at.Before(now.AddDate(0, 0, -j.KeepDays)) {
			err := j.Objects.Remove(o.Name)
			if err == nil {
				continue
			}
			r.Note = "an old backup could not be deleted: " + err.Error()
		}
		r.Kept++
		r.KeptBytes += o.Size
	}
	return r, nil
}

// checkDump tells a dump's size and SHA-256, and that it is one.
func checkDump(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", fmt.Errorf("pg_dump left no file: %w", err)
	}
	defer f.Close()
	magic := make([]byte, 5)
	if _, err := io.ReadFull(f, magic); err != nil || string(magic) != "PGDMP" {
		return 0, "", errors.New("what pg_dump left is not a dump")
	}
	h := sha256.New()
	h.Write(magic)
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n + int64(len(magic)), hex.EncodeToString(h.Sum(nil)), nil
}

// Download brings the latest backup back, checks that it is the one that
// was stored, and names the pod's user for PostgreSQL's programs.
func (j *Job) Download() (Report, error) {
	all, err := j.list()
	if err != nil {
		return Report{}, err
	}
	if len(all) == 0 {
		return Report{}, errors.New("there is no backup yet to restore")
	}
	last := all[len(all)-1]
	r, size, sum, err := j.Objects.Open(last.Name)
	if err != nil {
		return Report{}, err
	}
	defer r.Close()
	path := filepath.Join(j.Volume, DumpFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return Report{}, err
	}
	n, err := io.Copy(f, r)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil && n != size {
		err = fmt.Errorf("%d bytes of %d came", n, size)
	}
	var got string
	if err == nil {
		_, got, err = checkDump(path)
	}
	if err == nil && sum != "" && got != sum {
		err = errors.New("it is not what was stored: its checksum differs")
	}
	if err != nil {
		os.Remove(path)
		return Report{}, fmt.Errorf("the backup %s could not be brought back: %w", last.Name, err)
	}
	passwd := fmt.Sprintf("postgres:x:%d:%d::/data:/bin/sh\n", UID, UID)
	if err := os.WriteFile(filepath.Join(j.Volume, PasswdFile), []byte(passwd), 0o644); err != nil {
		return Report{}, err
	}
	return Report{Key: last.Name, Bytes: size}, nil
}

// maxMessage is how much of a termination message Kubernetes keeps.
const maxMessage = 4096

// Finish writes what a job did, or why it failed, where Kubernetes takes
// the pod's last word from, and returns the program's exit code.
func Finish(out, terminationLog string, r Report, err error) int {
	if err != nil {
		msg := err.Error()
		if len(msg) > maxMessage {
			msg = strings.ToValidUTF8(msg[:maxMessage], "")
		}
		fmt.Fprintln(os.Stderr, msg)
		_ = os.WriteFile(terminationLog, []byte(msg), 0o644)
		return 1
	}
	if len(r.Note) > 1000 {
		r.Note = strings.ToValidUTF8(r.Note[:1000], "")
	}
	b, _ := json.Marshal(r)
	fmt.Fprintln(os.Stdout, out, string(b))
	if err := os.WriteFile(terminationLog, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "the result could not be told:", err)
	}
	return 0
}
