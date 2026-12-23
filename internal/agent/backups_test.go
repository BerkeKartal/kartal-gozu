package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/pg/pgtest"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

var bucketKey = "bucket-" + "secret-0123456789"

func shopPlan() protocol.BackupPlan {
	return protocol.BackupPlan{ID: "0a1b2c3d", Name: "shop", Dir: "production/shop", DatabaseTarget: shopTarget(), Hour: 3, Minute: 30, TimeZone: "Europe/Istanbul",
		KeepDays: 14, MaxGB: 20, Bucket: protocol.BucketPlace{Endpoint: "https://s3.example.org", Bucket: "backups", Prefix: "db", PathStyle: true,
			Secret: "backup-bucket"}}
}

var bucketLabel = map[string]string{protocol.BucketLabel: "true"}

func keysFor(endpoints string) map[string]string {
	return map[string]string{protocol.BucketEndpoints: endpoints}
}

func backupAgent(t *testing.T) (*Executor, *fakekube.Server, *pgtest.Server) {
	t.Helper()
	e, f, srv, _ := databaseAgent(t, &pgtest.Sample{})
	f.PutAnnotatedSecret("shop", "backup-bucket", bucketLabel, keysFor("https://s3.example.org"), map[string]string{"accessKey": "AKTEST", "secretKey": bucketKey})
	return e, f, srv
}

func runBackup(e *Executor, op, id string, plans ...protocol.BackupPlan) protocol.Result {
	return e.Run(context.Background(), protocol.Command{Type: protocol.CommandBackup, Backup: &protocol.BackupRequest{Op: op, ID: id, Plans: plans}})
}

func syncBackups(t *testing.T, e *Executor, plans ...protocol.BackupPlan) protocol.BackupStatus {
	t.Helper()
	res := runBackup(e, protocol.BackupSync, "", plans...)
	if !res.OK {
		t.Fatal(res.Error)
	}
	var st protocol.BackupStatus
	if err := json.Unmarshal([]byte(res.Output), &st); err != nil || len(st.Plans) != len(plans) {
		t.Fatal(err, res.Output)
	}
	return st
}

func applied(f *fakekube.Server) (n int) {
	for _, p := range f.Patches() {
		if p.ContentType == "application/apply-patch+yaml" {
			n++
		}
	}
	return n
}

type podSpec struct {
	AutomountServiceAccountToken bool
	SecurityContext              struct {
		RunAsNonRoot bool
		RunAsUser    int
	}
	InitContainers, Containers []struct {
		Name, Image string
		Command     []string
		Env         []struct {
			Name, Value string
			ValueFrom   struct {
				SecretKeyRef struct {
					Name, Key string
					Optional  bool
				}
			}
		}
		SecurityContext struct {
			AllowPrivilegeEscalation, ReadOnlyRootFilesystem bool
		}
	}
	Volumes []struct {
		Name     string
		EmptyDir struct{ SizeLimit string }
	}
}

// A plan becomes a CronJob whose pods get the passwords as references to
// the Secrets, and nothing that was typed reaches a shell.
func TestBackupCronJob(t *testing.T) {
	e, f, srv := backupAgent(t)
	p := shopPlan()
	p.Database, p.User = "shop v2", "kar+tal"
	srv.User = p.User
	if st := syncBackups(t, e, p); st.Plans[0].Error != "" || st.Plans[0].ID != p.ID || len(st.Orphans) != 0 {
		t.Fatalf("sync: %+v", st)
	}
	b, _ := json.Marshal(f.Backups("cronjobs")["shop/kartal-backup-shop"])
	var cj struct {
		Metadata struct {
			Labels, Annotations map[string]string
		}
		Spec struct {
			Schedule, TimeZone, ConcurrencyPolicy string
			Suspend                               bool
			JobTemplate                           struct {
				Metadata struct{ Labels map[string]string }
				Spec     struct {
					Template struct {
						Metadata struct{ Labels map[string]string }
						Spec     podSpec
					}
				}
			}
		}
	}
	if err := json.Unmarshal(b, &cj); err != nil {
		t.Fatal(err)
	}
	pod := cj.Spec.JobTemplate.Spec.Template
	if cj.Spec.Schedule != "30 3 * * *" || cj.Spec.TimeZone != "Europe/Istanbul" || cj.Spec.ConcurrencyPolicy != "Forbid" || cj.Spec.Suspend ||
		cj.Metadata.Annotations[majorAnnotation] != "17" || pod.Metadata.Labels[backupOfLabel] != p.ID || cj.Spec.JobTemplate.Metadata.Labels[managedByLabel] != managedBy {
		t.Errorf("CronJob: %s", b)
	}
	if pod.Spec.AutomountServiceAccountToken || !pod.Spec.SecurityContext.RunAsNonRoot || pod.Spec.Volumes[0].EmptyDir.SizeLimit != "20Gi" {
		t.Errorf("pod: %+v", pod.Spec)
	}
	dump, upload := pod.Spec.InitContainers[0], pod.Spec.Containers[0]
	if dump.Image != "postgres:17-alpine" || dump.Command[0] != "pg_dump" || upload.Image != "registry.example.org/kartal-gozu:1" ||
		strings.Join(upload.Command, " ") != "/usr/local/bin/kartal-agent db-upload" {
		t.Errorf("containers: %+v %+v", dump, upload)
	}
	env := map[string]string{}
	for _, c := range []int{0, 1} {
		list := dump.Env
		if c == 1 {
			list = upload.Env
		}
		for _, v := range list {
			env[v.Name] = v.Value
			if r := v.ValueFrom.SecretKeyRef; r.Name != "" {
				env[v.Name] = "secret:" + r.Name + "/" + r.Key
			}
		}
	}
	for k, want := range map[string]string{"PGHOST": "postgres.shop.svc", "PGDATABASE": "shop v2", "PGUSER": "kar+tal", "PGPASSWORD": "secret:shop-db/password",
		"KARTAL_S3_SECRET_KEY": "secret:backup-bucket/secretKey", "KARTAL_S3_ENDPOINT": "https://s3.example.org", "KARTAL_BACKUP_DIR": "production/shop", "KARTAL_BACKUP_KEEP_DAYS": "14"} {
		if env[k] != want {
			t.Errorf("%s is %q, want %q", k, env[k], want)
		}
	}
	for _, s := range []string{shopPassword, bucketKey, "AKTEST"} {
		if strings.Contains(string(b), s) {
			t.Error("the CronJob holds a secret")
		}
	}

	// It is written once, then again only when something changed.
	syncBackups(t, e, p)
	if n := applied(f); n != 1 {
		t.Errorf("applied %d times, want 1", n)
	}
	p.Paused = true
	syncBackups(t, e, p)
	b, _ = json.Marshal(f.Backups("cronjobs")["shop/kartal-backup-shop"])
	if n := applied(f); n != 2 || !strings.Contains(string(b), `"suspend":true`) {
		t.Errorf("paused: applied %d times, %s", n, b)
	}
	e.PostgresImage = "registry.example.org/library/postgres:{major}"
	syncBackups(t, e, p)
	if b, _ = json.Marshal(f.Backups("cronjobs")); !strings.Contains(string(b), `"registry.example.org/library/postgres:17"`) {
		t.Errorf("another image: %s", b)
	}
}

func TestLiteral(t *testing.T) {
	if v := literal("A", "$(PGPASSWORD) $x")["value"]; v != "$$(PGPASSWORD) $$x" {
		t.Errorf("a value Kubernetes would fill in: %v", v)
	}
}

// What cannot be set up is said, by database, and leaves the others.
func TestBackupSyncTrouble(t *testing.T) {
	e, f, srv := backupAgent(t)
	f.PutSecret("shop", "unlabelled", nil, map[string]string{"password": shopPassword, "accessKey": "a", "secretKey": "b"})
	good, noDB, noBucket, bad := shopPlan(), shopPlan(), shopPlan(), shopPlan()
	noDB.ID, noDB.Name, noDB.Secret = "0a1b2c3e", "two", "unlabelled"
	noBucket.ID, noBucket.Name, noBucket.Bucket.Secret = "0a1b2c3f", "three", "unlabelled"
	bad.ID, bad.Name, bad.Dir = "0a1b2c40", "four", "../elsewhere"
	st := syncBackups(t, e, good, noDB, noBucket, bad)
	if st.Plans[0].Error != "" || !strings.Contains(st.Plans[1].Error, "Secret shop/unlabelled is not labelled") ||
		!strings.Contains(st.Plans[2].Error, "is not labelled") || !strings.Contains(st.Plans[3].Error, "invalid directory") {
		t.Errorf("%+v", st.Plans)
	}
	if n := len(f.Backups("cronjobs")); n != 1 {
		t.Errorf("%d CronJobs", n)
	}

	// A database that is down keeps its CronJob, and a change of the plan
	// still reaches it.
	srv.User = "nobody"
	good.Hour = 5
	if st := syncBackups(t, e, good); st.Plans[0].Error != "" {
		t.Errorf("while the database is down: %s", st.Plans[0].Error)
	}
	if b, _ := json.Marshal(f.Backups("cronjobs")); !strings.Contains(string(b), `"30 5 * * *"`) {
		t.Errorf("the new time: %s", b)
	}
	// Not so when its Secret may no longer be used.
	f.PutSecret("shop", "shop-db", nil, map[string]string{"password": shopPassword})
	if st := syncBackups(t, e, good); !strings.Contains(st.Plans[0].Error, "is not labelled") {
		t.Errorf("a Secret no longer labelled: %+v", st.Plans[0])
	}

	f.Forbid = []string{"/cronjobs"}
	if res := runBackup(e, protocol.BackupSync, "", good); res.OK || !strings.Contains(res.Error, "CronJobs") {
		t.Errorf("without the right to list CronJobs: %+v", res)
	}
	e.AllowBackups = false
	if res := runBackup(e, protocol.BackupSync, "", good); res.OK || !strings.Contains(res.Error, "KARTAL_DATABASE_BACKUPS") {
		t.Errorf("switched off: %+v", res)
	}
}

// CronJobs of databases the server does not name are told of, never
// deleted: a server that lost its settings names none.
func TestBackupOrphans(t *testing.T) {
	e, f, _ := backupAgent(t)
	p := shopPlan()
	syncBackups(t, e, p)
	st := syncBackups(t, e)
	if len(st.Orphans) != 1 || st.Orphans[0] != (protocol.BackupOrphan{ID: p.ID, Namespace: "shop", CronJob: "kartal-backup-shop"}) || len(f.Backups("cronjobs")) != 1 {
		t.Fatalf("orphans: %+v", st)
	}
	for _, id := range []string{"", "x", "0a1b2c3d,app.kubernetes.io/name"} {
		if res := runBackup(e, protocol.BackupRemove, id); res.OK {
			t.Errorf("removed %q", id)
		}
	}
	if res := runBackup(e, protocol.BackupRemove, p.ID); !res.OK || len(f.Backups("cronjobs")) != 0 {
		t.Errorf("remove: %+v", res)
	}
	// A CronJob of somebody else's is nobody's orphan, and stays.
	if res := runBackup(e, protocol.BackupRemove, p.ID); !res.OK || res.Output != "0 CronJobs deleted" {
		t.Errorf("again: %+v", res)
	}
}

// A database that moved to another namespace leaves no CronJob behind.
func TestBackupMoves(t *testing.T) {
	e, f, _ := backupAgent(t)
	p := shopPlan()
	syncBackups(t, e, p)
	f.PutSecret("shop2", "shop-db", dbLabel, map[string]string{"password": shopPassword})
	f.PutAnnotatedSecret("shop2", "backup-bucket", bucketLabel, keysFor("https://s3.example.org"), map[string]string{"accessKey": "AKTEST", "secretKey": bucketKey})
	p.Namespace = "shop2"
	if st := syncBackups(t, e, p); st.Plans[0].Error != "" {
		t.Fatal(st.Plans[0].Error)
	}
	if c := f.Backups("cronjobs"); len(c) != 1 || c["shop2/kartal-backup-shop"] == nil {
		t.Errorf("after the move: %v", c)
	}
}

func TestBackupRuns(t *testing.T) {
	e, f, _ := backupAgent(t)
	now := time.Now()
	e.Now = func() time.Time { return now }
	p := shopPlan()
	f.BackupTakes = time.Hour
	if res := runBackup(e, protocol.BackupRun, "", p); !res.OK || !strings.HasPrefix(res.Output, "job/kartal-backup-shop-manual-") {
		t.Fatalf("run: %+v", res)
	}
	st := syncBackups(t, e, p)
	if r := st.Plans[0].Runs; len(r) != 1 || r[0].State != "running" || !r[0].Manual || r[0].Finished != nil {
		t.Errorf("while it runs: %+v", r)
	}
	if res := runBackup(e, protocol.BackupRun, "", p); res.OK || !strings.Contains(res.Error, "already") {
		t.Errorf("two at once: %+v", res)
	}
	f.BackupTakes = 0
	st = syncBackups(t, e, p)
	if r := st.Plans[0].Runs; len(r) != 1 || r[0].State != "done" || r[0].Finished == nil || !strings.HasPrefix(r[0].Key, "production/shop/") || r[0].Bytes == 0 || r[0].Kept != 14 {
		t.Errorf("done: %+v", r)
	}
	now = now.Add(time.Minute)
	f.FailJobs("dump", "pg_dump: error: connection refused")
	if res := runBackup(e, protocol.BackupRun, "", p); !res.OK {
		t.Fatal(res.Error)
	}
	failed := 0
	for _, r := range syncBackups(t, e, p).Plans[0].Runs {
		if r.State == "failed" && r.Detail == "dump: pg_dump: error: connection refused" && r.Finished != nil {
			failed++
		}
	}
	if failed != 1 {
		t.Errorf("failed: %+v", syncBackups(t, e, p).Plans[0].Runs)
	}
	if res := runBackup(e, protocol.BackupRun, ""); res.OK {
		t.Error("ran a backup of nothing")
	}
}

func TestBackupDrill(t *testing.T) {
	e, f, _ := backupAgent(t)
	now := time.Now()
	e.Now = func() time.Time { return now }
	p := shopPlan()
	// It makes the CronJob if there is none yet.
	if res := runBackup(e, protocol.BackupDrill, "", p); !res.OK || !strings.HasPrefix(res.Output, "job/kartal-drill-shop-") {
		t.Fatalf("drill: %+v", res)
	}
	st := syncBackups(t, e, p).Plans[0]
	if len(st.Runs) != 0 || len(st.Drills) != 1 || st.Drills[0].State != "done" || st.Drills[0].Tables == 0 || st.Drills[0].Rows == 0 || st.Drills[0].Key == "" {
		t.Errorf("drill: %+v", st)
	}
	for name, obj := range f.Backups("jobs") {
		b, _ := json.Marshal(obj)
		var job struct {
			Metadata struct {
				OwnerReferences []struct {
					Kind, Name, UID string
					Controller      bool
				}
			}
			Spec struct {
				BackoffLimit int
				Template     struct{ Spec podSpec }
			}
		}
		if err := json.Unmarshal(b, &job); err != nil {
			t.Fatal(err)
		}
		if o := job.Metadata.OwnerReferences; len(o) != 1 || o[0].Name != "kartal-backup-shop" || o[0].UID == "" || o[0].Controller {
			t.Errorf("%s is owned by %+v", name, o)
		}
		spec := job.Spec.Template.Spec
		if c := spec.Containers[0]; c.Image != "postgres:17-alpine" || c.Command[2] != drillScript || len(c.Env) != 1 || spec.AutomountServiceAccountToken {
			t.Errorf("the restore: %+v", c)
		}
		// The restore gets no password, and needs none.
		if strings.Contains(string(b), "shop-db") {
			t.Error("the restore's pod is given the database's Secret")
		}
	}
	// The last three are kept.
	for range 4 {
		now = now.Add(time.Minute)
		if res := runBackup(e, protocol.BackupDrill, "", p); !res.OK {
			t.Fatal(res.Error)
		}
	}
	if n := len(f.Backups("jobs")); n != keepDrills {
		t.Errorf("%d restores kept, want %d", n, keepDrills)
	}
	f.BackupTakes = time.Hour
	if res := runBackup(e, protocol.BackupDrill, "", p); res.OK {
		t.Error("two restores at once")
	}
}

func TestCheckPostgresImage(t *testing.T) {
	for image, ok := range map[string]bool{DefaultPostgresImage: true, "registry.example.org:5000/library/postgres:{major}": true, "postgres:17": false, "": false, "postgres:{major} --x": false} {
		if err := CheckPostgresImage(image); (err == nil) != ok {
			t.Errorf("%q: %v", image, err)
		}
	}
}
