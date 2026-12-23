package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/backup"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Databases are backed up by CronJobs of the cluster itself, so that they
// go on when the server, or the agent, is away. The agent writes them from
// a few checked fields; the server cannot give it a pod to run. A backup's
// pod runs pg_dump, of the server's own major version, then this image,
// which takes the file to the bucket. The passwords are in the pods as
// references to Secrets, which must say that they may be used so
// (protocol.DatabaseLabel and BucketLabel).
//
// What the backups did is read from the Jobs and their pods, where it
// stays for as long as the CronJob keeps them: nothing else records it.

const (
	managedByLabel  = "app.kubernetes.io/managed-by"
	managedBy       = "kartal-gozu"
	backupOfLabel   = "kartal-gozu.io/backup-of"
	backupJobLabel  = "kartal-gozu.io/job"
	backupJob       = "backup"
	drillJob        = "drill"
	planAnnotation  = "kartal-gozu.io/plan"
	majorAnnotation = "kartal-gozu.io/postgres-major"
	// backupDeadline bounds a backup, and a restore: six hours.
	backupDeadline = 6 * 60 * 60
	// keepDrills is how many tried restores are left to look at.
	keepDrills = 3
	// syncTogether is how many databases are asked for their version at
	// once.
	syncTogether = 4
)

// DefaultPostgresImage is what runs pg_dump and the tried restores:
// {major} is the server's major version.
const DefaultPostgresImage = "postgres:{major}-alpine"

var (
	errBackupsDisabled = errors.New("backing databases up is disabled on this agent (KARTAL_DATABASE_BACKUPS=false)")
	imagePattern       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@{}-]{0,299}$`)
	backupIDPattern    = regexp.MustCompile(`^[a-f0-9]{8,32}$`)
)

// CheckPostgresImage tells whether an image can be the backups'.
func CheckPostgresImage(image string) error {
	if !imagePattern.MatchString(image) || !strings.Contains(image, "{major}") {
		return errors.New("give an image with {major} where the server's major version goes, such as registry.example.org/library/postgres:{major}-alpine")
	}
	return nil
}

// backupMeta is an object made for backups, with its annotations.
type backupMeta struct {
	Name              string                `json:"name"`
	Namespace         string                `json:"namespace"`
	UID               string                `json:"uid"`
	CreationTimestamp time.Time             `json:"creationTimestamp"`
	Labels            map[string]string     `json:"labels"`
	Annotations       map[string]string     `json:"annotations"`
	OwnerReferences   []kube.OwnerReference `json:"ownerReferences"`
}

type backupCronJob struct {
	Metadata backupMeta `json:"metadata"`
}

type backupJobObject struct {
	Metadata backupMeta `json:"metadata"`
	Status   struct {
		StartTime      *time.Time `json:"startTime"`
		CompletionTime *time.Time `json:"completionTime"`
		Conditions     []struct {
			Type               string    `json:"type"`
			Status             string    `json:"status"`
			Reason             string    `json:"reason"`
			Message            string    `json:"message"`
			LastTransitionTime time.Time `json:"lastTransitionTime"`
		} `json:"conditions"`
	} `json:"status"`
}

// ended tells how a Job ended, if it did.
func (j backupJobObject) ended() (state, why string, at *time.Time) {
	for _, c := range j.Status.Conditions {
		if c.Status != "True" {
			continue
		}
		switch c.Type {
		case "Complete":
			return "done", "", j.Status.CompletionTime
		case "Failed":
			t := c.LastTransitionTime
			why = c.Reason
			if c.Reason == "DeadlineExceeded" {
				why = "it took longer than 6 hours"
			}
			return "failed", why, &t
		}
	}
	return "running", "", nil
}

func (e *Executor) backup(ctx context.Context, cmd protocol.Command) (string, error) {
	if cmd.Backup == nil {
		return "", errors.New("the command says no backup")
	}
	req := *cmd.Backup
	if len(req.Plans) > protocol.MaxPlans {
		return "", fmt.Errorf("at most %d databases are backed up", protocol.MaxPlans)
	}
	switch req.Op {
	case protocol.BackupSync:
		return e.backupSync(ctx, req.Plans)
	case protocol.BackupRemove:
		return e.backupRemove(ctx, req.ID)
	case protocol.BackupRun, protocol.BackupDrill:
		if len(req.Plans) != 1 {
			return "", errors.New("say which database")
		}
		p := req.Plans[0]
		if err := e.checkPlan(p); err != nil {
			return "", err
		}
		if req.Op == protocol.BackupRun {
			return e.backupRun(ctx, p)
		}
		return e.backupDrill(ctx, p)
	}
	return "", fmt.Errorf("unsupported backup operation %q", req.Op)
}

func (e *Executor) checkPlan(p protocol.BackupPlan) error {
	if err := p.Check(); err != nil {
		return err
	}
	if !e.namespaceAllowed(p.Namespace) {
		return fmt.Errorf("namespace %q is outside this agent's scope", p.Namespace)
	}
	return nil
}

// listBackups lists the objects of a kind that were made for backups, in
// the namespaces the agent looks at.
func listBackups[T any](ctx context.Context, e *Executor, prefix, resource, selector string) ([]T, error) {
	q := url.Values{"labelSelector": {managedByLabel + "=" + managedBy + "," + selector}}
	if len(e.Namespaces) == 0 {
		return kube.ListAll[T](ctx, e.Kube, prefix+"/"+resource, q)
	}
	var out []T
	for _, ns := range e.Namespaces {
		items, err := kube.ListAll[T](ctx, e.Kube, prefix+"/namespaces/"+kube.Seg(ns)+"/"+resource, q)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
	}
	return out, nil
}

func (e *Executor) backupCronJobs(ctx context.Context) ([]backupCronJob, error) {
	return listBackups[backupCronJob](ctx, e, "/apis/batch/v1", "cronjobs", backupJobLabel+"="+backupJob)
}

// backupSync makes the CronJobs as the plans say and tells how they do.
func (e *Executor) backupSync(ctx context.Context, plans []protocol.BackupPlan) (string, error) {
	have, err := e.backupCronJobs(ctx)
	if err != nil {
		return "", fmt.Errorf("listing the backups' CronJobs: %w", err)
	}
	out := protocol.BackupStatus{Plans: make([]protocol.BackupState, len(plans))}
	known := map[string]bool{}
	var wg sync.WaitGroup
	slot := make(chan struct{}, syncTogether)
	for i, p := range plans {
		known[p.ID] = true
		out.Plans[i] = protocol.BackupState{ID: p.ID, Runs: []protocol.BackupResult{}, Drills: []protocol.BackupResult{}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			var err error
			if caught := guard.Do(e.Log, "a backup's CronJob", func() { err = e.ensureBackup(ctx, p, have) }); caught != nil {
				err = caught
			}
			if err != nil {
				out.Plans[i].Error = err.Error()
			}
		}()
	}
	wg.Wait()
	for _, c := range have {
		if id := c.Metadata.Labels[backupOfLabel]; !known[id] {
			out.Orphans = append(out.Orphans, protocol.BackupOrphan{ID: id, Namespace: c.Metadata.Namespace, CronJob: c.Metadata.Name})
		}
	}
	results, err := e.backupResults(ctx)
	if err != nil {
		return "", err
	}
	for i := range out.Plans {
		for _, r := range results[out.Plans[i].ID] {
			if r.drill {
				out.Plans[i].Drills = append(out.Plans[i].Drills, r.BackupResult)
			} else {
				out.Plans[i].Runs = append(out.Plans[i].Runs, r.BackupResult)
			}
		}
	}
	return marshal(out)
}

// ensureBackup makes a plan's CronJob, or changes it when it is not as the
// plan (or the agent's own image) says.
func (e *Executor) ensureBackup(ctx context.Context, p protocol.BackupPlan, have []backupCronJob) error {
	if err := e.checkPlan(p); err != nil {
		return err
	}
	var now *backupCronJob
	var others []backupCronJob
	for _, c := range have {
		switch {
		case c.Metadata.Labels[backupOfLabel] != p.ID:
		case c.Metadata.Namespace == p.Namespace && c.Metadata.Name == cronJobName(p):
			now = &c
		default:
			others = append(others, c)
		}
	}
	place, err := e.netCheckPlace(ctx)
	if err != nil {
		return err
	}
	// Both Secrets are looked at before a pod is given them: they say
	// whether they may be used.
	keys, err := e.bucketSecret(ctx, p.Namespace, p.Bucket.Secret, p.Bucket.Endpoint)
	if err != nil {
		return err
	}
	major, err := e.databaseMajor(ctx, p.DatabaseTarget)
	if err != nil {
		// A database that is down for now keeps the version it had, unless
		// it is the Secret that is no longer to be used.
		if now == nil || now.Metadata.Annotations[majorAnnotation] == "" {
			return err
		}
		if _, e := e.databasePassword(ctx, p.DatabaseTarget); e != nil {
			return e
		}
		major, _ = strconv.Atoi(now.Metadata.Annotations[majorAnnotation])
	}
	obj := e.backupObject(p, major, place, keys)
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	plan := hex.EncodeToString(sum[:8])
	if now == nil || now.Metadata.Annotations[planAnnotation] != plan {
		obj["metadata"].(map[string]any)["annotations"] = map[string]string{planAnnotation: plan, majorAnnotation: strconv.Itoa(major)}
		if b, err = json.Marshal(obj); err != nil {
			return err
		}
		// Applied by the API server: made when it is not there, and what
		// an earlier plan set and this one does not is taken away.
		path := cronJobPath(p.Namespace, cronJobName(p)) + "?fieldManager=" + managedBy + "&force=true"
		if _, err := e.Kube.Send(ctx, http.MethodPatch, path, "application/apply-patch+yaml", b, 1<<20); err != nil {
			if kube.IsForbidden(err) {
				return fmt.Errorf("the agent may not make CronJobs in %s (rbac-databases.yaml): %w", p.Namespace, err)
			}
			return fmt.Errorf("the CronJob could not be saved: %w", err)
		}
	}
	// Where it was before the database moved to another namespace.
	for _, c := range others {
		if err := e.deleteBackup(ctx, c); err != nil {
			return fmt.Errorf("the CronJob it had before, %s/%s, could not be deleted: %w", c.Metadata.Namespace, c.Metadata.Name, err)
		}
	}
	return nil
}

// databaseMajor asks a server for its major version.
func (e *Executor) databaseMajor(ctx context.Context, t protocol.DatabaseTarget) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := e.openDatabase(ctx, t)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return serverMajor(ctx, c)
}

func cronJobName(p protocol.BackupPlan) string { return protocol.BackupJobPrefix + p.Name }

func (e *Executor) deleteBackup(ctx context.Context, c backupCronJob) error {
	_, err := e.Kube.Send(ctx, http.MethodDelete, cronJobPath(c.Metadata.Namespace, c.Metadata.Name)+"?propagationPolicy=Background", "", nil, 1<<20)
	if kube.IsNotFound(err) {
		return nil
	}
	return err
}

func (e *Executor) backupRemove(ctx context.Context, id string) (string, error) {
	if !backupIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid ID %q", id)
	}
	have, err := e.backupCronJobs(ctx)
	if err != nil {
		return "", err
	}
	n := 0
	for _, c := range have {
		if c.Metadata.Labels[backupOfLabel] == id {
			if err := e.deleteBackup(ctx, c); err != nil {
				return "", err
			}
			n++
		}
	}
	return fmt.Sprintf("%d CronJobs deleted", n), nil
}

// backupRun makes a backup now, from the CronJob.
func (e *Executor) backupRun(ctx context.Context, p protocol.BackupPlan) (string, error) {
	if err := e.notRunning(ctx, p.ID, backupJob, "a backup of it is being made already"); err != nil {
		return "", err
	}
	have, err := e.backupCronJobs(ctx)
	if err != nil {
		return "", err
	}
	if err := e.ensureBackup(ctx, p, have); err != nil {
		return "", err
	}
	return e.trigger(ctx, protocol.Command{Namespace: p.Namespace, Name: cronJobName(p)})
}

// notRunning fails with why while a Job of a kind runs for a database.
func (e *Executor) notRunning(ctx context.Context, id, kind, why string) error {
	jobs, err := listBackups[backupJobObject](ctx, e, "/apis/batch/v1", "jobs", backupJobLabel+"="+kind+","+backupOfLabel+"="+id)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if state, _, _ := j.ended(); state == "running" {
			return errors.New(why)
		}
	}
	return nil
}

// backupDrill restores the latest backup into a server of its own, in a
// pod that nothing reaches, looks at what came back and drops it.
func (e *Executor) backupDrill(ctx context.Context, p protocol.BackupPlan) (string, error) {
	if err := e.notRunning(ctx, p.ID, drillJob, "a restore of it is being tried already"); err != nil {
		return "", err
	}
	place, err := e.netCheckPlace(ctx)
	if err != nil {
		return "", err
	}
	have, err := e.backupCronJobs(ctx)
	if err != nil {
		return "", err
	}
	if err := e.ensureBackup(ctx, p, have); err != nil {
		return "", err
	}
	keys, err := e.bucketSecret(ctx, p.Namespace, p.Bucket.Secret, p.Bucket.Endpoint)
	if err != nil {
		return "", err
	}
	var cj backupCronJob
	if err := e.Kube.Get(ctx, cronJobPath(p.Namespace, cronJobName(p)), &cj); err != nil {
		return "", err
	}
	major, err := strconv.Atoi(cj.Metadata.Annotations[majorAnnotation])
	if err != nil || major < minMajor {
		return "", errors.New("the database's version is not known yet")
	}
	name := protocol.DrillJobPrefix + p.Name + "-" + strconv.FormatInt(e.now().Unix(), 36)
	body, err := json.Marshal(e.drillObject(p, name, cj, major, place, keys))
	if err != nil {
		return "", err
	}
	path := "/apis/batch/v1/namespaces/" + kube.Seg(p.Namespace) + "/jobs"
	if _, err := e.Kube.Send(ctx, http.MethodPost, path, "application/json", body, 1<<20); err != nil {
		return "", err
	}
	e.sweepDrills(ctx, p.ID)
	return "job/" + name + " started", nil
}

// sweepDrills deletes the tried restores but the last few: no CronJob
// does, as these are nobody's schedule.
func (e *Executor) sweepDrills(ctx context.Context, id string) {
	jobs, err := listBackups[backupJobObject](ctx, e, "/apis/batch/v1", "jobs", backupJobLabel+"="+drillJob+","+backupOfLabel+"="+id)
	if err != nil {
		return
	}
	slices.SortFunc(jobs, func(a, b backupJobObject) int {
		return b.Metadata.CreationTimestamp.Compare(a.Metadata.CreationTimestamp)
	})
	for i, j := range jobs {
		if state, _, _ := j.ended(); i >= keepDrills && state != "running" {
			path := "/apis/batch/v1/namespaces/" + kube.Seg(j.Metadata.Namespace) + "/jobs/" + kube.Seg(j.Metadata.Name) + "?propagationPolicy=Background"
			_, _ = e.Kube.Send(ctx, http.MethodDelete, path, "", nil, 1<<20)
		}
	}
}

// ---------------------------------------------------------------- objects

// literal is a value as it is: Kubernetes puts variables in where a value
// says $(NAME), and one could be a password.
func literal(name, value string) map[string]any {
	return map[string]any{"name": name, "value": strings.ReplaceAll(value, "$", "$$")}
}

func fromSecret(name, secret, key string, optional bool) map[string]any {
	ref := map[string]any{"name": secret, "key": key}
	if optional {
		ref["optional"] = true
	}
	return map[string]any{"name": name, "valueFrom": map[string]any{"secretKeyRef": ref}}
}

func (e *Executor) postgresImage(major int) string {
	image := e.PostgresImage
	if image == "" {
		image = DefaultPostgresImage
	}
	return strings.ReplaceAll(image, "{major}", strconv.Itoa(major))
}

// bucketEnv is what the image's own part of the work is set up with.
func bucketEnv(p protocol.BackupPlan, keys *bucketKeys) []map[string]any {
	b := p.Bucket
	return []map[string]any{
		literal(backup.EnvEndpoint, b.Endpoint),
		literal(backup.EnvRegion, b.Region),
		literal(backup.EnvBucket, b.Bucket),
		literal(backup.EnvPrefix, b.Prefix),
		literal(backup.EnvPathStyle, strconv.FormatBool(b.PathStyle)),
		literal(backup.EnvDir, p.Dir),
		literal(backup.EnvKeepDays, strconv.Itoa(p.KeepDays)),
		fromSecret(backup.EnvAccessKey, b.Secret, keys.accessName, false),
		fromSecret(backup.EnvSecretKey, b.Secret, keys.secretName, false),
		fromSecret(backup.EnvCA, b.Secret, "ca.crt", true),
	}
}

func backupLabels(p protocol.BackupPlan, job string) map[string]string {
	return map[string]string{"app.kubernetes.io/name": "kartal-" + job, managedByLabel: managedBy, backupOfLabel: p.ID, backupJobLabel: job}
}

type mount struct{ volume, path, sub string }

func backupContainer(name, image string, command []string, env []map[string]any, memory string, mounts ...mount) map[string]any {
	vm := make([]map[string]any, len(mounts))
	for i, m := range mounts {
		vm[i] = map[string]any{"name": m.volume, "mountPath": m.path}
		if m.sub != "" {
			vm[i]["subPath"], vm[i]["readOnly"] = m.sub, true
		}
	}
	return map[string]any{
		"name":            name,
		"image":           image,
		"imagePullPolicy": "IfNotPresent",
		"command":         command,
		"env":             env,
		"volumeMounts":    vm,
		// What a container that failed said last tells why.
		"terminationMessagePolicy": "FallbackToLogsOnError",
		"resources": map[string]any{
			"requests": map[string]string{"cpu": "50m", "memory": "64Mi"},
			"limits":   map[string]string{"cpu": "1", "memory": memory},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"readOnlyRootFilesystem":   true,
			"capabilities":             map[string]any{"drop": []string{"ALL"}},
		},
	}
}

func disk(name string, gb int) map[string]any {
	return map[string]any{"name": name, "emptyDir": map[string]any{"sizeLimit": strconv.Itoa(gb) + "Gi"}}
}

func backupPod(labels map[string]string, place netCheckImage, volumes, first, then []map[string]any) map[string]any {
	spec := map[string]any{
		"restartPolicy":                "Never",
		"automountServiceAccountToken": false,
		"enableServiceLinks":           false,
		"securityContext": map[string]any{
			"runAsNonRoot": true, "runAsUser": backup.UID, "runAsGroup": backup.UID, "fsGroup": backup.UID,
			"seccompProfile": map[string]string{"type": "RuntimeDefault"},
		},
		"volumes":        volumes,
		"initContainers": first,
		"containers":     then,
	}
	if len(place.pullSecrets) > 0 {
		var secrets []map[string]string
		for _, s := range place.pullSecrets {
			secrets = append(secrets, map[string]string{"name": s})
		}
		spec["imagePullSecrets"] = secrets
	}
	return map[string]any{"metadata": map[string]any{"labels": labels}, "spec": spec}
}

// backupObject is a plan's CronJob.
func (e *Executor) backupObject(p protocol.BackupPlan, major int, place netCheckImage, keys *bucketKeys) map[string]any {
	labels := backupLabels(p, backupJob)
	dump := backupContainer("dump", e.postgresImage(major), []string{
		// The database is named by PGDATABASE: as an argument, a name with
		// a "=" in it would be read as settings of the connection.
		"pg_dump", "--format=custom", "--no-password", "--lock-wait-timeout=60000", "--file=" + backup.Dir + "/" + backup.DumpFile,
	}, []map[string]any{
		literal("PGHOST", p.Service+"."+p.Namespace+".svc"),
		literal("PGPORT", strconv.Itoa(p.Port)),
		literal("PGDATABASE", p.Database),
		literal("PGSSLMODE", p.TLS),
		literal("PGCONNECT_TIMEOUT", "30"),
		literal("PGAPPNAME", "kartal-backup"),
		literal("HOME", backup.Dir),
		literal("PGUSER", p.User),
		fromSecret("PGPASSWORD", p.Secret, p.PasswordKey, false),
	}, "1Gi", mount{volume: "backup", path: backup.Dir})
	upload := backupContainer("upload", place.image, []string{AgentBinary, "db-upload"}, bucketEnv(p, keys), "256Mi", mount{volume: "backup", path: backup.Dir})
	return map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "CronJob",
		"metadata":   map[string]any{"name": cronJobName(p), "namespace": p.Namespace, "labels": labels},
		"spec": map[string]any{
			"schedule":                   fmt.Sprintf("%d %d * * *", p.Minute, p.Hour),
			"timeZone":                   p.TimeZone,
			"suspend":                    p.Paused,
			"concurrencyPolicy":          "Forbid",
			"startingDeadlineSeconds":    2 * 60 * 60,
			"successfulJobsHistoryLimit": 5,
			"failedJobsHistoryLimit":     3,
			"jobTemplate": map[string]any{
				"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{
					"backoffLimit":          1,
					"activeDeadlineSeconds": backupDeadline,
					"template": backupPod(labels, place, []map[string]any{disk("backup", p.MaxGB)},
						[]map[string]any{dump}, []map[string]any{upload}),
				},
			},
		},
	}
}

// drillScript restores the dump into a new server that listens on no
// network, counts what came back and says so. Nothing that anyone typed
// is part of it. Roles are not in a dump: what is refused for the lack of
// one is not the backup's fault.
const drillScript = `set -eu
umask 077
export PGDATA=/data/pg PGHOST=/data PGUSER=postgres
cleanup() {
  pg_ctl -m immediate stop >/dev/null 2>&1 || true
  rm -rf /data/* /backup/dump
}
trap cleanup EXIT
say() { printf '%s\n' "$*" >/dev/termination-log; printf '%s\n' "$*"; }
want=$(pg_restore --list /backup/dump | grep -c ' TABLE DATA ' || true)
initdb --username=postgres --auth=trust --encoding=UTF8 --locale=C >/data/init 2>&1 || { say "initdb: $(tail -n 3 /data/init)"; exit 1; }
pg_ctl -w -t 120 -l /data/log -o "-c listen_addresses= -c unix_socket_directories=/data -c fsync=off -c full_page_writes=off -c max_connections=20" start >/dev/null 2>&1 \
  || { say "the server for the restore did not start: $(tail -n 3 /data/log)"; exit 1; }
createdb --template=template0 restored
pg_restore --no-owner --no-privileges --no-publications --no-subscriptions --dbname=restored /backup/dump 2>/data/errors || true
grep '^pg_restore: error' /data/errors | grep -v 'role ".*" does not exist' >/data/wrong || true
if [ -s /data/wrong ]; then
  say "$(wc -l </data/wrong | tr -d ' ') errors while restoring: $(head -n 3 /data/wrong | cut -c1-300)"
  exit 1
fi
psql -AtXq -v ON_ERROR_STOP=1 -d restored >/data/tables <<'SQL'
select count(*) from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind = 'r' and n.nspname <> 'information_schema' and n.nspname !~ '^pg_';
SQL
psql -AtXq -v ON_ERROR_STOP=1 -d restored >/data/counts <<'SQL'
select format('select count(*) from only %I.%I', n.nspname, c.relname) from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind = 'r' and n.nspname <> 'information_schema' and n.nspname !~ '^pg_' \gexec
SQL
tables=$(cat /data/tables)
rows=$(awk '{ n += $1 } END { printf "%.0f", n + 0 }' /data/counts)
if [ "$tables" -lt "$want" ]; then
  say "only $tables of the backup's $want tables came back"
  exit 1
fi
say "{\"tables\":$tables,\"rows\":$rows}"
`

// drillObject is the Job of a tried restore. The CronJob owns it without
// controlling it: it is deleted with the CronJob, and is not counted among
// its backups.
func (e *Executor) drillObject(p protocol.BackupPlan, name string, owner backupCronJob, major int, place netCheckImage, keys *bucketKeys) map[string]any {
	labels := backupLabels(p, drillJob)
	download := backupContainer("download", place.image, []string{AgentBinary, "db-download"}, bucketEnv(p, keys), "256Mi", mount{volume: "backup", path: backup.Dir})
	restore := backupContainer("restore", e.postgresImage(major), []string{"sh", "-c", drillScript},
		[]map[string]any{literal("HOME", "/data")}, "2Gi",
		mount{volume: "backup", path: backup.Dir}, mount{volume: "data", path: "/data"}, mount{volume: "tmp", path: "/tmp"},
		// The pod's user has a name: initdb looks it up.
		mount{volume: "backup", path: "/etc/passwd", sub: backup.PasswdFile})
	return map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata": map[string]any{"name": name, "namespace": p.Namespace, "labels": labels,
			"ownerReferences": []map[string]any{{"apiVersion": "batch/v1", "kind": "CronJob", "name": owner.Metadata.Name, "uid": owner.Metadata.UID}}},
		"spec": map[string]any{
			"backoffLimit":          0,
			"activeDeadlineSeconds": backupDeadline,
			"template": backupPod(labels, place, []map[string]any{disk("backup", p.MaxGB), disk("data", 5*p.MaxGB), disk("tmp", 1)},
				[]map[string]any{download}, []map[string]any{restore}),
		},
	}
}

// ---------------------------------------------------------------- results

type backupResult struct {
	protocol.BackupResult
	drill bool
}

// backupResults reads what the backups and the tried restores did, by the
// database's ID, newest first.
func (e *Executor) backupResults(ctx context.Context) (map[string][]backupResult, error) {
	jobs, err := listBackups[backupJobObject](ctx, e, "/apis/batch/v1", "jobs", backupOfLabel)
	if err != nil {
		return nil, fmt.Errorf("listing the backups' Jobs: %w", err)
	}
	pods, err := listBackups[kube.Pod](ctx, e, "/api/v1", "pods", backupOfLabel)
	if err != nil {
		return nil, fmt.Errorf("listing the backups' pods: %w", err)
	}
	// A Job's last pod: an earlier one failed.
	last := map[string]kube.Pod{}
	for _, p := range pods {
		for _, o := range p.Metadata.OwnerReferences {
			key := p.Metadata.Namespace + "/" + o.Name
			if q, ok := last[key]; o.Kind == "Job" && (!ok || p.Metadata.CreationTimestamp.After(q.Metadata.CreationTimestamp)) {
				last[key] = p
			}
		}
	}
	out := map[string][]backupResult{}
	for _, j := range jobs {
		r := backupResult{drill: j.Metadata.Labels[backupJobLabel] == drillJob}
		r.Job, r.Started = j.Metadata.Name, j.Metadata.CreationTimestamp
		r.Manual = j.Metadata.Annotations["cronjob.kubernetes.io/instantiate"] == "manual"
		r.State, r.Detail, r.Finished = j.ended()
		if p, ok := last[j.Metadata.Namespace+"/"+j.Metadata.Name]; ok {
			readBackupPod(p, &r.BackupResult)
		}
		id := j.Metadata.Labels[backupOfLabel]
		out[id] = append(out[id], r)
	}
	for _, rs := range out {
		slices.SortFunc(rs, func(a, b backupResult) int {
			return cmp.Or(b.Started.Compare(a.Started), strings.Compare(b.Job, a.Job))
		})
	}
	return out, nil
}

// readBackupPod adds what a Job's pod says: its containers' last words are
// what they did (backup.Report), or why one failed.
func readBackupPod(p kube.Pod, r *protocol.BackupResult) {
	steps := append(slices.Clone(p.Status.InitContainerStatuses), p.Status.ContainerStatuses...)
	for _, c := range steps {
		if t := c.State.Terminated; t != nil && t.ExitCode == 0 {
			var said backup.Report
			// pg_dump says nothing when it works.
			if json.Unmarshal([]byte(t.Message), &said) != nil {
				continue
			}
			if said.Key != "" {
				r.Key, r.Bytes, r.Kept, r.KeptBytes = said.Key, said.Bytes, said.Kept, said.KeptBytes
			}
			if r.State == "done" && said.Note != "" {
				r.Detail = said.Note
			}
			r.Tables, r.Rows = max(r.Tables, said.Tables), max(r.Rows, said.Rows)
		}
	}
	if r.State == "done" {
		return
	}
	// The first step that is not done says what it waits for, or why it
	// failed; and the pod, when its node put it out.
	for _, c := range steps {
		s := c.State
		switch {
		case s.Terminated != nil && s.Terminated.ExitCode != 0:
			why := strings.TrimSpace(s.Terminated.Message)
			if why == "" {
				why = fmt.Sprintf("%s (exit code %d)", s.Terminated.Reason, s.Terminated.ExitCode)
			}
			r.Detail = c.Name + ": " + why
		case s.Waiting != nil && s.Waiting.Reason != "PodInitializing" && s.Waiting.Reason != "ContainerCreating":
			r.Detail = c.Name + ": " + strings.TrimSpace(s.Waiting.Reason+" "+s.Waiting.Message)
		default:
			continue
		}
		break
	}
	if p.Status.Reason != "" {
		r.Detail = strings.TrimSpace(p.Status.Reason + ": " + p.Status.Message)
	}
	if len(r.Detail) > 1000 {
		// The end of a log says more than its start.
		r.Detail = "… " + strings.ToValidUTF8(r.Detail[len(r.Detail)-1000:], "")
	}
}
