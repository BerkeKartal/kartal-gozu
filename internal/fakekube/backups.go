package fakekube

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The CronJobs and Jobs of the databases' backups are kept, unlike what
// else is changed here, and Jobs end after BackupTakes as if their pods
// had run.

type backupObj struct {
	resource, ns, name string
	obj                map[string]any
	at                 time.Time
	// failed says why the Job fails: a container and what it said last.
	failed *[2]string
}

func (o *backupObj) meta() map[string]any {
	md, _ := o.obj["metadata"].(map[string]any)
	return md
}

func (o *backupObj) labels() map[string]any {
	l, _ := o.meta()["labels"].(map[string]any)
	return l
}

// PutSecret adds a Secret, with labels, that is read whole.
func (f *Server) PutSecret(ns, name string, labels map[string]string, data map[string]string) {
	f.PutAnnotatedSecret(ns, name, labels, nil, data)
}

// PutAnnotatedSecret adds a Secret with annotations too.
func (f *Server) PutAnnotatedSecret(ns, name string, labels, annotations, data map[string]string) {
	raw := map[string][]byte{}
	for k, v := range data {
		raw[k] = []byte(v)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets == nil {
		f.secrets = map[string]map[string]any{}
	}
	f.secrets[ns+"/"+name] = map[string]any{"kind": "Secret", "apiVersion": "v1", "type": "Opaque",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": labels, "annotations": annotations}, "data": raw}
}

// FailJobs makes the Jobs made for backups from now on fail: container
// says why. An empty container has them work again.
func (f *Server) FailJobs(container, why string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobsFail = nil
	if container != "" {
		f.jobsFail = &[2]string{container, why}
	}
}

// Backups are the backups' objects of a resource ("cronjobs", "jobs"), as
// they were made, by namespace/name.
func (f *Server) Backups(resource string) map[string]map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]map[string]any{}
	for _, o := range f.backups {
		if o.resource == resource {
			out[o.ns+"/"+o.name] = o.obj
		}
	}
	return out
}

func (f *Server) findBackup(resource, ns, name string) int {
	return slices.IndexFunc(f.backups, func(o *backupObj) bool { return o.resource == resource && o.ns == ns && o.name == name })
}

// batchPath takes apart a path of a CronJob, a Job, a pod or a Secret, or of
// a list of them.
func batchPath(p string) (resource, ns, name string, ok bool) {
	rest, ok := strings.CutPrefix(p, "/apis/batch/v1/")
	if !ok {
		if rest, ok = strings.CutPrefix(p, "/api/v1/"); !ok {
			return "", "", "", false
		}
	}
	parts := strings.Split(rest, "/")
	if parts[0] == "namespaces" && len(parts) > 2 {
		ns, parts = parts[1], parts[2:]
	}
	switch {
	case len(parts) > 2 || !slices.Contains([]string{"cronjobs", "jobs", "pods", "secrets"}, parts[0]):
		return "", "", "", false
	case len(parts) == 2:
		name = parts[1]
	}
	return parts[0], ns, name, true
}

// serveBackups answers what is asked of the backups' objects.
func (f *Server) serveBackups(w http.ResponseWriter, r *http.Request) bool {
	resource, ns, name, ok := batchPath(r.URL.Path)
	if !ok {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if resource == "secrets" {
		sec := f.secrets[ns+"/"+name]
		if r.Method != http.MethodGet || sec == nil {
			return false
		}
		json.NewEncoder(w).Encode(sec)
		return true
	}
	note := func(b []byte) {
		f.patches = append(f.patches, Patch{Method: r.Method, Path: r.URL.RequestURI(), ContentType: r.Header.Get("Content-Type"), Body: string(b)})
	}
	sel := r.URL.Query().Get("labelSelector")
	switch {
	case r.Method == http.MethodGet && name == "" && strings.Contains(sel, "managed-by=kartal-gozu"):
		var items []string
		for _, o := range f.backups {
			if ns != "" && o.ns != ns {
				continue
			}
			var b []byte
			switch {
			case resource == "pods" && o.resource == "jobs":
				b, _ = json.Marshal(f.jobPod(o))
			case resource == "jobs" && o.resource == "jobs":
				b, _ = json.Marshal(f.jobNow(o))
			case resource == o.resource:
				b, _ = json.Marshal(o.obj)
			default:
				continue
			}
			if selected(o.labels(), sel) {
				items = append(items, string(b))
			}
		}
		io.WriteString(w, list(items...))
		return true
	case r.Method == http.MethodGet && name != "":
		i := f.findBackup(resource, ns, name)
		if i < 0 {
			return false
		}
		o := f.backups[i].obj
		if resource == "jobs" {
			o = f.jobNow(f.backups[i])
		}
		json.NewEncoder(w).Encode(o)
		return true
	case r.Method == http.MethodPatch && resource == "cronjobs" && strings.Contains(r.Header.Get("Content-Type"), "apply-patch"):
		b, _ := io.ReadAll(r.Body)
		note(b)
		var obj map[string]any
		if json.Unmarshal(b, &obj) != nil || r.URL.Query().Get("fieldManager") == "" {
			writeStatus(w, http.StatusBadRequest, "BadRequest", "not an object to apply")
			return true
		}
		o := &backupObj{resource: resource, ns: ns, name: name, obj: obj, at: time.Now()}
		o.meta()["uid"], o.meta()["creationTimestamp"] = "uid-"+ns+"-"+name, o.at.UTC().Format(time.RFC3339)
		if i := f.findBackup(resource, ns, name); i >= 0 {
			o.at = f.backups[i].at
			o.meta()["creationTimestamp"] = f.backups[i].meta()["creationTimestamp"]
			f.backups[i] = o
		} else {
			f.backups = append(f.backups, o)
			if f.Live {
				f.pastBackups(o)
			}
		}
		json.NewEncoder(w).Encode(obj)
		return true
	case r.Method == http.MethodPost && resource == "jobs" && name == "":
		b, _ := io.ReadAll(r.Body)
		var obj map[string]any
		json.Unmarshal(b, &obj)
		o := &backupObj{resource: resource, ns: ns, obj: obj, at: time.Now(), failed: f.jobsFail}
		if o.labels()["app.kubernetes.io/managed-by"] != "kartal-gozu" {
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			return false
		}
		note(b)
		o.name, _ = o.meta()["name"].(string)
		if f.findBackup(resource, ns, o.name) >= 0 {
			writeStatus(w, http.StatusConflict, "AlreadyExists", o.name+" already exists")
			return true
		}
		o.meta()["creationTimestamp"] = o.at.UTC().Format(time.RFC3339)
		f.backups = append(f.backups, o)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(obj)
		return true
	case r.Method == http.MethodDelete && name != "":
		if f.findBackup(resource, ns, name) < 0 {
			return false
		}
		note(nil)
		f.backups = slices.DeleteFunc(f.backups, func(o *backupObj) bool {
			if o.ns == ns && o.resource == resource && o.name == name {
				return true
			}
			refs, _ := json.Marshal(o.meta()["ownerReferences"])
			return resource == "cronjobs" && o.resource == "jobs" && o.ns == ns && strings.Contains(string(refs), `"name":"`+name+`"`)
		})
		io.WriteString(w, "{}")
		return true
	}
	return false
}

func selected(labels map[string]any, selector string) bool {
	for _, part := range strings.Split(selector, ",") {
		k, v, eq := strings.Cut(part, "=")
		if has, ok := labels[k]; !ok || eq && has != v {
			return false
		}
	}
	return true
}

// backupItems are the CronJobs or Jobs of backups, for the plain lists.
func (f *Server) backupItems(resource string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, o := range f.backups {
		if o.resource != resource {
			continue
		}
		obj := o.obj
		if resource == "jobs" {
			obj = f.jobNow(o)
		}
		b, _ := json.Marshal(obj)
		out = append(out, string(b))
	}
	return out
}

// jobNow is a Job with the status it has by now.
func (f *Server) jobNow(o *backupObj) map[string]any {
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	st := map[string]any{"startTime": stamp(o.at)}
	if end := o.at.Add(f.BackupTakes); !time.Now().Before(end) {
		if o.failed != nil {
			st["failed"] = 1
			st["conditions"] = []map[string]any{{"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded", "lastTransitionTime": stamp(end)}}
		} else {
			st["succeeded"], st["completionTime"] = 1, stamp(end)
			st["conditions"] = []map[string]any{{"type": "Complete", "status": "True", "lastTransitionTime": stamp(end)}}
		}
	} else {
		st["active"] = 1
	}
	out := map[string]any{"status": st}
	for k, v := range o.obj {
		if k != "status" {
			out[k] = v
		}
	}
	return out
}

// jobPod is the pod of a Job, with what its containers said last.
func (f *Server) jobPod(o *backupObj) map[string]any {
	var job struct {
		Spec struct {
			Template struct {
				Spec struct {
					InitContainers, Containers []struct {
						Name string
						Env  []struct{ Name, Value string }
					}
				}
			}
		}
	}
	b, _ := json.Marshal(o.obj)
	json.Unmarshal(b, &job)
	spec := job.Spec.Template.Spec
	dir := ""
	for _, c := range append(spec.InitContainers, spec.Containers...) {
		for _, e := range c.Env {
			if e.Name == "KARTAL_BACKUP_DIR" {
				dir = e.Value
			}
		}
	}
	h := fnv.New32a()
	io.WriteString(h, dir)
	// A few GB, a little more each day.
	size := int64(h.Sum32()%3000+200)<<20 + o.at.Unix()/86400%400*(6<<20)
	report := func(container string) string {
		key := fmt.Sprintf(`"key":"%s/%s.dump","bytes":%d`, dir, o.at.UTC().Format("20060102T150405Z"), size)
		switch container {
		case "upload":
			return fmt.Sprintf(`{%s,"kept":14,"keptBytes":%d}`, key, size*14-14*13/2*(6<<20))
		case "download":
			return "{" + key + "}"
		case "restore":
			return fmt.Sprintf(`{"tables":%d,"rows":%d}`, h.Sum32()%80+12, size/310)
		}
		return ""
	}
	ended := !time.Now().Before(o.at.Add(f.BackupTakes))
	status := map[string]any{"phase": "Running"}
	broke := false
	states := func(names []string) []map[string]any {
		var out []map[string]any
		for _, n := range names {
			state := map[string]any{"terminated": map[string]any{"exitCode": 0, "reason": "Completed", "message": report(n)}}
			switch {
			case broke || !ended && n != "dump" && n != "download":
				state = map[string]any{"waiting": map[string]any{"reason": "PodInitializing"}}
			case !ended:
				state = map[string]any{"running": map[string]any{}}
			case o.failed != nil && o.failed[0] == n:
				broke = true
				state = map[string]any{"terminated": map[string]any{"exitCode": 1, "reason": "Error", "message": o.failed[1]}}
			}
			out = append(out, map[string]any{"name": n, "state": state})
		}
		return out
	}
	var first, then []string
	for _, c := range spec.InitContainers {
		first = append(first, c.Name)
	}
	for _, c := range spec.Containers {
		then = append(then, c.Name)
	}
	status["initContainerStatuses"], status["containerStatuses"] = states(first), states(then)
	return map[string]any{"metadata": map[string]any{"name": o.name + "-x", "namespace": o.ns, "labels": o.labels(),
		"creationTimestamp": o.meta()["creationTimestamp"], "ownerReferences": []map[string]any{{"kind": "Job", "name": o.name, "controller": true}}},
		"status": status}
}

// pastBackups gives a CronJob the Jobs of the last days, as if it had been
// there: the last one failed for a database whose name says so.
func (f *Server) pastBackups(cron *backupObj) {
	b, _ := json.Marshal(cron.obj)
	var cj struct {
		Spec struct {
			JobTemplate struct {
				Metadata map[string]any
				Spec     map[string]any
			}
		}
	}
	json.Unmarshal(b, &cj)
	for day := 5; day > 0; day-- {
		at := time.Now().Add(-time.Duration(day)*24*time.Hour + 9*time.Hour).Truncate(time.Hour)
		name := fmt.Sprintf("%s-%d", cron.name, at.Unix()/60)
		o := &backupObj{resource: "jobs", ns: cron.ns, name: name, at: at, obj: map[string]any{"apiVersion": "batch/v1", "kind": "Job",
			"metadata": map[string]any{"name": name, "namespace": cron.ns, "labels": cron.labels(), "creationTimestamp": at.UTC().Format(time.RFC3339),
				"ownerReferences": []map[string]any{{"kind": "CronJob", "name": cron.name, "controller": true}}},
			"spec": cj.Spec.JobTemplate.Spec}}
		if day < 3 && strings.Contains(cron.name, "legacy") {
			o.failed = &[2]string{"dump", "pg_dump: error: query failed: ERROR:  canceling statement due to lock timeout\npg_dump: detail: Query was: LOCK TABLE public.invoices IN ACCESS SHARE MODE"}
		}
		f.backups = append(f.backups, o)
	}
}
