package api

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/registry"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
)

// What is said of the registry's jobs is what is so: a dry run neither
// puts right what a real run did not do, nor is worth an alert, and what
// was deleted, or switched off, does not alert for good.
func TestRegistryJobAlerts(t *testing.T) {
	e := newRegEnv(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.db.CreateProject(meta.Project{Name: "team-a"}, "root"))
	must(e.db.PutSource(meta.Source{ID: "s1", Name: "old", Kind: "registry", URL: "https://old.example.org"}, "root"))
	for _, r := range []meta.ReplicationRule{{ID: "r1", Name: "base", Enabled: true}, {ID: "r2", Name: "off", Cron: "0 4 * * *"}, {ID: "r4", Name: "by hand"}, {ID: "r3", Name: "gone", Enabled: true}} {
		r.Source, r.Repositories, r.Project = "s1", "**", "team-a"
		must(e.db.PutRule(r, "root"))
	}
	at := time.Now().Add(-time.Hour)
	n := 0
	job := func(j meta.Job) {
		t.Helper()
		n++
		at = at.Add(time.Minute)
		j.ID, j.Started, j.Finished = strings.Repeat("j", n), at, &at
		must(e.db.PutJob(j))
	}
	failed := func(j meta.Job) meta.Job { j.Status, j.Error = meta.JobFailed, "no room"; return j }
	done := func(j meta.Job) meta.Job { j.Status = meta.JobDone; return j }
	job(failed(meta.Job{Kind: registry.JobGC}))
	job(done(meta.Job{Kind: registry.JobGC, DryRun: true}))
	job(failed(meta.Job{Kind: registry.JobRetention, DryRun: true}))
	job(failed(meta.Job{Kind: registry.JobRetention, Project: "team-a"}))
	job(failed(meta.Job{Kind: registry.JobRetention, Project: "deleted"}))
	for _, r := range []string{"r1", "r2", "r3", "r4"} {
		rule, _ := e.db.Rule(r)
		job(failed(meta.Job{Kind: registry.JobReplication, Project: "team-a", Rule: r, RuleName: rule.Name}))
	}
	job(failed(meta.Job{Kind: registry.JobScan})) // and there is no scanner any more
	must(e.db.DeleteRule("r3", "root"))
	var got []string
	for _, a := range e.srv.registryAlerts(context.Background()) {
		if a.Kind != alert.RegistryJobFailed {
			t.Errorf("another alert: %+v", a)
		}
		got = append(got, a.Object)
	}
	sort.Strings(got)
	if s := strings.Join(got, ", "); s != "gc, replication base, replication by hand, retention of team-a" {
		t.Errorf("alerts of: %s", s)
	}
}
