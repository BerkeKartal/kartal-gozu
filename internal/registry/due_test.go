package registry

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
)

// ran is how many jobs of a kind the schedules started.
func (e *env) ran(kind string) (n int) {
	for _, j := range e.db.Jobs(0) {
		if j.Kind == kind && j.By == ScheduledBy {
			n++
		}
	}
	return n
}

// A dry run someone started is under way when the night's collection is
// due: it is not what the schedule is for, which runs once it is over.
func TestAScheduleWaitsForADryRun(t *testing.T) {
	e := newEnv(t)
	for _, sc := range defaultSchedules {
		sc.Since = time.Now()
		if err := e.db.SetSchedule(sc, ""); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(25 * time.Hour)
	e.reg.now = func() time.Time { return later }
	e.reg.gcMu.Lock() // what a collection waits for
	try, err := e.reg.StartJob(JobGC, true, "", "ayse")
	if err != nil {
		t.Fatal(err)
	}
	e.reg.RunDue()
	if n := e.ran(JobGC); n != 0 {
		t.Fatalf("%d collections beside a dry run", n)
	}
	e.reg.gcMu.Unlock()
	e.wait(try.ID)
	e.reg.RunDue()
	if n := e.ran(JobGC); n != 1 {
		t.Errorf("after the dry run: %d collections, want 1", n)
	}
	for _, j := range e.db.Jobs(0) {
		e.wait(j.ID)
	}

	// A real one started by hand is what the schedule is for: it does not
	// run again right after it.
	later = later.Add(24 * time.Hour)
	e.reg.gcMu.Lock()
	real, err := e.reg.StartJob(JobGC, false, "", "ayse")
	if err != nil {
		t.Fatal(err)
	}
	e.reg.RunDue()
	e.reg.gcMu.Unlock()
	e.wait(real.ID)
	e.reg.RunDue()
	if n := e.ran(JobGC); n != 1 {
		t.Errorf("after a real one by hand: %d collections, want still 1", n)
	}
	for _, j := range e.db.Jobs(0) {
		e.wait(j.ID)
	}
}

// A check that cannot ask an S3 store about its blobs did not find them.
func TestVerifyOfAStoreThatCannotBeReached(t *testing.T) {
	e := newStoresEnv(t)
	fake := s3test.New(t)
	if a := e.do("POST", "/admin/v1/stores", "admin-secret", []byte(`{"name":"minio","kind":"s3","endpoint":"`+fake.URL+`","bucket":"kartal","accessKey":"`+
		fake.Access+`","secretKey":"`+fake.Secret+`","pathStyle":true}`)); a.code != 201 {
		t.Fatalf("an S3 store: %d %s", a.code, a.body)
	}
	if a := e.do("POST", "/admin/v1/projects", "admin-secret", []byte(`{"name":"cloud","store":"minio"}`)); a.code != 201 {
		t.Fatal(a.code)
	}
	e.pushImage("cloud/web", "1", e.token("root", "repository:cloud/web:pull,push"), "amd64")
	fake.Do(func(f *s3test.Fake) { f.Access = "changed" })
	asked := len(fake.Requests())
	j, err := e.reg.StartJob(JobVerify, false, "", "root")
	if err != nil {
		t.Fatal(err)
	}
	j = e.wait(j.ID)
	if j.Status != meta.JobFailed || j.Alarm != "" || !strings.Contains(j.Error, "could not be checked: minio") || !strings.Contains(j.Summary, "not checked: minio") {
		t.Errorf("a store whose keys changed: %q, error %q", j.Summary, j.Error)
	}
	if n := len(fake.Requests()) - asked; n > 1 {
		t.Errorf("asked %d times, one after the other", n)
	}
	rep, err := e.reg.Verify(context.Background(), "root")
	if err != nil || rep.OK() || strings.Join(rep.Stores, ",") != meta.DefaultStore || len(rep.NotRead) != 0 || len(rep.Failed) != 1 {
		t.Errorf("the report: %+v %v", rep, err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, err := e.reg.Verify(ctx, "root"); err == nil {
		t.Error("a check that was stopped ended well")
	}
}

// Harbor's events say whether a job was started by hand.
func TestHarborEventsOfScheduledJobs(t *testing.T) {
	now := time.Now()
	for by, want := range map[string]string{ScheduledBy: "SCHEDULED", "ayse": "MANUAL"} {
		job := &meta.Job{Status: meta.JobDone, By: by, Finished: &now}
		for kind, part := range map[string]string{HookReplication: "replication", HookRetention: "retention"} {
			data := harborEvent("registry.example.org", "https://registry.example.org", hookEvent{Type: kind, Project: "shop", Job: job})["event_data"].(map[string]any)
			if got := data[part].(map[string]any)["trigger_type"]; got != want {
				t.Errorf("%s by %s: %v, want %s", part, by, got, want)
			}
		}
	}
}

// Of a run that copies thousands, what failed is in its report.
func TestReportOfManyImages(t *testing.T) {
	var r ReplicationReport
	for i := range 1000 {
		it := ReplicationItem{From: "a:" + itoa(i), Result: itemCopied}
		if i%300 == 299 {
			it.Result = itemFailed
		}
		r.note(it)
	}
	failed := 0
	for _, it := range r.Items {
		if it.Result == itemFailed {
			failed++
		}
	}
	if failed != 3 || len(r.Items) != maxItems {
		t.Errorf("%d items, %d failed", len(r.Items), failed)
	}
	for range 2 * maxItems {
		r.note(ReplicationItem{Result: itemFailed})
	}
	if len(r.Items) != maxItems {
		t.Errorf("%d items", len(r.Items))
	}
}
