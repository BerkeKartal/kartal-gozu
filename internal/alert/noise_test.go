package alert

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// How a pod that runs once ended is a CI job's result, or its Job's: no
// problem of the cluster. That it cannot start, or was thrown out, is.
func TestRunsOnceAreTheirStartersToTell(t *testing.T) {
	m := NewManager(time.Hour, nil)
	pod := func(name, phase, reason, owner string, once bool) protocol.Pod {
		return protocol.Pod{Namespace: "ci", Name: name, Phase: phase, Reason: reason, Owner: owner, RunsOnce: once}
	}
	m.Observe("prod", &protocol.Snapshot{Pods: []protocol.Pod{
		pod("build-running", "Running", "Error", "", true),
		pod("build-failed", "Failed", "Error", "", true),
		pod("build-init", "Pending", "Init:Error", "", true),
		pod("job", "Running", "Error", "Job/import", true),
		pod("no-image", "Pending", "ImagePullBackOff", "", true),
		pod("evicted", "Failed", "Evicted", "", true),
		pod("oom", "Failed", "OOMKilled", "", true),
		pod("task", "Failed", "Error", "TaskRun/build", true),
		pod("web", "Running", "Error", "Deployment/web", false),
		pod("alone", "Running", "Error", "", false),
	}}, time.Now())
	got := map[string]bool{}
	for _, a := range m.State().Active {
		got[a.Object] = true
	}
	for _, want := range []string{"no-image", "evicted", "oom", "task", "web", "alone"} {
		if !got[want] {
			t.Errorf("%s is not told of", want)
		}
		delete(got, want)
	}
	if len(got) > 0 {
		t.Errorf("told of: %v", got)
	}
}

// A crash loop runs between two crashes, which ends nothing: people hear of
// it once, and of its end once it has run for a while, or is gone.
func TestCrashLoopIsToldOnce(t *testing.T) {
	rec := &recorder{}
	m := NewManager(time.Minute, nil, rec)
	m.AfterCritical = 30 * time.Second
	start := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	at := start
	crashed := start
	look := func(after time.Duration, looping bool) {
		at = at.Add(after)
		c := crashed
		p := protocol.Pod{Namespace: "shop", Name: "web-1", Owner: "Deployment/web", Phase: "Running", Restarts: 5, LastTerminatedAt: &c}
		w := protocol.Workload{Kind: "Deployment", Namespace: "shop", Name: "web", Desired: 1, Ready: 1}
		if looping {
			p.Reason, w.Ready = "CrashLoopBackOff", 0
		}
		m.Observe("prod", &protocol.Snapshot{Pods: []protocol.Pod{p}, Workloads: []protocol.Workload{w}}, at)
	}
	for range 4 {
		crashed = at
		look(15*time.Second, true)
		look(4*time.Minute, true)
		look(30*time.Second, false) // it runs, until it crashes again
	}
	sent := rec.wait(t, 1)
	if len(sent) != 1 || len(sent[0].Firing) != 2 || len(sent[0].Resolved) != 0 {
		t.Fatalf("%d messages: %+v", len(sent), sent)
	}
	look(9*time.Minute, false)
	if sent = rec.wait(t, 2); len(sent) != 2 || len(sent[1].Resolved) != 2 || len(sent[1].Firing) != 0 {
		t.Fatalf("once it is well: %+v", sent)
	}
	// A crash or two that nobody was told of end at once.
	crashed = at
	look(15*time.Second, true)
	look(15*time.Second, false)
	if n := len(m.State().Active); n != 0 {
		t.Errorf("%d alerts after a crash", n)
	}
	// Told of again; a new pod in its place ends it, however short ago the
	// old one crashed.
	look(15*time.Second, true)
	look(2*time.Minute, true)
	at = at.Add(15 * time.Second)
	m.Observe("prod", &protocol.Snapshot{Pods: []protocol.Pod{{Namespace: "shop", Name: "web-2", Owner: "Deployment/web", Phase: "Running"}},
		Workloads: []protocol.Workload{{Kind: "Deployment", Namespace: "shop", Name: "web", Desired: 1, Ready: 1}}}, at)
	if sent = rec.wait(t, 4); len(sent) != 4 || len(sent[3].Resolved) != 2 || len(m.State().Active) != 0 {
		t.Errorf("replaced: %+v", sent)
	}
}

// The alerts of a repository's images that an earlier version kept are one
// now, and nobody hears that they ended.
func TestVulnerableImagesOfAnEarlierVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.json")
	os.WriteFile(path, []byte(`{"active":[
		{"cluster":"","kind":"RegistryVulnerableRunning","severity":"warning","object":"team-a/web@0509d1f3a739","since":"2026-12-01T00:00:00Z","notified":true},
		{"cluster":"","kind":"RegistryVulnerableRunning","severity":"warning","object":"team-a/web@b4acd313d8fd","since":"2026-12-02T00:00:00Z","notified":false}]}`), 0o600)
	rec := &recorder{}
	m := NewManager(time.Minute, nil, rec)
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if err := m.Restore(path, nil, now); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		m.ObserveRegistry([]Alert{{Kind: RegistryVulnerableRunning, Severity: warning, Object: "team-a/web"}}, now.Add(time.Duration(i)*time.Minute))
	}
	if st := m.State(); len(st.Active) != 1 || !st.Active[0].Notified || st.Active[0].Since.Day() != 1 || len(rec.wait(t, 0)) != 0 {
		t.Errorf("%+v, %d sent", st.Active, len(rec.wait(t, 0)))
	}
}
