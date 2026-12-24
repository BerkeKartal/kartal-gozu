package changes

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

func snap(web, api protocol.Workload, nodes []protocol.Node, crons []protocol.CronJob) *protocol.Snapshot {
	return &protocol.Snapshot{Workloads: []protocol.Workload{web, api}, Nodes: nodes, CronJobs: crons}
}

func summary(cs []Change) string {
	var s []string
	for _, c := range cs {
		s = append(s, c.Kind+"/"+c.Name+" "+c.What+" "+c.From+">"+c.To)
	}
	sort.Strings(s)
	return strings.Join(s, "; ")
}

func TestObserve(t *testing.T) {
	l := New()
	now := time.Now()
	web := protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "web", Desired: 2, Images: []string{"web:1"}, Generation: 3}
	api := protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "api", Desired: 1, Images: []string{"api:1"}, Generation: 7}
	node := protocol.Node{Name: "n1", Ready: true}
	cron := protocol.CronJob{Namespace: "a", Name: "backup", Schedule: "0 3 * * *"}

	l.Observe("prod", snap(web, api, []protocol.Node{node}, []protocol.CronJob{cron}), now)
	if got := l.Recent(nil, 10); len(got) != 0 {
		t.Fatalf("the first snapshot is only a baseline: %v", summary(got))
	}

	web2, api2, node2, cron2 := web, api, node, cron
	web2.Images, web2.Generation = []string{"web:2"}, 4
	api2.Generation = 8 // a restart: same images and replicas
	node2.Unschedulable = true
	cron2.Suspended = true
	l.Observe("prod", snap(web2, api2, []protocol.Node{node2}, []protocol.CronJob{cron2}), now.Add(time.Minute))
	want := "CronJob/backup suspended >; Deployment/api template >; Deployment/web image web:1>web:2; Node/n1 cordoned >"
	if got := summary(l.Recent(nil, 10)); got != want {
		t.Errorf("changes:\n got %s\nwant %s", got, want)
	}

	// The deployments list failed this time: nothing about them changed.
	failed := snap(protocol.Workload{Kind: "StatefulSet", Namespace: "a", Name: "db"}, protocol.Workload{Kind: "StatefulSet", Namespace: "a", Name: "db2"},
		[]protocol.Node{node2}, []protocol.CronJob{cron2})
	failed.Errors = []string{"deployments: forbidden"}
	l.Observe("prod", failed, now.Add(2*time.Minute))
	// Nor when a part of the report broke down, whichever lists it was of.
	l.Observe("prod", &protocol.Snapshot{Errors: []string{protocol.PartPanicked + ": it failed unexpectedly"}}, now.Add(2*time.Minute))
	if got := summary(l.Recent(func(c Change) bool { return c.Time.After(now.Add(time.Minute)) }, 10)); got != "StatefulSet/db created >; StatefulSet/db2 created >" {
		t.Errorf("after a failed list: %s", got)
	}
	// ... and when it works again, only real changes show.
	web3 := web2
	web3.Desired = 3
	l.Observe("prod", snap(web3, api2, nil, nil), now.Add(3*time.Minute))
	want = "CronJob/backup deleted >; Deployment/web replicas 2>3; Node/n1 deleted >; StatefulSet/db deleted >; StatefulSet/db2 deleted >"
	if got := summary(l.Recent(func(c Change) bool { return c.Time.After(now.Add(2 * time.Minute)) }, 10)); got != want {
		t.Errorf("after recovery:\n got %s\nwant %s", got, want)
	}
	// Clusters are separate, and the newest comes first.
	l.Observe("dev", snap(web, api, nil, nil), now)
	if got := l.Recent(nil, 1); len(got) != 1 || !got[0].Time.Equal(now.Add(3*time.Minute).UTC()) {
		t.Errorf("newest first: %+v", got)
	}
}

// What an agent could not list when the server started was not created
// once it can.
func TestAFirstListThatFailed(t *testing.T) {
	now := time.Now()
	web := protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "web", Desired: 2, Images: []string{"web:1"}}
	api := protocol.Workload{Kind: "Deployment", Namespace: "b", Name: "api", Desired: 1, Images: []string{"api:1"}}
	full := func() *protocol.Snapshot {
		return snap(web, api, []protocol.Node{{Name: "n1", Ready: true}}, []protocol.CronJob{{Namespace: "a", Name: "backup", Schedule: "0 3 * * *"}})
	}
	for _, errs := range [][]string{
		{"deployments: not now", "nodes: not now", "cronjobs: not now"},
		{protocol.PartPanicked + ": it failed unexpectedly"},
	} {
		l := New()
		l.Observe("prod", &protocol.Snapshot{Errors: errs}, now)
		l.Observe("prod", &protocol.Snapshot{Errors: []string{"deployments: not now either"}, Nodes: full().Nodes, CronJobs: full().CronJobs}, now)
		l.Observe("prod", full(), now)
		if got := l.Recent(nil, 10); len(got) != 0 {
			t.Errorf("after %q: %s", errs, summary(got))
		}
		more := full()
		more.Workloads = append(more.Workloads, protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "new"})
		l.Observe("prod", more, now)
		if got := summary(l.Recent(nil, 10)); got != "Deployment/new created >" {
			t.Errorf("one created later: %s", got)
		}
	}
	// A list that was read before is known, also when it fails once.
	l := New()
	l.Observe("prod", full(), now)
	l.Observe("prod", &protocol.Snapshot{Errors: []string{"deployments: not now", "nodes: not now", "cronjobs: not now"}}, now)
	more := full()
	more.Workloads = append(more.Workloads, protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "new"})
	l.Observe("prod", more, now)
	if got := summary(l.Recent(nil, 10)); got != "Deployment/new created >" {
		t.Errorf("one created while the list failed: %s", got)
	}
}

// Two things that changed between two reports are both told, not the first
// alone.
func TestTwoChangesAtOnce(t *testing.T) {
	l, now := New(), time.Now()
	web := protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "web", Desired: 2, Images: []string{"web:1"}, Generation: 3}
	api := protocol.Workload{Kind: "DaemonSet", Namespace: "a", Name: "logs", Desired: 2, Images: []string{"logs:1"}, Generation: 3}
	node, cron := protocol.Node{Name: "n1", Ready: true}, protocol.CronJob{Namespace: "a", Name: "clean", Schedule: "0 3 * * *", Suspended: true}
	l.Observe("prod", snap(web, api, []protocol.Node{node}, []protocol.CronJob{cron}), now)
	web.Images, web.Desired, web.Generation = []string{"web:2"}, 5, 5
	api.Desired = 3 // a node more: nobody scaled it
	node.Ready, node.Unschedulable, node.Pressure = false, true, []string{"DiskPressure"}
	cron.Schedule, cron.Suspended = "0 5 * * *", false
	l.Observe("prod", snap(web, api, []protocol.Node{node}, []protocol.CronJob{cron}), now)
	const want = "CronJob/clean resumed >; CronJob/clean schedule 0 3 * * *>0 5 * * *; " +
		"Deployment/web image web:1>web:2; Deployment/web replicas 2>5; Node/n1 cordoned >; Node/n1 not-ready >DiskPressure"
	if got := summary(l.Recent(nil, 10)); got != want {
		t.Errorf("changes:\n got %s\nwant %s", got, want)
	}
	node.Ready, node.Unschedulable, node.Pressure = true, false, nil
	l.Observe("prod", snap(web, api, []protocol.Node{node}, []protocol.CronJob{cron}), now)
	if got := summary(l.Recent(func(c Change) bool { return c.Kind == "Node" }, 2)); got != "Node/n1 ready >; Node/n1 uncordoned >" {
		t.Errorf("back again: %s", got)
	}
}

// Of an agent that sees some namespaces, one that cannot be read does not
// keep the others' changes from being told.
func TestANamespaceThatCannotBeListed(t *testing.T) {
	now := time.Now()
	l := New()
	web := protocol.Workload{Kind: "Deployment", Namespace: "a", Name: "web", Desired: 2, Images: []string{"web:1"}}
	api := protocol.Workload{Kind: "Deployment", Namespace: "b", Name: "api", Desired: 1, Images: []string{"api:1"}}
	clean := protocol.CronJob{Namespace: "a", Name: "clean", Schedule: "0 3 * * *"}
	report := protocol.CronJob{Namespace: "b", Name: "report", Schedule: "0 4 * * *"}
	l.Observe("prod", snap(web, api, nil, []protocol.CronJob{clean, report}), now)
	web.Images, clean.Schedule = []string{"web:2"}, "0 5 * * *"
	l.Observe("prod", &protocol.Snapshot{Workloads: []protocol.Workload{web}, CronJobs: []protocol.CronJob{clean},
		Errors: []string{"deployments in b: forbidden", "cronjobs in b: forbidden"}}, now)
	const want = "CronJob/clean schedule 0 3 * * *>0 5 * * *; Deployment/web image web:1>web:2"
	if got := summary(l.Recent(nil, 10)); got != want {
		t.Errorf("while b cannot be listed: %s", got)
	}
	l.Observe("prod", snap(web, api, nil, []protocol.CronJob{clean, report}), now)
	if got := l.Recent(nil, 10); len(got) != 2 {
		t.Errorf("listed again: %s", summary(got))
	}
}
