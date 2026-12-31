package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

// What the agent says of a pod is what kubectl get pods says of it.
func TestPodStateAsKubectl(t *testing.T) {
	const (
		init2    = `"initContainers":[{"name":"i1"},{"name":"i2"}],"containers":[{"name":"a"}]`
		side     = `"initContainers":[{"name":"side","restartPolicy":"Always"},{"name":"i2"}],"containers":[{"name":"a"}]`
		done     = `"state":{"terminated":{"reason":"Completed"}}`
		failed   = `"state":{"terminated":{"reason":"Error","exitCode":143}}`
		runs     = `"ready":true,"started":true,"state":{"running":{}}`
		waits    = `"state":{"waiting":{"reason":"PodInitializing"}}`
		crashing = `"restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"reason":"OOMKilled","exitCode":137}}`
		ready    = `"conditions":[{"type":"Initialized","status":"True"}],`
	)
	st := func(name, state string) string { return `{"name":"` + name + `",` + state + `}` }
	for _, c := range []struct{ name, spec, phase, more, inits, containers, want string }{
		{"the second init container runs", init2, "Pending", "", st("i1", done) + "," + st("i2", `"state":{"running":{}}`), st("a", waits), "Init:1/2 0/1 0"},
		{"the first one runs", init2, "Pending", "", st("i1", `"state":{"running":{}}`) + "," + st("i2", waits), st("a", waits), "Init:0/2 0/1 0"},
		{"an init container crashes", init2, "Pending", "", st("i1", crashing) + "," + st("i2", waits), st("a", waits), "Init:CrashLoopBackOff 0/1 3"},
		{"an init container failed for good", init2, "Failed", "", st("i1", failed) + "," + st("i2", waits), st("a", waits), "Init:Error 0/1 0"},
		{"init containers' restarts once they are done", init2, "Running", ready, st("i1", `"restartCount":2,`+done) + "," + st("i2", done), st("a", runs), " 1/1 0"},
		{"a sidecar counts", side, "Running", ready, st("side", `"restartCount":1,`+runs) + "," + st("i2", done), st("a", runs), " 2/2 1"},
		{"a sidecar runs, the next is at work", side, "Pending", "", st("side", runs) + "," + st("i2", `"state":{"running":{}}`), st("a", waits), "Init:1/2 1/2 0"},
		{"a sidecar crashes later", side, "Running", ready, st("side", crashing) + "," + st("i2", done), st("a", runs), "Init:CrashLoopBackOff 1/2 3 OOMKilled"},
		{"a Job is done, its sidecar was stopped", side, "Succeeded", ready, st("side", failed) + "," + st("i2", done), st("a", done), " 0/2 0"},
		{"a Job failed, its sidecar was stopped", side, "Failed", ready, st("side", failed) + "," + st("i2", done), st("a", `"state":{"terminated":{"reason":"OOMKilled","exitCode":137}}`), "OOMKilled 0/2 0"},
		{"one container is done, one runs", `"containers":[{"name":"a"},{"name":"b"}]`, "Running", ready, "", st("a", done) + "," + st("b", runs), " 1/2 0"},
		{"it waits for a gate", `"containers":[{"name":"a"}]`, "Pending", `"conditions":[{"type":"PodScheduled","status":"False","reason":"SchedulingGated"}],`, "", "", "SchedulingGated 0/1 0"},
	} {
		p := toPod(read[kube.Pod](t, `{"spec":{`+c.spec+`},"status":{"phase":"`+c.phase+`",`+c.more+`"initContainerStatuses":[`+c.inits+`],"containerStatuses":[`+c.containers+`]}}`))
		got := strings.TrimSuffix(fmt.Sprintf("%s %d/%d %d %s", p.Reason, p.Ready, p.Total, p.Restarts, p.LastTermination), " ")
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	p := toPod(read[kube.Pod](t, `{"spec":{`+side+`},"status":{"phase":"Running"}}`))
	if got := strings.Join(p.Containers, " "); got != "side a" || p.RunsOnce {
		t.Errorf("containers: %q, runs once: %v", got, p.RunsOnce)
	}
	if p := toPod(read[kube.Pod](t, `{"spec":{"restartPolicy":"Never",`+side+`},"status":{"phase":"Running"}}`)); !p.RunsOnce {
		t.Error("a pod that is not started again")
	}
}

// A pod no node has room for says so, and what of: kubectl get pods leaves
// it at Pending, and so did the alert of a rollout stuck on it.
func TestPodWithoutANode(t *testing.T) {
	for message, want := range map[string]string{
		"0/3 nodes are available: 1 Insufficient memory, 2 node(s) didn't match Pod's node affinity/selector. preemption: 0/3 nodes are available: 1 No preemption victims found for incoming pod, 2 Preemption is not helpful for scheduling.": "Unschedulable: Insufficient memory",
		"0/3 nodes are available: 1 Insufficient cpu, 2 Insufficient memory, 3 Insufficient nvidia.com/gpu.":                                                                                                                                    "Unschedulable: Insufficient cpu, memory, nvidia.com/gpu",
		"0/2 nodes are available: 1 Insufficient memory. preemption: 0/2 nodes are available: 2 Insufficient memory.":                                                                                                                           "Unschedulable: Insufficient memory",
		"0/3 nodes are available: 3 node(s) had untolerated taint {node-role.kubernetes.io/control-plane: }.":                                                                                                                                   "Unschedulable",
	} {
		p := toPod(kube.Pod{})
		if p.Reason != "" {
			t.Fatalf("a pod that says nothing: %q", p.Reason)
		}
		p = toPod(read[kube.Pod](t, `{"spec":{"containers":[{"name":"a"}]},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"`+message+`"}]}}`))
		if p.Reason != want || !p.Troubled() {
			t.Errorf("%q: %q, want %q", message, p.Reason, want)
		}
	}
	p := toPod(read[kube.Pod](t, `{"spec":{"containers":[{"name":"a"}]},"status":{"phase":"Running","conditions":[{"type":"PodScheduled","status":"True"}],
		"containerStatuses":[{"name":"a","ready":true,"state":{"running":{}}}]}}`))
	if p.Reason != "" || p.Troubled() {
		t.Errorf("one that found a node: %q", p.Reason)
	}
}

// A pod that is being deleted stops its containers, and their exit is no
// trouble. One that should be gone long since is.
func TestPodBeingDeleted(t *testing.T) {
	at := func(d time.Duration, phase, state string) (string, bool, bool) {
		p := toPod(read[kube.Pod](t, `{"metadata":{"deletionTimestamp":"`+time.Now().Add(d).UTC().Format(time.RFC3339)+`"},"spec":{"containers":[{"name":"a"},{"name":"b"}]},
			"status":{"phase":"`+phase+`","containerStatuses":[{"name":"a","state":`+state+`},{"name":"b","ready":true,"state":{"running":{}}}]}}`))
		return p.Reason, p.Terminating, p.Troubled()
	}
	const stopped = `{"terminated":{"reason":"Error","exitCode":143}}`
	for _, c := range []struct {
		in                   time.Duration
		phase, reason        string
		terminating, trouble bool
	}{
		{30 * time.Second, "Running", "", true, false},
		{-time.Minute, "Running", "", true, false},
		{-10 * time.Minute, "Running", "Terminating", true, true},
		{30 * time.Second, "Pending", "", true, false},
		{-10 * time.Minute, "Failed", "Error", false, true},
	} {
		if reason, terminating, trouble := at(c.in, c.phase, stopped); reason != c.reason || terminating != c.terminating || trouble != c.trouble {
			t.Errorf("%s, due in %v: %q terminating %v, trouble %v", c.phase, c.in, reason, terminating, trouble)
		}
	}
}

// Whoever paused a Deployment or suspended a Job knows that nothing runs.
func TestPausedAndSuspended(t *testing.T) {
	for text, want := range map[string]bool{`{"spec":{"paused":true}}`: true, `{"spec":{}}`: false} {
		if got := replicatedWorkload("Deployment", read[kube.Replicated](t, text)).ManualRollout; got != want {
			t.Errorf("%s: waits for someone: %v", text, got)
		}
	}
	for text, want := range map[string]bool{`{"spec":{"suspend":true}}`: true, `{"spec":{"suspend":false}}`: false, `{"spec":{}}`: false} {
		if got := toJob(read[kube.Job](t, text)).Suspended; got != want {
			t.Errorf("%s: suspended: %v", text, got)
		}
	}
}
