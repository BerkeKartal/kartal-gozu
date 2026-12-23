package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

func read[T any](t *testing.T, text string) (v T) {
	t.Helper()
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A container that did its work and ended does not hide that another one
// of the pod keeps crashing.
func TestReasonOfAPodPartlyDone(t *testing.T) {
	const creating = `{"name":"a","state":{"waiting":{"reason":"ContainerCreating"}}}`
	const done, crashing, running = `{"name":"a","state":{"terminated":{"reason":"Completed"}}}`,
		`{"name":"b","restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}`, `{"name":"c","ready":true,"state":{"running":{}}}`
	for list, want := range map[string]string{
		done + "," + crashing: "CrashLoopBackOff", crashing + "," + done: "CrashLoopBackOff", creating + "," + crashing: "CrashLoopBackOff", done + "," + running: "Completed", running: "",
	} {
		p := toPod(read[kube.Pod](t, `{"spec":{"containers":[{"name":"a"},{"name":"b"}]},"status":{"phase":"Running","containerStatuses":[`+list+`]}}`))
		if p.Reason != want {
			t.Errorf("%s: %q, want %q", list, p.Reason, want)
		}
	}
}

// Some conditions of a node are good when they are true: k3s and RKE2 say
// that the node votes in etcd, EKS that parts of it are ready.
func TestConditionsOfANodeThatAreGood(t *testing.T) {
	n := toNode(read[kube.Node](t, `{"status":{"conditions":[{"type":"Ready","status":"True"},{"type":"EtcdIsVoter","status":"True"},
		{"type":"KernelReady","status":"True"},{"type":"MemoryPressure","status":"True"},{"type":"KernelDeadlock","status":"True"},{"type":"DiskPressure","status":"False"}]}}`))
	if got := strings.Join(n.Pressure, " "); !n.Ready || got != "MemoryPressure KernelDeadlock" {
		t.Errorf("ready %v, trouble %q", n.Ready, got)
	}
}
