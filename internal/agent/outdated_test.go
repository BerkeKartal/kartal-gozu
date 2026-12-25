package agent

import (
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

// While a new pod starts beside the old one, the old one is not updated.
func TestOutdatedPods(t *testing.T) {
	for _, c := range []struct {
		status    string
		outdated  int32
		rolledOut bool
	}{
		{`{"observedGeneration":4,"replicas":2,"updatedReplicas":1,"readyReplicas":1}`, 1, false},
		{`{"observedGeneration":4,"replicas":1,"updatedReplicas":1,"readyReplicas":1}`, 0, true},
		{`{"observedGeneration":4,"replicas":1,"updatedReplicas":1}`, 0, false},
		{`{"observedGeneration":3,"replicas":1,"updatedReplicas":1,"readyReplicas":1}`, 0, false},
		// A Deployment that recreates its pods has none for a while.
		{`{"observedGeneration":4}`, 0, false},
	} {
		w := replicatedWorkload("Deployment", read[kube.Replicated](t, `{"metadata":{"name":"web","generation":4},"spec":{"replicas":1},"status":`+c.status+`}`))
		if w.Outdated != c.outdated || w.RolledOut() != c.rolledOut {
			t.Errorf("%s: %d outdated, rolled out: %v", c.status, w.Outdated, w.RolledOut())
		}
	}
}
