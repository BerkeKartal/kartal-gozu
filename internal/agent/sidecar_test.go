package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

// A sidecar written as Kubernetes has them, an init container that goes on
// running, listens as the others do; an init container that ends does not.
func TestSidecarsPorts(t *testing.T) {
	const spec = `{"initContainers":[{"name":"migrate","ports":[{"name":"old","containerPort":7000}]},
		{"name":"proxy","restartPolicy":"Always","ports":[{"name":"proxy","containerPort":9102},{"name":"proxy-metrics","containerPort":9103}]}],
		"containers":[{"name":"web","ports":[{"name":"http","containerPort":8080}]}]}`
	var p metricsPod
	if err := json.Unmarshal([]byte(spec), &p.Spec); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(metricsPorts(p), ","); got != "9103,8080,9102" {
		t.Errorf("ports to ask for metrics: %s", got)
	}
	pod := decodeAs[kube.Pod](t, `{"metadata":{"name":"web-0","namespace":"shop","labels":{"app":"web"}},"spec":`+spec+`}`)
	np := decodeAs[kube.NetworkPolicy](t, `{"metadata":{"name":"open"},"spec":{"podSelector":{},"ingress":[{"ports":[{"port":"proxy"},{"port":"old"}]}]}}`)
	if v := policyReport(pod, []kube.NetworkPolicy{np}, 9102).Verdict; v != "open" {
		t.Errorf("a port named by a sidecar: %s", v)
	}
	if v := policyReport(pod, []kube.NetworkPolicy{np}, 7000).Verdict; v != "blocked" {
		t.Errorf("a port of a container that ended: %s", v)
	}
}
