package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// The same of a cluster as the agent collects it: metrics-server answers the
// second round, and has nothing of the node.
func TestCollectWithANodeLeftOut(t *testing.T) {
	api, out := &fakekube.Server{}, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pods := r.URL.Path == "/apis/metrics.k8s.io/v1beta1/pods"
		switch {
		case out && (pods || r.URL.Path == "/apis/metrics.k8s.io/v1beta1/nodes"):
			io.WriteString(w, `{"items":[]}`)
			return
		case pods:
			io.WriteString(w, `{"items":[{"metadata":{"name":"node-exporter-x1","namespace":"kube-system"},"containers":[{"usage":{"cpu":"10m","memory":"16Mi"}}]}]}`)
			return
		}
		api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	c := &Collector{Kube: kube.New(srv.URL, fakekube.Token, false)}
	first := c.Collect(context.Background())
	out = true
	second := c.Collect(context.Background())
	for what, snap := range map[string]*protocol.Snapshot{"first": first, "second": second} {
		if n := snap.Nodes[0]; !snap.MetricsAvailable || n.Name != "cp1" || n.Usage == nil || n.Usage.CPUMilli != 250 {
			t.Errorf("the %s round: node %+v (metrics %v)", what, n, snap.MetricsAvailable)
		}
		if p := snap.Pods[1]; p.Node != "cp1" || p.Usage == nil || p.Usage.CPUMilli != 10 {
			t.Errorf("the %s round: pod %+v", what, p)
		}
	}
}

// metrics-server leaves a node out, with its pods, when it could not ask its
// kubelet once: its last usage stands in for a while.
func TestUsageOfANodeLeftOut(t *testing.T) {
	type use = map[string]protocol.Resources
	var k usageKeeper
	start := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	snap := &protocol.Snapshot{
		Nodes: []protocol.Node{{Name: "a", Ready: true}, {Name: "b", Ready: true}},
		Pods:  []protocol.Pod{{Namespace: "shop", Name: "web", Node: "a"}, {Namespace: "shop", Name: "db", Node: "b"}, {Namespace: "shop", Name: "new"}},
	}
	one, two := protocol.Resources{CPUMilli: 100, MemoryBytes: 1 << 30}, protocol.Resources{CPUMilli: 200, MemoryBytes: 2 << 30}
	fill := func(after time.Duration, nodes, pods use) (use, use) {
		pods = k.fill(start.Add(after), snap, nodes, pods)
		return nodes, pods
	}

	fill(0, use{"a": one, "b": two}, use{"shop/web": one, "shop/db": two})
	for _, after := range []time.Duration{time.Minute, usageHold - time.Second} {
		nodes, pods := fill(after, use{"a": two}, use{"shop/web": two})
		if len(nodes) != 2 || nodes["a"] != two || nodes["b"] != two || len(pods) != 2 || pods["shop/web"] != two || pods["shop/db"] != two {
			t.Errorf("after %s: %v %v", after, nodes, pods)
		}
	}
	if nodes, pods := fill(usageHold, use{"a": two}, use{"shop/web": two}); len(nodes) != 1 || len(pods) != 1 {
		t.Errorf("held too long: %v %v", nodes, pods)
	}
	// It is not remembered beyond that.
	if nodes, _ := fill(usageHold+time.Second, use{"a": two}, nil); len(nodes) != 1 {
		t.Errorf("came back: %v", nodes)
	}

	// Only a pod metrics-server left out with its node: one it has nothing on
	// may just have started, or stopped.
	fill(10*time.Minute, use{"a": one, "b": two}, use{"shop/web": one, "shop/db": two})
	if _, pods := fill(10*time.Minute+15*time.Second, use{"a": one, "b": two}, use{"shop/db": two}); len(pods) != 1 {
		t.Errorf("a pod without its node: %v", pods)
	}
	if _, pods := fill(10*time.Minute+30*time.Second, use{"b": two}, nil); len(pods) != 0 {
		t.Errorf("a pod that had none before its node was left out: %v", pods)
	}

	// A node that is down uses nothing we know of, and metrics that could not
	// be read at all stay unread.
	fill(20*time.Minute, use{"a": one, "b": two}, use{"shop/web": one, "shop/db": two})
	snap.Nodes[1].Ready = false
	if nodes, pods := fill(20*time.Minute+15*time.Second, use{"a": one}, use{"shop/web": one}); len(nodes) != 1 || len(pods) != 1 {
		t.Errorf("a node that is down: %v %v", nodes, pods)
	}
	snap.Nodes[1].Ready = true
	if nodes, pods := fill(20*time.Minute+30*time.Second, nil, nil); nodes != nil || pods != nil {
		t.Errorf("no metrics at all: %v %v", nodes, pods)
	}
}
