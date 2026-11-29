package logship

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

// Pods follows the containers' logs of a node, which the kubelet keeps
// under Dir (/var/log/pods/<namespace>_<pod>_<uid>/<container>/<n>.log),
// each labelled with its namespace, pod, container, node and, when Owners
// says, the workload that runs the pod.
type Pods struct {
	Dir     string
	Node    string
	Exclude map[string]bool
	Owners  *Owners
}

// Find lists the containers' log files.
func (p *Pods) Find() []Source {
	dirs, err := os.ReadDir(p.Dir)
	if err != nil {
		return nil
	}
	var out []Source
	for _, d := range dirs {
		parts := strings.SplitN(d.Name(), "_", 3)
		if !d.IsDir() || len(parts) != 3 || p.Exclude[parts[0]] {
			continue
		}
		ns, pod := parts[0], parts[1]
		workload := ""
		if p.Owners != nil {
			workload = p.Owners.Of(ns, pod)
		}
		containers, err := os.ReadDir(filepath.Join(p.Dir, d.Name()))
		if err != nil {
			continue
		}
		for _, c := range containers {
			if !c.IsDir() {
				continue
			}
			// n.log for each start of the container; rotated ones have
			// more after .log and are left alone.
			logs, _ := filepath.Glob(filepath.Join(p.Dir, d.Name(), c.Name(), "*.log"))
			for _, l := range logs {
				labels := map[string]string{"namespace": ns, "pod": pod, "container": c.Name()}
				if p.Node != "" {
					labels["node"] = p.Node
				}
				if workload != "" {
					labels["workload"] = workload
				}
				out = append(out, Source{Path: l, Format: formatCRI, Labels: labels})
			}
		}
	}
	return out
}

// Owners knows which workload runs each pod of a node, from the API
// server.
type Owners struct {
	Kube *kube.Client
	Node string

	mu     sync.Mutex
	owners map[string]string
	at     time.Time
}

// Of is the workload of a pod as Kind/name, or "" when it has none or it
// is not known; a pod not known yet asks the API server again, at most
// every ten seconds.
func (o *Owners) Of(ns, pod string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	key := ns + "/" + pod
	if w, ok := o.owners[key]; ok && time.Since(o.at) < 5*time.Minute {
		return w
	}
	if time.Since(o.at) < 10*time.Second {
		return o.owners[key]
	}
	o.refresh()
	return o.owners[key]
}

func (o *Owners) refresh() {
	o.at = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	q := url.Values{}
	if o.Node != "" {
		q.Set("fieldSelector", "spec.nodeName="+o.Node)
	}
	items, err := kube.ListMetaWith(ctx, o.Kube, "/api/v1/pods", q, 5000)
	if err != nil {
		return
	}
	owners := make(map[string]string, len(items))
	for _, m := range items {
		owners[m.Namespace+"/"+m.Name] = kube.Owner(m)
	}
	o.owners = owners
}
