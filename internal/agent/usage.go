package agent

import (
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// usageHold is how long a node's last usage stands in for one that is not
// there. metrics-server leaves a node out, with its pods, when it could not
// ask its kubelet once, and has it again a scrape or two later; without the
// last usage the whole cluster would seem to use that much less meanwhile.
const usageHold = 3 * time.Minute

// usageKeeper remembers what each node and its pods last used.
type usageKeeper struct {
	mu    sync.Mutex
	nodes map[string]nodeUse
}

type nodeUse struct {
	at   time.Time
	use  protocol.Resources
	pods map[string]protocol.Resources // by namespace/name
}

// fill adds to nodes, and to the pods it returns, the last usage of the
// ready nodes that metrics-server left out. A nil nodes (metrics could not
// be read at all) stays as it is.
func (k *usageKeeper) fill(now time.Time, snap *protocol.Snapshot, nodes, pods map[string]protocol.Resources) map[string]protocol.Resources {
	if nodes == nil {
		return pods
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	last := k.nodes
	k.nodes = make(map[string]nodeUse, len(snap.Nodes))
	held := map[string]bool{}
	for _, n := range snap.Nodes {
		if u, ok := nodes[n.Name]; ok {
			k.nodes[n.Name] = nodeUse{at: now, use: u, pods: map[string]protocol.Resources{}}
		} else if l, ok := last[n.Name]; ok && n.Ready && now.Sub(l.at) < usageHold {
			k.nodes[n.Name], nodes[n.Name], held[n.Name] = l, l.use, true
		}
	}
	for _, p := range snap.Pods {
		n, ok := k.nodes[p.Node]
		if !ok {
			continue
		}
		key := p.Namespace + "/" + p.Name
		u, ok := pods[key]
		switch {
		case !held[p.Node] && ok:
			n.pods[key] = u
		case held[p.Node] && !ok:
			if u, ok = n.pods[key]; ok {
				if pods == nil {
					pods = map[string]protocol.Resources{}
				}
				pods[key] = u
			}
		}
	}
	return pods
}
