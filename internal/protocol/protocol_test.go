package protocol

import (
	"slices"
	"strconv"
	"testing"
)

// A list that failed is told by its name alone, not by what the error says;
// a part that broke down may have been any list.
func TestMissedLists(t *testing.T) {
	for _, c := range []struct {
		errors []string
		lists  []string
		want   bool
	}{
		{nil, []string{"pods"}, false},
		{[]string{"pods: context deadline exceeded"}, []string{"pods"}, true},
		{[]string{"pods: context deadline exceeded"}, []string{"nodes"}, false},
		{[]string{"pods: context deadline exceeded"}, []string{"nodes", "pods"}, true},
		{[]string{"pod metrics: pods is forbidden"}, []string{"pods", "pod"}, false},
		{[]string{"nodes: no", PartPanicked + ": it failed unexpectedly"}, []string{"deployments"}, true},
	} {
		if got := (&Snapshot{Errors: c.errors}).Missed(c.lists...); got != c.want {
			t.Errorf("%q of %q: %v", c.lists, c.errors, got)
		}
	}
}

func TestUnreadLists(t *testing.T) {
	u := Unread{"pods in shop: forbidden", "jobs: not now"}
	for _, c := range []struct {
		ns, list string
		want     bool
	}{{"shop", "pods", true}, {"ops", "pods", false}, {"shop", "jobs", true}, {"ops", "jobs", true}, {"shop", "nodes", false}} {
		if got := u.In(c.ns, c.list); got != c.want {
			t.Errorf("%s in %s: %v", c.list, c.ns, got)
		}
	}
	if !u.Any("pods") || u.Any("nodes") || u.Any() {
		t.Errorf("any: %v %v %v", u.Any("pods"), u.Any("nodes"), u.Any())
	}
	broke := Unread{PartPanicked + ": why"}
	for _, c := range []struct{ now, before, want Unread }{
		{Unread{"pods: b"}, Unread{"pods: a", "nodes: a"}, Unread{"pods"}},
		{nil, Unread{"pods: a"}, nil},
		{Unread{"pods: b"}, nil, nil},
		{Unread{"pods in shop: b", "pods in ops: b"}, Unread{"pods in shop: a"}, Unread{"pods in shop"}},
		{Unread{"pods: b"}, Unread{"pods in shop: a"}, Unread{"pods in shop"}}, // the other namespaces were read before
		{Unread{"pods in shop: b"}, Unread{"pods: a"}, Unread{"pods in shop"}}, // and now
		{Unread{"volume stats: n1: b", "volume stats: n2: b"}, Unread{"volume stats: n1: a"}, Unread{"volume stats"}},
		{Unread{"pods in shop: b"}, broke, Unread{"pods in shop"}},
		{broke, Unread{"pods in shop: a"}, Unread{"pods in shop"}},
		{broke, broke, Unread{PartPanicked}},
	} {
		if got := c.now.Still(c.before); !slices.Equal(got, c.want) {
			t.Errorf("%q after %q: %q, not %q", c.now, c.before, got, c.want)
		}
	}
	// An error told differently every time does not pile up.
	never := Unread{"pods: at 0"}
	for i := range 50 {
		never = Unread{"pods: at " + strconv.Itoa(i), "pods in shop: at " + strconv.Itoa(i)}.Still(never)
	}
	if len(never) > 2 {
		t.Errorf("%d entries: %q", len(never), never)
	}
}
