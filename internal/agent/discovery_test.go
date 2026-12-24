package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// kubeOf is an API server that gives these answers.
func kubeOf(t *testing.T, answers map[string]string) *kube.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		b, ok := answers[r.Method+" "+r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			b = `{"kind":"Status","reason":"ServiceUnavailable","message":"not here"}`
		}
		io.WriteString(w, b)
	}))
	t.Cleanup(srv.Close)
	return kube.New(srv.URL, "token", false)
}

// A kind that its group's preferred version does not have is found in one
// that does, as kubectl api-resources finds it; one of several is there
// once, in the preferred.
func TestDiscoverOtherVersions(t *testing.T) {
	kc := kubeOf(t, map[string]string{
		"GET /api/v1": `{"resources":[{"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list"]}]}`,
		"GET /apis": `{"groups":[
			{"name":"gateway.example.org","versions":[{"version":"v1beta1"},{"version":"v1"},{"version":"v1alpha2"},{"version":"v0"}],"preferredVersion":{"version":"v1"}},
			{"name":"old.example.org","preferredVersion":{"version":"v1"}}]}`,
		"GET /apis/gateway.example.org/v1":       `{"resources":[{"name":"gateways","kind":"Gateway","namespaced":true,"verbs":["list"]}]}`,
		"GET /apis/gateway.example.org/v1beta1":  `{"resources":[{"name":"gateways","kind":"Gateway","namespaced":true,"verbs":["list"]},{"name":"grants","kind":"Grant","namespaced":true,"verbs":["list"]}]}`,
		"GET /apis/gateway.example.org/v1alpha2": `{"resources":[{"name":"grants","kind":"Grant","namespaced":true,"verbs":["list"]},{"name":"tcproutes","kind":"TCPRoute","namespaced":true,"verbs":["list"]},{"name":"tcproutes/status","kind":"TCPRoute","verbs":["get"]}]}`,
		"GET /apis/old.example.org/v1":           `{"resources":[{"name":"things","kind":"Thing","verbs":["list"]}]}`,
	})
	res := (&Executor{Kube: kc}).Run(context.Background(), protocol.Command{Type: protocol.CommandResources})
	var out struct {
		Resources []protocol.APIResource `json:"resources"`
		Errors    []string               `json:"errors"`
	}
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil || !res.OK {
		t.Fatalf("%+v, %v", res, err)
	}
	var got []string
	for _, r := range out.Resources {
		got = append(got, r.Group+"/"+r.Version+"/"+r.Resource)
	}
	want := []string{"/v1/pods", "gateway.example.org/v1/gateways", "gateway.example.org/v1beta1/grants", "gateway.example.org/v1alpha2/tcproutes", "old.example.org/v1/things"}
	if !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	if len(out.Errors) != 1 || !strings.Contains(out.Errors[0], "gateway.example.org/v0") {
		t.Errorf("errors: %v", out.Errors)
	}
}

// A paused Deployment starts nothing again: saying that it was restarted
// would be wrong.
func TestRestartOfAPausedDeployment(t *testing.T) {
	const at = " /apis/apps/v1/namespaces/shop/"
	kc := kubeOf(t, map[string]string{
		"GET" + at + "deployments/web": `{"spec":{"paused":true}}`, "PATCH" + at + "deployments/web": `{}`,
		"GET" + at + "deployments/api": `{"spec":{}}`, "PATCH" + at + "deployments/api": `{}`,
		"PATCH" + at + "statefulsets/db": `{}`,
	})
	e := &Executor{Kube: kc, AllowWrite: true}
	for _, c := range []struct {
		kind, name string
		ok         bool
		say        string
	}{
		{"Deployment", "web", false, "deployment/web is paused"}, {"deployment", "api", true, "deployment/api restarted"},
		{"StatefulSet", "db", true, "statefulset/db restarted"}, {"Deployment", "gone", false, "not here"},
	} {
		res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandRestart, Namespace: "shop", Kind: c.kind, Name: c.name})
		if res.OK != c.ok || !strings.Contains(res.Output+res.Error, c.say) {
			t.Errorf("%s/%s: %+v", c.kind, c.name, res)
		}
	}
}

// The scheduler's events, of the newer API, say in their series how often
// and when last they were seen.
func TestEventsInASeries(t *testing.T) {
	const items = `{"items":[
		{"metadata":{"name":"a","namespace":"shop","creationTimestamp":"2026-12-20T08:00:00Z"},"involvedObject":{"kind":"Pod","name":"web-1","namespace":"shop"},
			"type":"Warning","reason":"FailedScheduling","message":"0/3 nodes","eventTime":"2026-12-20T08:00:00.123456Z","firstTimestamp":null,"lastTimestamp":null,
			"series":{"count":41,"lastObservedTime":"2026-12-24T09:30:00.5Z"},"reportingComponent":"default-scheduler","source":{}},
		{"metadata":{"name":"b","namespace":"shop","creationTimestamp":"2026-12-23T08:00:00Z"},"involvedObject":{"kind":"Pod","name":"web-1","namespace":"shop"},
			"type":"Warning","reason":"BackOff","message":"again","count":7,"firstTimestamp":"2026-12-23T08:00:00Z","lastTimestamp":"2026-12-24T09:00:00Z","source":{"component":"kubelet"}}]}`
	kc := kubeOf(t, map[string]string{"GET /api/v1/namespaces/shop/events": items, "GET /api/v1/events": items})
	res := (&Executor{Kube: kc}).Run(context.Background(), protocol.Command{Type: protocol.CommandEvents, Namespace: "shop", Kind: "Pod", Name: "web-1"})
	var events []protocol.ObjectEvent
	if err := json.Unmarshal([]byte(res.Output), &events); err != nil || len(events) != 2 {
		t.Fatalf("%+v, %v", res, err)
	}
	last := time.Date(2026, 12, 24, 9, 30, 0, 500_000_000, time.UTC)
	if e := events[0]; e.Reason != "FailedScheduling" || e.Count != 41 || !e.LastSeen.Equal(last) || e.FirstSeen.Day() != 20 {
		t.Errorf("a series: %+v", e)
	}
	if e := events[1]; e.Count != 7 || e.LastSeen.Hour() != 9 || e.FirstSeen.Day() != 23 {
		t.Errorf("a counted one: %+v", e)
	}
	snap := (&Collector{Kube: kc}).Collect(context.Background())
	if len(snap.Events) != 2 || snap.Events[0].Count != 41 || !snap.Events[0].LastSeen.Equal(last) {
		t.Errorf("in the snapshot: %+v", snap.Events)
	}
}

// What a pod asks for as a whole goes before its containers' sum, and what
// its runtime takes comes on top.
func TestPodResourcesAsAWhole(t *testing.T) {
	for _, c := range []struct {
		spec             string
		reqCPU, reqMem   int64
		limCPU, limMem   int64
		unlimitedContain string
	}{
		{`"resources":{"requests":{"cpu":"1","memory":"1Gi"},"limits":{"cpu":"2","memory":"2Gi"}},
			"containers":[{"name":"a","resources":{"requests":{"cpu":"100m"},"limits":{"cpu":"500m","memory":"64Mi"}}},{"name":"b"}]`, 1000, 1 << 30, 2000, 2 << 30, ""},
		{`"resources":{"limits":{"memory":"2Gi"}},
			"containers":[{"name":"a","resources":{"requests":{"cpu":"100m"},"limits":{"cpu":"500m"}}},{"name":"b"}]`, 100, 0, 500, 2 << 30, "cpu"},
		{`"overhead":{"cpu":"250m","memory":"64Mi"},
			"containers":[{"name":"a","resources":{"requests":{"cpu":"100m","memory":"64Mi"},"limits":{"memory":"128Mi"}}}]`, 350, 128 << 20, 0, 192 << 20, ""},
	} {
		var p kube.Pod
		if err := json.Unmarshal([]byte(`{"spec":{`+c.spec+`}}`), &p); err != nil {
			t.Fatal(err)
		}
		got := toPod(p)
		if got.Requests == nil || got.Limits == nil {
			t.Fatalf("%s: %+v", c.spec, got)
		}
		if got.Requests.CPUMilli != c.reqCPU || got.Requests.MemoryBytes != c.reqMem || got.Limits.CPUMilli != c.limCPU || got.Limits.MemoryBytes != c.limMem ||
			strings.Join(got.Unlimited, ",") != c.unlimitedContain {
			t.Errorf("%s:\nrequests %+v, limits %+v, unlimited %v", c.spec, got.Requests, got.Limits, got.Unlimited)
		}
	}
}
