package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// TestManyHelmReleases has a cluster with many releases answer slowly: the
// details of all of them come, each with its own release, and not one after
// another. One the agent may not read ends it, and the list still comes.
func TestManyHelmReleases(t *testing.T) {
	const many = 40
	var now, most, reads atomic.Int64
	var forbidden atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/secrets" {
			var items []string
			for i := range many {
				items = append(items, fmt.Sprintf(`{"metadata":{"name":"sh.helm.release.v1.app-%02d.v1","namespace":"team","labels":{"owner":"helm","name":"app-%02d","version":"1","status":"deployed"}}}`, i, i))
			}
			fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(items, ","))
			return
		}
		reads.Add(1)
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer now.Add(-1)
		time.Sleep(20 * time.Millisecond)
		if forbidden.Load() {
			http.Error(w, `{"message":"no"}`, http.StatusForbidden)
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/team/secrets/sh.helm.release.v1."), ".v1")
		if name == "app-07" { // taken away since the list
			http.NotFound(w, r)
			return
		}
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		fmt.Fprintf(zw, `{"chart":{"metadata":{"name":"chart-of-%s"}}}`, name)
		zw.Close()
		inner := base64.StdEncoding.EncodeToString(b.Bytes())
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"release": base64.StdEncoding.EncodeToString([]byte(inner))}})
	}))
	defer srv.Close()
	list := func() []protocol.HelmRelease {
		t.Helper()
		res := run(t, &Executor{Kube: kube.New(srv.URL, "t", false)}, protocol.Command{Type: protocol.CommandHelm})
		var out []protocol.HelmRelease
		if err := json.Unmarshal([]byte(res.Output), &out); !res.OK || err != nil || len(out) != many {
			t.Fatalf("%d releases, %v: %+v", len(out), err, res.Error)
		}
		return out
	}
	for i, r := range list() {
		name := fmt.Sprintf("app-%02d", i)
		want := "chart-of-" + name
		if i == 7 {
			want = ""
		}
		if r.Name != name || r.Chart != want {
			t.Errorf("release %d is %s of chart %q, not %s of %q", i, r.Name, r.Chart, name, want)
		}
	}
	if n := most.Load(); n < 2 || n > helmAtOnce {
		t.Errorf("%d were read at once", n)
	}
	reads.Store(0)
	forbidden.Store(true)
	list()
	if n := reads.Load(); n > helmAtOnce {
		t.Errorf("%d were asked for although none may be read", n)
	}
}
