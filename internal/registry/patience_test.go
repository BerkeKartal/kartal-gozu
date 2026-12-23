package registry

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// silent is a server that takes requests and never answers them, as one
// behind a firewall that drops packets seems to.
func silent(t *testing.T) *httptest.Server {
	t.Helper()
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(stop) })
	return srv
}

// quickly fails when a call takes longer than it may.
func quickly(t *testing.T, what string, f func() answer) answer {
	t.Helper()
	start := time.Now()
	a := f()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("%s took %s", what, d)
	}
	return a
}

// A source or a bucket that does not answer is said to be so, in the time
// that kartal-server waits for the registry.
func TestOthersThatDoNotAnswer(t *testing.T) {
	e := newStoresEnv(t)
	e.reg.patience = 300 * time.Millisecond
	there := silent(t)
	admin := func(method, path, body string) answer {
		return e.do(method, "/admin/v1/"+path, "admin-secret", []byte(body), UserHeader, "ayse")
	}

	source := `{"name":"Old","kind":"registry","url":"` + there.URL + `","username":"ci","password":"pw"}`
	a := quickly(t, "trying a source", func() answer { return admin("POST", "sources/test", source) })
	var test SourceTest
	if err := json.Unmarshal(a.body, &test); err != nil || a.code != 200 || test.OK || !strings.Contains(test.Error, "did not answer in 300ms") {
		t.Errorf("trying a source: %d %s", a.code, a.body)
	}
	a = admin("POST", "sources", source)
	var v SourceView
	if json.Unmarshal(a.body, &v); a.code != 201 {
		t.Fatalf("adding it: %d %s", a.code, a.body)
	}
	a = quickly(t, "listing its projects", func() answer { return admin("GET", "sources/"+v.ID+"/projects", "") })
	if a.code != 502 || !strings.Contains(string(a.body), "Old") || !strings.Contains(string(a.body), "did not answer in 300ms") {
		t.Errorf("listing its projects: %d %s", a.code, a.body)
	}
	a = quickly(t, "migrating", func() answer { return admin("POST", "sources/"+v.ID+"/migrate", `{"projects":["shop"]}`) })
	if a.code != 502 || !strings.Contains(string(a.body), "did not answer in 300ms") {
		t.Errorf("migrating: %d %s", a.code, a.body)
	}

	store := `{"name":"far","kind":"s3","endpoint":"` + there.URL + `","region":"us-east-1","bucket":"images","accessKey":"k","secretKey":"s","pathStyle":true}`
	a = quickly(t, "trying a bucket", func() answer { return admin("POST", "stores/test", store) })
	if a.code != 200 || !strings.Contains(string(a.body), `"ok":false`) || !strings.Contains(string(a.body), "did not answer in 300ms") {
		t.Errorf("trying a bucket: %d %s", a.code, a.body)
	}
	a = quickly(t, "adding a bucket", func() answer { return admin("POST", "stores", store) })
	if a.code != 400 || !strings.Contains(string(a.body), "did not answer in 300ms") {
		t.Errorf("adding a bucket: %d %s", a.code, a.body)
	}
	if _, ok := e.db.BlobStoreNamed("far"); ok {
		t.Error("a store that was not tried to the end was kept")
	}
}

// n=0 asks for no tags, and is given none, as the Distribution spec has it;
// it used to bring them all.
func TestNoTagsAskedFor(t *testing.T) {
	e := newEnv(t)
	ci := e.token("ci", "repository:shop/web:pull,push", "registry:catalog:*")
	e.pushImage("shop/web", "1.0", ci, "amd64")
	for path, want := range map[string]string{
		"/v2/shop/web/tags/list?n=0": `"tags":[]`, "/v2/shop/web/tags/list": `"1.0"`,
		"/v2/_catalog?n=0": `"repositories":[]`, "/v2/_catalog": `"shop/web"`,
	} {
		a := e.do("GET", path, ci, nil)
		if a.code != 200 || !strings.Contains(string(a.body), want) || a.h.Get("Link") != "" {
			t.Errorf("%s: %d %s, Link %q", path, a.code, a.body, a.h.Get("Link"))
		}
	}
	if a := e.do("GET", "/v2/shop/gone/tags/list?n=0", ci, nil); a.code == 200 {
		t.Errorf("a repository that is not there: %d %s", a.code, a.body)
	}
}
