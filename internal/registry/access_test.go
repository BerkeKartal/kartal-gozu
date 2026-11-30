package registry

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/manifest"
)

// accessEnv is a registry whose access log is kept in a directory.
func accessEnv(t *testing.T) (*env, string) {
	e := newEnv(t)
	dir := t.TempDir()
	e.reg.access = newAccessLog(dir, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.db.SetOnEvent(e.reg.HandEvent)
	return e, dir
}

func (e *env) accessPage(query string) AccessPage {
	e.t.Helper()
	a := e.do("GET", "/admin/v1/access?"+query, "admin-secret", nil)
	if a.code != 200 {
		e.t.Fatalf("the access log (%s): %d %s", query, a.code, a.body)
	}
	var p AccessPage
	if err := json.Unmarshal(a.body, &p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestAccessLog(t *testing.T) {
	e, dir := accessEnv(t)
	tok := e.token("ci", "repository:shop/web:pull,push")
	digest, m := e.pushImage("shop/web", "v1", tok, "amd64")
	// An image pushed by its digest alone (as an index's parts are) and
	// pulled so is not written down.
	cfg := e.pushBlob("shop/web", tok, []byte(`{"architecture":"arm64","os":"linux"}`))
	part := []byte(`{"schemaVersion":2,"mediaType":"` + manifest.OCIManifest + `","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + cfg + `","size":37},"layers":[]}`)
	a := e.do("PUT", "/v2/shop/web/manifests/"+blobstore.Digest(part), tok, part, "Content-Type", manifest.OCIManifest)
	if a.code != 201 {
		t.Fatalf("push a part: %d %s", a.code, a.body)
	}
	if a := e.do("GET", "/v2/shop/web/manifests/"+blobstore.Digest(part), tok, nil); a.code != 200 {
		t.Fatalf("pull a part: %d", a.code)
	}

	// containerd: the tag's digest (HEAD), then the image by it, through
	// the ingress; and a pull by the tag.
	agent := []string{"User-Agent", "containerd/2.0.4", "X-Forwarded-For", "10.0.0.5, 203.0.113.9"}
	if a := e.do("HEAD", "/v2/shop/web/manifests/v1", tok, nil, agent...); a.code != 200 {
		t.Fatalf("HEAD: %d", a.code)
	}
	if a := e.do("GET", "/v2/shop/web/manifests/"+digest, tok, nil, agent...); a.code != 200 {
		t.Fatalf("pull by digest: %d", a.code)
	}
	if a := e.do("GET", "/v2/shop/web/manifests/v1", tok, nil, "User-Agent", "docker/27.3.1 go/go1.24"); a.code != 200 {
		t.Fatalf("pull by tag: %d", a.code)
	}
	// A tag taken away through the registry's API, and an image deleted
	// from the UI (kartal-server asks for it).
	rootTok := e.token("root", "repository:shop/web:pull,push,delete")
	e.do("PUT", "/v2/shop/web/manifests/old", rootTok, m, "Content-Type", manifest.OCIManifest)
	if a := e.do("DELETE", "/v2/shop/web/manifests/old", rootTok, nil, "User-Agent", "crane/0.22"); a.code != 202 {
		t.Fatalf("untag: %d %s", a.code, a.body)
	}
	if a := e.do("DELETE", "/admin/v1/artifact?repo=shop/web&digest="+url.QueryEscape(blobstore.Digest(part)), "admin-secret", nil, UserHeader, "ayse"); a.code != 204 && a.code != 200 {
		t.Fatalf("delete from the UI: %d %s", a.code, a.body)
	}

	page := e.accessPage("")
	var got []string
	for _, x := range page.Entries {
		got = append(got, x.Action+" "+x.User+" "+x.Tag+strings.Join(x.Tags, ",")+" "+x.Forwarded+" "+x.Agent)
	}
	want := []string{
		"delete ayse   " + ServerAgent,
		"untag root old  crane/0.22",
		"push root old  Go-http-client/1.1",
		"pull ci v1  docker/27.3.1 go/go1.24",
		"pull ci v1 203.0.113.9 containerd/2.0.4",
		"push ci v1  Go-http-client/1.1",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the access log:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, x := range page.Entries {
		if x.Project != "shop" || x.Repo != "shop/web" {
			t.Errorf("an entry's place: %+v", x)
		}
		if x.Agent != ServerAgent && x.IP != "127.0.0.1" {
			t.Errorf("an entry's address: %+v", x)
		}
	}
	if page.Entries[4].Digest != digest || page.Entries[4].Tag != "" {
		t.Errorf("a pull by digest: %+v", page.Entries[4])
	}

	// What a query narrows to.
	if p := e.accessPage("action=pull"); len(p.Entries) != 2 {
		t.Errorf("pulls: %+v", p.Entries)
	}
	if p := e.accessPage("project=infra"); len(p.Entries) != 0 {
		t.Errorf("another project: %+v", p.Entries)
	}
	if p := e.accessPage("project=infra&repo=shop/web"); len(p.Entries) != 0 {
		t.Errorf("a project's query reaches another's repository: %+v", p.Entries)
	}
	if p := e.accessPage("q=CONTAINERD"); len(p.Entries) != 1 {
		t.Errorf("text: %+v", p.Entries)
	}
	if p := e.accessPage("user=root"); len(p.Entries) != 2 {
		t.Errorf("a user: %+v", p.Entries)
	}
	p := e.accessPage("limit=4")
	if len(p.Entries) != 4 || !p.More {
		t.Fatalf("a page: %d more=%v", len(p.Entries), p.More)
	}
	rest := e.accessPage("until=" + url.QueryEscape(p.Entries[3].Time.Format(time.RFC3339Nano)))
	if len(rest.Entries) != 2 || rest.More || rest.Entries[0].Action != "pull" {
		t.Errorf("the next page: %+v", rest)
	}
	if p := e.accessPage("since=" + url.QueryEscape(time.Now().Add(time.Hour).Format(time.RFC3339))); len(p.Entries) != 0 {
		t.Errorf("since later: %+v", p.Entries)
	}
	for _, bad := range []string{"action=steal", "since=yesterday", "limit=0", "since=2020-01-01T00:00:00Z&until=2026-01-01T00:00:00Z"} {
		if a := e.do("GET", "/admin/v1/access?"+bad, "admin-secret", nil); a.code != 400 {
			t.Errorf("%s: %d", bad, a.code)
		}
	}

	// It is in its file of the day, which a registry started again reads.
	e.reg.CloseAccessLog()
	if _, err := os.Stat(filepath.Join(dir, time.Now().UTC().Format(time.DateOnly)+".jsonl")); err != nil {
		t.Fatal(err)
	}
	again := newAccessLog(dir, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if p := again.query(AccessQuery{}, time.Now().UTC()); len(p.Entries) != len(want) {
		t.Errorf("read again: %d", len(p.Entries))
	}
}

// The days older than the log keeps go once a new day's file opens; a
// line being written is skipped.
func TestAccessLogKeepsItsDays(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -31).Format(time.DateOnly)
	kept := now.AddDate(0, 0, -29).Format(time.DateOnly)
	for _, day := range []string{old, kept} {
		os.WriteFile(filepath.Join(dir, day+".jsonl"), []byte(`{"time":"`+day+`T12:00:00Z","action":"pull","project":"shop","repo":"shop/web"}`+"\n"+`{"time":"`+day+`T12:00:01Z","act`), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a day"), 0o600)
	l := newAccessLog(dir, 30, slog.New(slog.NewTextHandler(io.Discard, nil)))
	l.add(Access{Time: now, Action: AccessPush, Project: "shop", Repo: "shop/web", Tag: "v2"})
	if _, err := os.Stat(filepath.Join(dir, old+".jsonl")); err == nil {
		t.Error("a day older than 30 is kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Error("a file not of the log went")
	}
	p := l.query(AccessQuery{Since: now.AddDate(0, 0, -40)}, now.Add(time.Second))
	if len(p.Entries) != 2 || p.Entries[0].Tag != "v2" || p.Entries[1].Time.Format(time.DateOnly) != kept {
		t.Errorf("the days kept: %+v", p.Entries)
	}
	// Without a directory it keeps the last lines in memory.
	m := newAccessLog("", 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for i := range accessMemory + 5 {
		m.add(Access{Time: now.Add(time.Duration(i) * time.Millisecond), Action: AccessPull, Repo: "shop/web"})
	}
	if p := m.query(AccessQuery{Limit: AccessLimit + 10}, now.Add(time.Hour)); len(p.Entries) != AccessLimit || !p.More {
		t.Errorf("in memory: %d %v", len(p.Entries), p.More)
	}
	if len(m.mem) > 2*accessMemory {
		t.Errorf("kept in memory: %d", len(m.mem))
	}
}
