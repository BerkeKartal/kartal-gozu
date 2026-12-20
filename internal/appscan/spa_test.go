package appscan

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// spa is a single-page app as a bundler makes it: every address that is
// not a file or the API is answered the same page, which loads a script;
// the script names the API and loads a part of itself on demand, which
// names more of the API in a template. /api/orders needs a token;
// /api/settings answers anyone what it answers a signed-in user.
func spa(token string) http.Handler {
	const index = `<!doctype html><html><head><meta charset="utf-8"><title>Shop</title>` +
		`<script type="module" crossorigin src="/assets/index-a1b2c3.js"></script></head><body><div id="root"></div></body></html>`
	const main = `const P="lib/polyfills.js",O="/api/orders";function l(t){return fetch(O,{headers:{Authorization:"Bearer "+t}})}` +
		`const r=()=>__vitePreload(()=>import("./Settings-d4e5f6.js"),__vite__mapDeps([0,1]));` +
		`function __vite__mapDeps(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Settings-d4e5f6.js","assets/Settings-d4e5f6.css"])))` +
		`{return i.map(i=>d[i])}`
	const part = "export const tab=(t)=>fetch(`/api/settings?tab=${t}`);export const a=(k)=>fetch(`/api/accounts/${k}/limits`);"
	settings := `{"settings":{"currency":"TRY","approvalLimit":250000,"bankAccount":"main"}}`
	orders := `{"orders":[{"id":"o-1001","total":1250,"customer":"c-77"},{"id":"o-1002","total":90,"customer":"c-12"}]}`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signedIn := r.Header.Get("Authorization") == "Bearer "+token
		switch {
		case r.URL.Path == "/assets/index-a1b2c3.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, main)
		case r.URL.Path == "/assets/Settings-d4e5f6.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, part)
		case r.URL.Path == "/api/orders":
			w.Header().Set("Content-Type", "application/json")
			if !signedIn {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"sign in"}`)
				return
			}
			fmt.Fprint(w, orders)
		case r.URL.Path == "/api/settings", r.URL.Path == "/api/accounts":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, settings)
		case strings.HasPrefix(r.URL.Path, "/api/"), strings.HasPrefix(r.URL.Path, "/assets/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, index)
		}
	})
}

func spaToken(exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		enc([]byte(fmt.Sprintf(`{"sub":"ayse","iat":%d,"exp":%d}`, exp.Add(-5*time.Minute).Unix(), exp.Unix()))) + ".c2lnbmF0dXJl"
}

// Tokens often last minutes: one given earlier has expired by the scan,
// one given just before may expire during it. Either is told as such,
// with when, not as a token that may be wrong.
func TestExpiredToken(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 16, 29, 0, 0, time.UTC)
	before := spaToken(t0.Add(-9 * time.Minute))
	rep := scanOf(t, spa("another-token"), Options{Now: func() time.Time { return t0 },
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + before}}})
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool {
		return strings.Contains(s, "ayse's token had expired before the scan began, at 2026-12-18 16:20:00 UTC")
	}) {
		t.Errorf("a token expired before the scan: skipped %q", rep.Skipped)
	}

	during := spaToken(t0.Add(2 * time.Minute))
	calls := 0
	later := func() time.Time {
		calls++
		if calls == 1 {
			return t0
		}
		return t0.Add(5 * time.Minute)
	}
	// The app takes it for a few requests, then, as it has ended, no more.
	var mu sync.Mutex
	taken := 0
	app := spa(during)
	ending := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			mu.Lock()
			taken++
			ended := taken > 3
			mu.Unlock()
			if ended {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		app.ServeHTTP(w, r)
	})
	rep = scanOf(t, ending, Options{Now: later,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + during}}})
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool {
		return strings.Contains(s, "ayse's token expired during the scan, at 2026-12-18 16:31:00 UTC")
	}) {
		t.Errorf("a token that expired during the scan: skipped %q", rep.Skipped)
	}
	// One the app never refused was not refused after it ended.
	calls = 0
	rep = scanOf(t, spa(during), Options{Now: later,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + during}}})
	if slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "refused") }) {
		t.Errorf("a token the app took all through the scan: skipped %q", rep.Skipped)
	}

	fresh := spaToken(t0.Add(time.Hour))
	rep = scanOf(t, spa(fresh), Options{Now: func() time.Time { return t0 },
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + fresh}}})
	if slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "expired") }) {
		t.Errorf("a token valid for an hour more: skipped %q", rep.Skipped)
	}
}

// A single-page app answers every address with the same page, its home
// page too: the scan follows the home page's script all the same, its
// parts loaded on demand, and the API they name, as the user it was given;
// so it finds the address that answers anyone what needs signing in beside
// it.
func TestSinglePageApp(t *testing.T) {
	tok := spaToken(time.Now().Add(time.Hour))
	var asked sync.Map
	app := spa(tok)
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.Path, true)
		app.ServeHTTP(w, r)
	}), Options{Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + tok}}})
	open := findingsOf(rep, "app-no-auth")
	if !slices.ContainsFunc(open, func(f protocol.AppFinding) bool { return f.Path == "/api/settings" }) {
		t.Errorf("/api/settings, open to anyone beside /api/orders, not found: %v; skipped %q", checks(rep), rep.Skipped)
	}
	if _, ok := asked.Load("/assets/Settings-d4e5f6.js"); !ok {
		t.Error("the part of the script loaded on demand was not looked at")
	}
	if _, ok := asked.Load("/lib/polyfills.js"); ok {
		t.Error("a name of a library in the bundle was asked for at the app")
	}
	for _, s := range rep.Skipped {
		if strings.Contains(s, "ayse") {
			t.Errorf("the scan did not get to what ayse signs in for: %q", s)
		}
	}
}

// A bundle in one piece holds its libraries first and the app's own code
// after them, megabytes in: the API it names, the keys built into it, and
// its source map's name at the very end; before them, the libraries name
// an address of their own hundreds of times. A second script names its
// source map in a header.
func TestLargeBundle(t *testing.T) {
	key := "AKIA" + "ZQ7RM2KD9WPLX4TB"
	var lib strings.Builder
	for i := 0; lib.Len() < 3<<20; i++ {
		if i < 600 {
			fmt.Fprintf(&lib, "function f%d(e){return e?\"/static/blank.html\":null}\n", i)
		}
		fmt.Fprintf(&lib, "function l%d(e,t){return e===t?null:{v:e,n:%d}}\n", i, i)
	}
	app := lib.String() + "const R=\"/api/reports\",K=\"" + key + "\";" +
		"export const rows=(id)=>fetch(`/api/ledgers/${id}/rows`);\n//# sourceMappingURL=index-9f8e7d.js.map\n"
	const index = `<!doctype html><html><head><title>Books</title><script type="module" src="/assets/index-9f8e7d.js"></script>` +
		`<script src="/assets/vendor-1a2b.js"></script></head><body><div id="root"></div></body></html>`
	var asked sync.Map
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.Path, true)
		switch r.URL.Path {
		case "/assets/index-9f8e7d.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, app)
		case "/assets/vendor-1a2b.js":
			w.Header().Set("Content-Type", "text/javascript")
			w.Header().Set("SourceMap", "/assets/vendor-1a2b.js.map")
			fmt.Fprint(w, "export const v=1;")
		case "/assets/index-9f8e7d.js.map", "/assets/vendor-1a2b.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["src/main.ts"],"mappings":"AAAA"}`)
		case "/api/reports", "/api/ledgers":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"items":[]}`)
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, index)
		default:
			http.NotFound(w, r)
		}
	}), Options{})
	for _, p := range []string{"/api/reports", "/api/ledgers", "/assets/index-9f8e7d.js.map", "/assets/vendor-1a2b.js.map"} {
		if _, ok := asked.Load(p); !ok {
			t.Errorf("%s, named in a script, was not asked for", p)
		}
	}
	if !slices.ContainsFunc(findingsOf(rep, "app-secret"), func(f protocol.AppFinding) bool { return f.Path == "/assets/index-9f8e7d.js" }) {
		t.Errorf("the key built into the app's code, 3 MiB into its bundle, was not found: %v", checks(rep))
	}
	if maps := findingsOf(rep, "app-source-map"); len(maps) != 1 || maps[0].Count != 2 {
		t.Errorf("published source maps: %+v, want one finding of 2", maps)
	}
}

// An API whose pages link nowhere is named path by path, as many as a
// target holds, and each is asked for as each user, as many as a scan
// asks as: given the requests, none is left out. Each is asked for again
// as anyone once, to compare with what each user was answered.
func TestEveryPathAsEveryUser(t *testing.T) {
	const paths = 100
	var mu sync.Mutex
	asked := map[string]int{}
	var ids []protocol.AppIdentity
	for i := range MaxIdentities {
		ids = append(ids, protocol.AppIdentity{Name: fmt.Sprintf("user%d", i), Header: "Authorization", Value: fmt.Sprintf("Bearer token-%d", i)})
	}
	var named []string
	for i := range paths {
		named = append(named, fmt.Sprintf("/api/p%d", i))
	}
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path+" "+r.Header.Get("Authorization")]++
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/api/p") {
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"sign in"}`)
				return
			}
			fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
			return
		}
		http.NotFound(w, r)
	}), Options{MaxRequests: MaxRequests, Paths: named, Identities: ids})
	missed := 0
	for _, id := range ids {
		for _, p := range named {
			if asked[p+" "+id.Value] == 0 {
				missed++
			}
		}
	}
	if missed > 0 {
		t.Errorf("%d of the %d paths given, as the %d users, not asked for (%d requests); skipped %q", missed, paths*len(ids), len(ids), rep.Requests, rep.Skipped)
	}
	for _, p := range named {
		if n := asked[p+" "]; n != 1 {
			t.Errorf("%s asked for as anyone %d times, want once", p, n)
		}
	}
	for _, s := range rep.Skipped {
		if strings.HasPrefix(s, "only the first") {
			t.Errorf("skipped %q", s)
		}
	}
}

// A crawl that stops at the pages it looks at says so: more requests
// would not take it further.
func TestCrawlStopsAtItsPages(t *testing.T) {
	var named []string
	for i := range maxPages + 50 {
		named = append(named, fmt.Sprintf("/p/%d", i))
	}
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<!doctype html><title>%s</title>", r.URL.Path)
	}), Options{MaxRequests: MaxRequests, Paths: named})
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool {
		return strings.HasPrefix(s, fmt.Sprintf("the crawl stopped at the %d pages it looks at, with ", maxPages))
	}) {
		t.Errorf("skipped %q", rep.Skipped)
	}
}

// A scan that runs out of time says so; and what it did not get to
// compare says nothing of the users' tokens: the app here asks anyone to
// sign in, and was not asked as anyone before the time ran out.
func TestScanRunsOutOfTime(t *testing.T) {
	var named []string
	for i := range 100 {
		named = append(named, fmt.Sprintf("/api/p%d", i))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/p") {
			http.NotFound(w, r)
			return
		}
		time.Sleep(10 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer token-0" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"sign in"}`)
			return
		}
		fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	rep, err := Scan(ctx, Options{Base: srv.URL, Sleep: noSleep, MaxRequests: MaxRequests, Paths: named,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer token-0"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.HasPrefix(s, "the scan ran out of time after ") }) {
		t.Errorf("a scan out of time: skipped %q", rep.Skipped)
	}
	for _, s := range rep.Skipped {
		if strings.Contains(s, "ayse") {
			t.Errorf("a scan out of time tells of ayse's token: %q", s)
		}
	}
}

// An app that answers a token an hour after it ended, where it asks anyone
// to sign in, does not look when its tokens end: a token once stolen stays
// good. A few minutes after is the leeway of clocks; and beside a session's
// cookie, what is answered may be the session.
func TestExpiredTokenAccepted(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 16, 29, 0, 0, time.UTC)
	now := func() time.Time { return t0 }
	old := spaToken(t0.Add(-time.Hour))
	rep := scanOf(t, spa(old), Options{Now: now,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + old}}})
	got := findingsOf(rep, "app-jwt-expired-accepted")
	if len(got) != 1 || got[0].Identity != "ayse" || got[0].Severity != "HIGH" || got[0].Detail != "it expired at 2026-12-18 15:29:00 UTC, before the scan began" {
		t.Errorf("a token taken an hour after it ended: %+v; checks %v", got, checks(rep))
	}
	if slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "give a new one") }) {
		t.Errorf("the token the app took is told to be given anew: %q", rep.Skipped)
	}

	recent := spaToken(t0.Add(-2 * time.Minute))
	rep = scanOf(t, spa(recent), Options{Now: now,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + recent}}})
	if got := findingsOf(rep, "app-jwt-expired-accepted"); len(got) != 0 {
		t.Errorf("a token taken two minutes after it ended: %+v", got)
	}

	for v, alone := range map[string]bool{"Bearer " + old: true, old: true, "token=" + old: false, "session=abc; jwt=" + old: false, old + "; session=abc": false} {
		if tokenAlone(v) != alone {
			t.Errorf("tokenAlone(%.20q…) = %v", v, !alone)
		}
	}
}

// webpack's runtime makes the names of the parts it loads on demand when
// it loads them, of a folder, the part's ID or name and its hash, from maps
// in it: as Create React App puts it in the page, Next.js in a script of
// its own under /_next/, Angular with no folder, webpack 4 with an empty
// map of names. The parts it names are looked at, and what they name.
func TestWebpackChunks(t *testing.T) {
	type file struct{ media, body string }
	html := func(head string) file {
		return file{"text/html; charset=utf-8", "<!doctype html><html><head>" + head + "</head><body><div id=\"root\"></div></body></html>"}
	}
	js := func(body string) file { return file{"application/javascript", body} }
	for _, c := range []struct {
		name  string
		files map[string]file
		want  []string
	}{{
		name: "create-react-app",
		files: map[string]file{
			"/": html(`<script>!function(){"use strict";var e,t,r={};r.p="/",r.u=function(e){return"static/js/"+e+"."+{218:"0c7b3c64",500:"3b1f8e2a"}[e]+".chunk.js"},r.miniCssF=function(e){return"static/css/"+e+"."+{500:"77aa11bb"}[e]+".chunk.css"}}();</script>` +
				`<script defer="defer" src="/static/js/main.1a2b3c4d.js"></script>`),
			"/static/js/main.1a2b3c4d.js":      js(`console.log(1)`),
			"/static/js/218.0c7b3c64.chunk.js": js(`export const a=1`),
			"/static/js/500.3b1f8e2a.chunk.js": js(`const u="/api/invoices";`),
		},
		want: []string{"/static/js/218.0c7b3c64.chunk.js", "/static/js/500.3b1f8e2a.chunk.js", "/api/invoices"},
	}, {
		name: "next",
		files: map[string]file{
			"/": html(`<script src="/_next/static/chunks/webpack-5c6d7e8f.js" defer=""></script>`),
			"/_next/static/chunks/webpack-5c6d7e8f.js":  js(`!function(){var r={};r.u=function(e){return"static/chunks/"+(({305:"settings"}[e]||e)+"."+{305:"9a8b7c6d",412:"1f2e3d4c"}[e]+".js")},r.p="/_next/"}();`),
			"/_next/static/chunks/settings.9a8b7c6d.js": js("fetch(`/api/settings/${id}`)"),
			"/_next/static/chunks/412.1f2e3d4c.js":      js(`export const b=2`),
		},
		want: []string{"/_next/static/chunks/settings.9a8b7c6d.js", "/_next/static/chunks/412.1f2e3d4c.js", "/api/settings"},
	}, {
		name: "angular",
		files: map[string]file{
			"/":                                    html(`<script src="runtime.3e4f5a6b.js" type="module"></script>`),
			"/runtime.3e4f5a6b.js":                 js(`(()=>{var r={};r.u=e=>e+"."+{"src_app_admin_module_ts":"5e6f7a8b",592:"0a1b2c3d"}[e]+".js",r.p=""})();`),
			"/src_app_admin_module_ts.5e6f7a8b.js": js(`const x='/api/admin/users';`),
			"/592.0a1b2c3d.js":                     js(`export const c=3`),
		},
		want: []string{"/src_app_admin_module_ts.5e6f7a8b.js", "/592.0a1b2c3d.js", "/api/admin/users"},
	}, {
		name: "webpack-4",
		files: map[string]file{
			"/":                                   html(`<script src="/static/js/runtime-main.ab12cd34.js"></script>`),
			"/static/js/runtime-main.ab12cd34.js": js(`!function(e){function i(e){return a.p+"static/js/"+({}[e]||e)+"."+{0:"ab12cd34",3:"ef56ab78"}[e]+".chunk.js"}var a={};a.p="/"}([]);`),
			"/static/js/0.ab12cd34.chunk.js":      js(`export default 0`),
			"/static/js/3.ef56ab78.chunk.js":      js(`var r="/api/reports/daily"`),
		},
		want: []string{"/static/js/0.ab12cd34.chunk.js", "/static/js/3.ef56ab78.chunk.js", "/api/reports/daily"},
	}} {
		t.Run(c.name, func(t *testing.T) {
			var asked sync.Map
			scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked.Store(r.URL.Path, true)
				f, ok := c.files[r.URL.Path]
				if !ok && strings.HasPrefix(r.URL.Path, "/api/") {
					f, ok = file{"application/json", `{"items":[]}`}, true
				}
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", f.media)
				fmt.Fprint(w, f.body)
			}), Options{})
			for _, p := range c.want {
				if _, ok := asked.Load(p); !ok {
					t.Errorf("%s was not asked for", p)
				}
			}
			if _, ok := asked.Load("/static/css/500.77aa11bb.chunk.css"); ok {
				t.Error("a part of the styles was asked for")
			}
		})
	}
}
