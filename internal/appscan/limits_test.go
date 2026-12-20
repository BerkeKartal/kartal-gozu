package appscan

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// What the crawl saw as a user is kept for the checks after it, but not
// whole: an app of large answers would fill the agent's memory (its limit
// is 128 MiB) with them.
func TestKeptPagesAreSmall(t *testing.T) {
	const pages, size = 150, 512 << 10
	body := bytes.Repeat([]byte("0123456789abcdef"), size/16)
	var mu sync.Mutex
	var heap uint64
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<!doctype html><html><body>")
			for i := range pages {
				fmt.Fprintf(w, `<a href="/api/items/%d">%d</a>`, i, i)
			}
			fmt.Fprint(w, "</body></html>")
		case strings.HasPrefix(r.URL.Path, "/api/items/") && r.Header.Get("Authorization") == "":
			// Asked again as anyone: the crawl is over, and what it
			// kept is in memory.
			mu.Lock()
			if heap == 0 {
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				heap = m.HeapAlloc
			}
			mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(r.URL.Path, "/api/items/"):
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}), Options{MaxRequests: 600, Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: goodToken}}})
	mu.Lock()
	defer mu.Unlock()
	if heap == 0 {
		t.Fatalf("nothing asked again as anyone (%d requests)", rep.Requests)
	}
	if heap > 40<<20 {
		t.Errorf("%d MiB in use after the crawl of %d answers of %d KiB", heap>>20, pages, size>>10)
	}
}

// An API that answers a refused token with 200 and its error, as GraphQL
// does, answers as long as it answers the right one: that is no token
// accepted.
func TestRefusedWith200(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	tok := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"ayse","iat":1765000000,"exp":1765003600}`)) + ".c2lnbmF0dXJl"
	right := `{"data":{"me":{"name":"Ayse","id":"u-1001","role":"user","city":"Ankara"}}}`
	wrong := `{"errors":[{"message":"invalid token: sign in again","code":"UNAUTHENTICATED"}]}`
	pad := func(s string, n int) string { return s + strings.Repeat(" ", max(0, n-len(s))) }
	n := max(len(right), len(wrong))
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><body><a href="/api/me">Me</a></body></html>`)
		case "/api/me":
			w.Header().Set("Content-Type", "application/json")
			switch r.Header.Get("Authorization") {
			case "":
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"sign in"}`)
			case "Bearer " + tok:
				fmt.Fprint(w, pad(right, n))
			default:
				fmt.Fprint(w, pad(wrong, n))
			}
		default:
			http.NotFound(w, r)
		}
	}), Options{Active: true, Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + tok}}})
	for _, c := range []string{"app-jwt-signature-unchecked", "app-jwt-alg-none-accepted"} {
		if slices.Contains(checks(rep), c) {
			t.Errorf("%s, where every changed token was refused", c)
		}
	}
}

// A script, and its source map, are code: the text of an error in them is
// what the app shows when one happens.
func TestErrorsInCode(t *testing.T) {
	const script = "function load(){try{return api()}catch(e){if(String(e).includes('Incorrect syntax near'))return retry();" +
		"throw new Error('Traceback (most recent call last): see the log')}}\n//# sourceMappingURL=app.js.map\n"
	sourceMap := `{"version":3,"sources":["src/app.ts"],"sourcesContent":["// Fails as:\n//   at load (/srv/app/src/app.ts:12:5)\n` +
		`if (msg.includes(\"Incorrect syntax near\")) retry();"],"mappings":"AAAA"}`
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><html><body><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, script)
		case "/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, sourceMap)
		default:
			http.NotFound(w, r)
		}
	}), Options{MaxRequests: 120})
	if !slices.Contains(checks(rep), "app-source-map") {
		t.Fatalf("source map not found: %v", checks(rep))
	}
	if f, ok := findingOf(rep, "app-error-details"); ok {
		t.Errorf("an error in code taken for one shown: %+v", f)
	}
}

// A path left out stays out however its address is written.
func TestExcludedWrittenOtherwise(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.EscapedPath())
		mu.Unlock()
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<!doctype html><html><body><a href="/Admin/users">a</a> <a href="/ADMIN/x">b</a>`+
			` <a href="/%2fadmin/q">c</a> <a href="/shop">d</a></body></html>`)
	}), Options{MaxRequests: 120, Exclude: []string{"/admin"}})
	mu.Lock()
	defer mu.Unlock()
	for _, p := range asked {
		if strings.Contains(strings.ToLower(oneSlash(strings.ReplaceAll(strings.ToLower(p), "%2f", "/"))), "/admin") {
			t.Errorf("asked for %s, left out as /admin", p)
		}
	}
	if !slices.Contains(asked, "/shop") {
		t.Errorf("the rest not crawled: %q", asked)
	}
}

// A session cookie cleared, set to expire in 1970, is not one set, and a
// header that names software but no version tells no version.
func TestClearedCookieAndBareSoftware(t *testing.T) {
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Add("Set-Cookie", "SESSIONID=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><html><body>Hi</body></html>")
	}), Options{MaxRequests: 80})
	for _, c := range checks(rep) {
		if strings.HasPrefix(c, "app-cookie-") || c == "app-version" {
			t.Errorf("%s found", c)
		}
	}
}

// Each error signature's hints let through what it is there to find.
func TestErrorSignatureHints(t *testing.T) {
	samples := map[string]string{
		"Python traceback":                      "Traceback (most recent call last):\n  File \"app.py\", line 3",
		"Java stack trace":                      "java.lang.NullPointerException\n\tat com.shop.Orders.list(Orders.java:42)",
		".NET stack trace":                      "System.InvalidOperationException: Sequence contains no elements",
		"ASP.NET Core developer exception page": "<h1>An unhandled exception occurred while processing the request.</h1>",
		"ASP.NET error page":                    "<h1>Server Error in '/' Application.</h1>",
		"Go panic":                              "panic: oops\n\ngoroutine 1 [running]:\nmain.main()",
		"Node.js stack trace":                   "TypeError: x is undefined\n    at load (/srv/app/index.js:12:5)",
		"Django debug page":                     "You're seeing this error because you have <code>DEBUG = True</code> in your settings",
		"Rails exception page":                  "<title>Action Controller: Exception caught</title>",
		"Laravel error page":                    `Illuminate\Database\QueryException`,
		"PHP error":                             "<b>Warning</b>:  include(x.php): failed to open stream in <b>/var/www/a.php</b> on line <b>7</b>",
		"Spring error page":                     "<h1>Whitelabel Error Page</h1>",
		"SQL error":                             "Unclosed quotation mark after the character string 'x'.",
	}
	for _, sig := range errorSignatures {
		b, ok := samples[sig.name]
		if !ok {
			t.Errorf("no sample of %s", sig.name)
			continue
		}
		if !sig.re.MatchString(b) || !sig.in(b, strings.ToLower(b)) {
			t.Errorf("%s: its sample is not found", sig.name)
		}
	}
	for _, b := range []string{"you have an error in your SQL syntax; check the manual", "ERROR: syntax error at or near \"'\"", "ORA-01756: quoted string not properly terminated", "SQLSTATE[42000]: Syntax error"} {
		if !sqlError([]byte(b)) {
			t.Errorf("SQL error not found in %q", b)
		}
	}
}

// BenchmarkLookLargeAnswer is what a large answer costs to look at.
func BenchmarkLookLargeAnswer(b *testing.B) {
	var list bytes.Buffer
	list.WriteString(`{"items":[`)
	for i := 0; list.Len() < 1<<20; i++ {
		fmt.Fprintf(&list, `{"id":%d,"name":"item %d","price":%d},`, i, i, i%97)
	}
	list.WriteString(`{}]}`)
	s := &scanner{opt: Options{}, found: map[string]*protocol.AppFinding{}, counted: map[string]bool{}}
	s.base, _ = url.Parse("http://shop.test/")
	p := &page{url: s.base, status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: list.Bytes(), media: "application/json"}
	b.ResetTimer()
	for range b.N {
		s.look(p)
	}
}

func TestExcludedInScope(t *testing.T) {
	base, _ := url.Parse("http://shop.test/")
	s := &scanner{base: base, opt: Options{Exclude: []string{"/admin", "/Reports/"}}}
	for _, c := range []struct {
		path string
		in   bool
	}{
		{"/admin/users", false}, {"/Admin/users", false}, {"//admin/users", false}, {"/%2Fadmin/users", false},
		{"/reports/2026", false}, {"/REPORTS//2026", false}, {"/administrator", false},
		{"/shop/admin", true}, {"/reports", true}, {"/orders", true},
	} {
		// As the crawl has it: the path as written, and decoded.
		dec, _ := url.PathUnescape(c.path)
		u := &url.URL{Scheme: "http", Host: "shop.test", Path: dec, RawPath: c.path}
		if got := s.inScope(u); got != c.in {
			t.Errorf("inScope(%s) = %v, want %v", c.path, got, c.in)
		}
	}
}
