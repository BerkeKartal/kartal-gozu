package appscan

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Pages made small have no quotes around their addresses, as those of
// Vue's build tool: their scripts are found all the same, and what only
// looks like one in a script's text is not asked for.
func TestLinksWithoutQuotes(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	html := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			html(w, `<!DOCTYPE html><html lang=tr><head><link href=/css/app.css rel=preload as=style><title>Shop</title></head><body>`+
				`<a class=x href=/orders>Orders</a><form action=/find method=get><input name=q></form>`+
				`<script>if(a<b)go.href=where.next;</script><script src=/js/app.1a2b.js></script></body></html>`)
		case "/js/app.1a2b.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `const u="/api/ping"`)
		case "/orders":
			html(w, "<p>none")
		case "/find":
			html(w, "<p>"+r.URL.Query().Get("q"))
		default:
			http.NotFound(w, r)
		}
	}), Options{MaxRequests: 300, Active: true})
	for _, p := range []string{"/js/app.1a2b.js", "/orders", "/api/ping"} {
		if !slices.Contains(asked, p) {
			t.Errorf("%s not asked for", p)
		}
	}
	for _, p := range asked {
		if strings.Contains(p, "where") || strings.HasSuffix(p, ".css") {
			t.Errorf("%s asked for", p)
		}
	}
	if f, ok := findingOf(rep, "app-reflected-input"); !ok || f.Path != "/find?q=" {
		t.Errorf("a form without quotes: %+v %v", f, checks(rep))
	}
}

// An app that lets itself be asked only so often is waited for, and asked
// more slowly; one that goes on refusing is said not to be looked at.
func TestAskedTooFast(t *testing.T) {
	var mu sync.Mutex
	n := 0
	open := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<p>shop")
		case "/.env":
			fmt.Fprint(w, "DB_HOST=db\nDB_USER=shop\nAPP_NAME=shop\n")
		default:
			http.NotFound(w, r)
		}
	}
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		// Every other request is one too many.
		refuse := n%2 == 0
		mu.Unlock()
		if refuse {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		open(w, r)
	}), Options{MaxRequests: 400})
	if _, ok := findingOf(rep, "app-env-file"); !ok {
		t.Errorf("an .env behind a rate limit: %v", checks(rep))
	}
	if len(rep.Skipped) != 0 {
		t.Errorf("all was answered in the end: %v", rep.Skipped)
	}

	n = 0
	rep = scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		refuse := n > 10
		mu.Unlock()
		if refuse {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		open(w, r)
	}), Options{MaxRequests: 400})
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "with 429") }) {
		t.Errorf("refused from the tenth on, and not said: %v", rep.Skipped)
	}
}

func TestSessionCookieNames(t *testing.T) {
	for name, want := range map[string]bool{
		"connect.sid": true, "sid": true, "SID": true, "shop_sid": true, "sid_v2": true, "JSESSIONID": true, "auth": true, "Authorization": true,
		"access_token": true, "sidebar_state": false, "sidebar:state": false, "author": false, "inside": false, "theme": false, "csrftoken": false,
	} {
		if sessionCookie(name) != want {
			t.Errorf("%s: a session's: %v", name, !want)
		}
	}
}
