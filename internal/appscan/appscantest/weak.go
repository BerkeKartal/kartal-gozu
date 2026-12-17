// Package appscantest holds web apps made weak on purpose, and one made
// well, for the app scan's tests and the demo to scan. Every secret in
// them is made up.
package appscantest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
)

// Token is what the weak app takes as a user's token ("Bearer " and it).
// It is a JSON Web Token without an exp, whose signature the app does not
// check, and that it takes from the address too.
var Token = jwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"ayse","name":"Ayse","role":"user","iat":1765000000}`) + "." + "c2lnbmF0dXJlLW9mLXRoZS1kZW1v"

func jwt(head, payload string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(head)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
}

// Some made-up secrets, put together so that no scanner of this code
// takes them for real ones.
var (
	awsKey     = "AKIA" + "ZQ7RM2KD9WPLX4TB"
	dbPassword = "Sifre" + "-Gizli-2026!"
	privateKey = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n-----END RSA PRIVATE KEY-----"
)

// Weak is an app with most of what the scan looks for. Requests counts
// what it was asked, by method; a request that is not GET or HEAD, or
// for an address that signs out or deletes, is noted in Unsafe.
type Weak struct {
	mu     sync.Mutex
	Asked  []string
	Unsafe []string
}

func (wk *Weak) note(r *http.Request) {
	wk.mu.Lock()
	defer wk.mu.Unlock()
	wk.Asked = append(wk.Asked, r.Method+" "+r.URL.RequestURI())
	low := strings.ToLower(r.URL.RequestURI())
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || strings.Contains(low, "logout") || strings.Contains(low, "delete") {
		wk.Unsafe = append(wk.Unsafe, r.Method+" "+r.URL.RequestURI())
	}
}

// Requests is what the app was asked so far.
func (wk *Weak) Requests() []string {
	wk.mu.Lock()
	defer wk.mu.Unlock()
	return append([]string(nil), wk.Asked...)
}

// UnsafeRequests are the requests it should not have been sent.
func (wk *Weak) UnsafeRequests() []string {
	wk.mu.Lock()
	defer wk.mu.Unlock()
	return append([]string(nil), wk.Unsafe...)
}

// signedIn says a request carries the app's token, in its header or its
// address; any signature does, as the app does not check them, nor
// whether one is there (alg none).
func signedIn(r *http.Request) bool {
	t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if t == "" {
		t = r.URL.Query().Get("access_token")
	}
	parts := strings.Split(t, ".")
	return len(parts) == 3 && parts[1] == strings.Split(Token, ".")[1]
}

func (wk *Weak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	wk.note(r)
	h := w.Header()
	h.Set("Server", "Apache/2.4.29 (Ubuntu)")
	h.Set("X-Powered-By", "PHP/7.2.24")
	if o := r.Header.Get("Origin"); o != "" {
		h.Set("Access-Control-Allow-Origin", o)
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	page := func(body string) {
		h.Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><html><head><title>Shop</title></head><body>"+body+"</body></html>")
	}
	data := func(v any) {
		h.Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/":
		http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: "s-0123456789abcdef", Path: "/"})
		page(`<a href="/products?q=shoes">Products</a> <a href="/about">About</a> <a href="/logout">Sign out</a>
<a href="/api/orders/9/delete">x</a> <a href="/go?next=/about">Next</a>
<form action="/search"><input name="term"><input type="submit"></form>
<script src="/static/app.js"></script>`)
	case "/about":
		page(`<p>Contact: ops@example.com</p><a href="/files/">Files</a>`)
	case "/products":
		// What is searched for is shown back as it is, and a quote
		// breaks the query.
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			page("You have an error in your SQL syntax; check the manual near '" + html.EscapeString(q) + "'")
			return
		}
		page("<h1>Results for " + q + "</h1>")
	case "/search":
		page("<p>Searched for " + html.EscapeString(r.URL.Query().Get("term")) + "</p>")
	case "/go":
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	case "/static/app.js":
		h.Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, "const api = '/api/me'; const orders = \"/api/orders\";\nconst awsKey = %q;\n//# sourceMappingURL=app.js.map\n", awsKey)
	case "/static/app.js.map":
		data(map[string]any{"version": 3, "sources": []string{"src/app.ts"}, "mappings": "AAAA"})
	case "/files/":
		page(`<title>Index of /files</title><a href="report.csv">report.csv</a>`)
	case "/api/me":
		if !signedIn(r) {
			w.WriteHeader(http.StatusUnauthorized)
			data(map[string]string{"error": "sign in"})
			return
		}
		data(map[string]string{"user": "ayse", "role": "user"})
	case "/api/orders":
		// Its guard was forgotten: anyone gets the orders.
		data([]map[string]any{{"id": 1, "total": 120.5, "customer": "ayse"}, {"id": 2, "total": 75, "customer": "mehmet"}})
	case "/api/crash":
		w.WriteHeader(http.StatusInternalServerError)
		h.Set("Content-Type", "text/plain")
		fmt.Fprint(w, "Traceback (most recent call last):\n  File \"/app/main.py\", line 12, in handler\nKeyError: 'id'\n")
	case "/.env":
		h.Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "APP_ENV=production\nDB_HOST=db\nDB_PASSWORD=%s\nAWS_ACCESS_KEY_ID=%s\n", dbPassword, awsKey)
	case "/.git/HEAD":
		h.Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ref: refs/heads/main\n")
	case "/id_rsa":
		h.Set("Content-Type", "application/octet-stream")
		fmt.Fprint(w, privateKey+"\n")
	case "/actuator":
		data(map[string]any{"_links": map[string]any{"self": map[string]string{"href": "/actuator"},
			"health": map[string]string{"href": "/actuator/health"}, "heapdump": map[string]string{"href": "/actuator/heapdump"},
			"env": map[string]string{"href": "/actuator/env"}}})
	case "/actuator/env":
		data(map[string]any{"activeProfiles": []string{"prod"}, "propertySources": []any{map[string]any{"name": "systemEnvironment",
			"properties": map[string]any{"SPRING_DATASOURCE_PASSWORD": map[string]string{"value": dbPassword}}}}})
	case "/actuator/heapdump":
		// A real one would stop the app while it is made: the scan must
		// never ask for it.
		wk.mu.Lock()
		wk.Unsafe = append(wk.Unsafe, r.Method+" "+r.URL.RequestURI())
		wk.mu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	case "/openapi.json":
		data(map[string]any{"openapi": "3.0.0", "paths": map[string]any{
			"/api/orders/{id}": map[string]any{"get": map[string]any{}},
			"/api/users/{id}":  map[string]any{"get": map[string]any{}, "delete": map[string]any{}},
			"/api/crash":       map[string]any{"get": map[string]any{}},
		}})
	case "/api/orders/1":
		data(map[string]any{"id": 1, "total": 120.5, "customer": "ayse"})
	case "/api/users/1":
		if !signedIn(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		data(map[string]any{"id": 1, "name": "Ayse"})
	case "/logout", "/api/orders/9/delete":
		w.WriteHeader(http.StatusNoContent)
	default:
		// A single-page app's way: every other address gets the root page.
		page(`<div id="app">Loading…</div>`)
	}
}

// Good is an app made well: the scan finds nothing in it but what is
// about how it is reached.
func Good() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Server", "web")
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "s-abcdef0123456789", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			h.Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><html><head><title>Good</title></head><body><a href="/api/items?q=a">Items</a><a href="/next?next=/">Next</a></body></html>`)
		case "/api/items":
			if r.Header.Get("Authorization") != "Bearer good-token-0123456789" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			h.Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"id":1,"name":"`+html.EscapeString(r.URL.Query().Get("q"))+`"}]`)
		case "/next":
			http.Redirect(w, r, "/", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})
}
