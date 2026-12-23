package appscan

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// scanOf scans h with opt, the address filled in.
func scanOf(t *testing.T, h http.Handler, opt Options) protocol.AppScanReport {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	opt.Base, opt.Sleep = srv.URL, noSleep
	rep, err := Scan(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func findingsOf(r protocol.AppScanReport, check string) []protocol.AppFinding {
	var out []protocol.AppFinding
	for _, f := range r.Findings {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

// A token made to be valid until the year 9999 is valid for long: more
// seconds than a Duration holds.
func TestTokenValidForever(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	tok := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"ayse","iat":1765000000,"exp":253402300799}`)) + ".c2lnbmF0dXJl"
	rep := scanOf(t, http.NotFoundHandler(), Options{MaxRequests: 30,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + tok}}})
	f, ok := findingOf(rep, "app-jwt-long")
	if !ok {
		t.Fatalf("a token valid until 9999 not found long: %v", checks(rep))
	}
	if days, _ := strconv.Atoi(strings.Fields(f.Detail)[4]); days < 2900000 {
		t.Errorf("detail %q", f.Detail)
	}
}

// signedInApp is a single-page app whose API asks to sign in at /api/me,
// and answers anyone at /api/orders (which it should not), and at its
// manifest and public news (which it means to).
type signedInApp struct {
	mu    sync.Mutex
	asked []string
}

const goodToken = "Bearer good-" + "token-0123456789"

func (a *signedInApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.asked = append(a.asked, r.URL.Path)
	a.mu.Unlock()
	data := func(body string) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><link rel="manifest" href="/manifest.json"></head><body>`+
			`<a href="/api/me">Me</a> <a href="/api/orders">Orders</a> <a href="/public/news">News</a></body></html>`)
	case "/manifest.json":
		data(`{"name":"Shop","short_name":"Shop","start_url":"/","display":"standalone","icons":[{"src":"/icon.png","sizes":"192x192"}]}`)
	case "/public/news":
		data(`{"news":[{"id":1,"title":"The shop opens on Monday, from nine in the morning","day":"2026-12-21"}]}`)
	case "/api/orders":
		data(`{"orders":[{"id":1,"customer":"Ayse","total":120.5,"items":3},{"id":2,"customer":"Mehmet","total":80,"items":1}]}`)
	case "/api/me":
		if r.Header.Get("Authorization") != goodToken {
			w.WriteHeader(http.StatusUnauthorized)
			data(`{"error":"sign in"}`)
			return
		}
		data(`{"name":"Ayse","role":"user","orders":[1],"since":"2024-01-02","city":"Ankara","language":"tr"}`)
	default:
		http.NotFound(w, r)
	}
}

// What anyone is answered alike counts as open only where it is like what
// needs signing in: not a manifest, nor what an app keeps public apart.
func TestPublicDataIsNotOpen(t *testing.T) {
	rep := scanOf(t, &signedInApp{}, Options{Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: goodToken}}})
	open := findingsOf(rep, "app-no-auth")
	if len(open) != 1 || open[0].Path != "/api/orders" || open[0].Count > 1 {
		t.Errorf("app-no-auth = %+v, want /api/orders alone", open)
	}
}

// Every user given is asked for what needs signing in, not only the
// first: a single-page app's root, the same for all, tells nothing of
// whether a token is good.
func TestOtherUsers(t *testing.T) {
	rep := scanOf(t, &signedInApp{}, Options{Identities: []protocol.AppIdentity{
		{Name: "ayse", Header: "Authorization", Value: goodToken},
		{Name: "mehmet", Header: "Authorization", Value: goodToken},
		{Name: "eski", Header: "Authorization", Value: "Bearer expired-" + "token-0123456789"},
	}})
	var notes []string
	for _, s := range rep.Skipped {
		notes = append(notes, s)
		if strings.Contains(s, "mehmet") {
			t.Errorf("a good token told wrong: %q", s)
		}
	}
	if !slices.ContainsFunc(notes, func(s string) bool { return strings.Contains(s, "refused eski's token (401)") }) {
		t.Errorf("a refused token not told: %q", notes)
	}
}

// A server old enough to take TLS 1.0 may offer nothing but RSA key
// exchange, which Go no longer offers by itself.
func TestOldTLSWithOldCiphers(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}}
	srv.StartTLS()
	defer srv.Close()
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Sleep: noSleep, MaxRequests: 20})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(checks(rep), "app-old-tls") {
		t.Errorf("TLS 1.0 with RSA key exchange not found: %v", checks(rep))
	}
}

// A Blazor WebAssembly app publishes its appsettings.json for the browser:
// that is no configuration file left open, unless it holds a secret.
func TestBlazorSettings(t *testing.T) {
	app := func(blazor bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				script := "/js/app.js"
				if blazor {
					script = "_framework/blazor.webassembly.js"
				}
				fmt.Fprintf(w, `<!doctype html><html><body><div id="app">Loading…</div><script src="%s"></script></body></html>`, script)
			case "/appsettings.json":
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"Logging":{"LogLevel":{"Default":"Information"}},"ApiBase":"/api"}`)
			default:
				http.NotFound(w, r)
			}
		})
	}
	if rep := scanOf(t, app(true), Options{MaxRequests: 120}); slices.Contains(checks(rep), "app-config-file") {
		t.Error("a Blazor WebAssembly app's settings taken for a configuration file left open")
	}
	if rep := scanOf(t, app(false), Options{MaxRequests: 120}); !slices.Contains(checks(rep), "app-config-file") {
		t.Error("another app's appsettings.json not found")
	}
}

// frame-ancestors * lets any site frame a page, as no policy does.
func TestFrameAncestors(t *testing.T) {
	for policy, framed := range map[string]bool{
		"default-src 'self'; frame-ancestors *":      true,
		"default-src 'self'; frame-ancestors https:": true,
		"default-src 'self'; frame-ancestors 'self'": false,
		"default-src 'self'; frame-ancestors 'none'": false,
		"default-src 'self'":                         true,
	} {
		rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Security-Policy", policy)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<!doctype html><html><body>Hi</body></html>")
		}), Options{MaxRequests: 80})
		if got := slices.Contains(checks(rep), "app-clickjacking"); got != framed {
			t.Errorf("%q: app-clickjacking %v, want %v", policy, got, framed)
		}
	}
}

func TestFrameable(t *testing.T) {
	for _, c := range []struct {
		csp, xfo string
		framed   bool
	}{
		{"", "", true},
		{"", "deny", false},
		{"", "sameorigin", false},
		{"", "allow-from https://a.example", true},
		{"frame-ancestors *", "deny", true},
		{"frame-ancestors 'self'", "", false},
		{"frame-ancestors *;frame-ancestors 'self'", "", false},
		{"default-src 'self';frame-ancestors https:", "", true},
	} {
		if got := frameable(c.csp, c.xfo); got != c.framed {
			t.Errorf("frameable(%q, %q) = %v, want %v", c.csp, c.xfo, got, c.framed)
		}
	}
}

// robots.txt may name its sitemap by a path alone.
func TestRelativeSitemap(t *testing.T) {
	var mu sync.Mutex
	hidden := false
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nSitemap: /maps/site.xml\n")
		case "/maps/site.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, `<?xml version="1.0"?><urlset><url><loc>/hidden-page</loc></url></urlset>`)
		case "/hidden-page":
			mu.Lock()
			hidden = true
			mu.Unlock()
			fmt.Fprint(w, "<!doctype html><html><body>Hidden</body></html>")
		case "/":
			fmt.Fprint(w, "<!doctype html><html><body>Home</body></html>")
		default:
			http.NotFound(w, r)
		}
	}), Options{MaxRequests: 120})
	mu.Lock()
	defer mu.Unlock()
	if !hidden {
		t.Errorf("the page of a sitemap named by its path not looked at (%d requests)", rep.Requests)
	}
}

// An API description only a user may read is found as that user, and
// the finding says so.
func TestAPIDescriptionAsUser(t *testing.T) {
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			if r.Header.Get("Authorization") != goodToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"openapi":"3.0.1","paths":{"/api/items":{"get":{}}}}`)
		case "/":
			fmt.Fprint(w, "<!doctype html><html><body>Home</body></html>")
		default:
			http.NotFound(w, r)
		}
	}), Options{MaxRequests: 150, Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: goodToken}}})
	if f, ok := findingOf(rep, "app-api-description"); !ok || f.Identity != "ayse" {
		t.Errorf("app-api-description = %+v, %v; want as ayse", f, ok)
	}
}

// Addresses that do on a GET what a signed-in user would not want done by
// a scan are not asked for.
func TestRiskyVerbs(t *testing.T) {
	for addr, want := range map[string]bool{
		"/jobs/5/run": true, "/mail/sendNow": true, "/users/7/enable": true, "/api/account/lock": true,
		"/orders/3/pay": true, "/settings/update?x=1": true, "/api/runtime": false, "/blocks": false,
		"/closed-issues": false, "/updates": false, "/products": false,
		// Run together in lower case, as older apps write them.
		"/deleteuser?id=5": true, "/admin/userdelete.php?id=5": true, "/forcelogout": true, "/APIDelete": true, "/removeitem": true,
		"/sendmail": true, "/cancelorder/3": true, "/approverequest?id=1": true, "/actuator/heapdump": true,
		"/orders/deleted": false, "/removed": false, "/publishers": false, "/cancellations": false, "/confirmation": false,
		"/dropdown": false, "/presets": false, "/skills": false, "/senders": false, "/deployments": false, "/important": false,
		"/restarts": false, "/activation": false, "/transferred": false, "/actuator/health": false,
		// And in Turkish.
		"/Kullanici/Sil/5": true, "/kullanici/sil?id=5": true, "/Hesap/Çıkış": true, "/HESAP/ÇIKIŞ": true, "/cikis": true,
		"/siparis/iptalEt": true, "/siparisiptal": true, "/talep/onayla/7": true, "/Rapor/Gönder": true, "/ayar/güncelle": true,
		"/OTURUMU-KAPAT": true, "/İptal": true,
		"/silver": false, "/silinenler": false, "/iptaller": false, "/gonderiler": false, "/fasil": false, "/urunler": false,
	} {
		if got := risky(addr); got != want {
			t.Errorf("risky(%q) = %v, want %v", addr, got, want)
		}
	}
}

// A token whose exp is null does not say when it ends; it did not end in
// 1970.
func TestTokenWithoutAnEnd(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	tok := enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(`{"sub":"ayse","exp":null}`)) + ".c2ln"
	if at, ok := TokenExpiry("Bearer " + tok); ok {
		t.Errorf("it ends at %v", at)
	}
}

// The files the scan looks for are ones it may ask for: a word added to
// those not asked for must not take one of them away.
func TestProbesAreInScope(t *testing.T) {
	base, _ := url.Parse("https://app.example.com/")
	s := &scanner{base: base}
	for _, p := range probes {
		if !s.inScope(s.at(p.path)) {
			t.Errorf("%s is never asked for", p.path)
		}
	}
	for _, d := range append([]string{"robots.txt", "sitemap.xml"}, apiDocs...) {
		if !s.inScope(s.at(d)) {
			t.Errorf("%s is never asked for", d)
		}
	}
}

// A token given for a user is in no report, nor as a link holds it.
func TestTokenInALink(t *testing.T) {
	const tok = "s3cr3t+Token/With=Signs"
	rep := scanOf(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `<!doctype html><a href="/view?t=%s&x=1">v</a>`, url.QueryEscape(tok))
		case "/view":
			fmt.Fprint(w, "<!doctype html>\nTraceback (most recent call last):\n")
		default:
			http.NotFound(w, r)
		}
	}), Options{MaxRequests: 150, Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + tok}}})
	if f, ok := findingOf(rep, "app-error-details"); !ok || !strings.Contains(f.Path, "/view?t=[token]") {
		t.Errorf("app-error-details = %+v, %v", f, ok)
	}
	b, _ := json.Marshal(rep)
	for _, form := range []string{tok, url.QueryEscape(tok), url.PathEscape(tok)} {
		if strings.Contains(string(b), form) {
			t.Errorf("the report holds the token as %q", form)
		}
	}
}
