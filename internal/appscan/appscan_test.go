package appscan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/appscan/appscantest"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

func noSleep(context.Context, time.Duration) error { return nil }

func checks(r protocol.AppScanReport) []string {
	var out []string
	for _, f := range r.Findings {
		if !slices.Contains(out, f.Check) {
			out = append(out, f.Check)
		}
	}
	slices.Sort(out)
	return out
}

func findingOf(r protocol.AppScanReport, check string) (protocol.AppFinding, bool) {
	for _, f := range r.Findings {
		if f.Check == check {
			return f, true
		}
	}
	return protocol.AppFinding{}, false
}

func ayse() protocol.AppIdentity {
	return protocol.AppIdentity{Name: "ayse", Header: "Authorization", Value: "Bearer " + appscantest.Token}
}

func TestWeakApp(t *testing.T) {
	weak := &appscantest.Weak{}
	srv := httptest.NewServer(weak)
	defer srv.Close()
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Identities: []protocol.AppIdentity{ayse()},
		Active: true, Key: []byte("test-key"), Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	got := checks(rep)
	for _, want := range []string{
		"app-no-https", "app-version", "app-no-csp", "app-clickjacking", "app-no-nosniff", "app-cookie-httponly",
		"app-cookie-samesite", "app-cors-credentials", "app-dir-listing", "app-error-details", "app-source-map",
		"app-secret", "app-env-file", "app-git", "app-credentials-file", "app-actuator", "app-heapdump",
		"app-actuator-env", "app-api-description", "app-no-auth", "app-jwt-no-expiry", "app-jwt-signature-unchecked",
		"app-jwt-alg-none-accepted", "app-token-in-query", "app-reflected-input", "app-sql-error", "app-open-redirect",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("%s not found; found %v", want, got)
		}
	}
	for _, f := range rep.Findings {
		if Titles[f.Check] == "" {
			t.Errorf("check %s has no title", f.Check)
		}
		if f.Severity == "" {
			t.Errorf("finding %+v has no severity", f)
		}
	}
	if f, ok := findingOf(rep, "app-no-auth"); !ok || f.Path != "/api/orders" && f.Path != "/api/orders/1" {
		t.Errorf("app-no-auth = %+v, want at the orders", f)
	}
	if f, _ := findingOf(rep, "app-reflected-input"); f.Key != "q" {
		t.Errorf("reflected input in %q, want q", f.Key)
	}
	if f, _ := findingOf(rep, "app-open-redirect"); f.Key != "next" {
		t.Errorf("open redirect by %q, want next", f.Key)
	}
	// Nothing that signs out or deletes was asked for, nor the memory
	// dump; and only GET.
	if bad := weak.UnsafeRequests(); len(bad) > 0 {
		t.Errorf("unsafe requests were made: %v", bad)
	}
	// The report holds neither the token nor the secrets.
	b, _ := json.Marshal(rep)
	sig := appscantest.Token[strings.LastIndex(appscantest.Token, ".")+1:]
	for _, secret := range []string{appscantest.Token, sig, "AKIA" + "ZQ7RM2KD9WPLX4TB", "Sifre" + "-Gizli-2026!", "s-0123456789abcdef"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
	if rep.Requests > DefaultRequests || rep.Requests != len(weak.Requests()) {
		t.Errorf("%d requests reported, the app got %d", rep.Requests, len(weak.Requests()))
	}
}

func TestPassiveOnly(t *testing.T) {
	weak := &appscantest.Weak{}
	srv := httptest.NewServer(weak)
	defer srv.Close()
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Identities: []protocol.AppIdentity{ayse()}, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"app-jwt-signature-unchecked", "app-jwt-alg-none-accepted", "app-token-in-query", "app-reflected-input", "app-sql-error", "app-open-redirect"} {
		if _, ok := findingOf(rep, c); ok {
			t.Errorf("%s found without the active checks", c)
		}
	}
	for _, r := range weak.Requests() {
		if strings.Contains(r, "kgz") || strings.Contains(r, "%27") || strings.Contains(r, "invalid") || strings.Contains(r, "access_token") {
			t.Errorf("made-up input sent without the active checks: %s", r)
		}
	}
}

func TestGoodApp(t *testing.T) {
	srv := httptest.NewServer(appscantest.Good())
	defer srv.Close()
	id := protocol.AppIdentity{Name: "ops", Header: "Authorization", Value: "Bearer good-token-0123456789"}
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Internal: true, Identities: []protocol.AppIdentity{id}, Active: true, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) > 0 {
		t.Errorf("found in a good app: %+v", rep.Findings)
	}
	if len(rep.Skipped) > 0 {
		t.Errorf("skipped: %v", rep.Skipped)
	}
	// Outside the cluster, plain HTTP is a finding of its own.
	rep, _ = Scan(context.Background(), Options{Base: srv.URL, Sleep: noSleep})
	if got := checks(rep); !slices.Equal(got, []string{"app-no-https"}) {
		t.Errorf("found %v outside the cluster, want app-no-https", got)
	}
}

func TestWrongToken(t *testing.T) {
	srv := httptest.NewServer(&appscantest.Weak{})
	defer srv.Close()
	id := protocol.AppIdentity{Name: "old", Header: "Authorization", Value: "Bearer not-the-token-0123"}
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Identities: []protocol.AppIdentity{id}, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "old's token") }) {
		t.Errorf("a refused token is not told of: %v", rep.Skipped)
	}
	if _, ok := findingOf(rep, "app-no-auth"); ok {
		t.Error("app-no-auth found with a token the app refused")
	}
}

func TestBudgetAndPace(t *testing.T) {
	weak := &appscantest.Weak{}
	srv := httptest.NewServer(weak)
	defer srv.Close()
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	var slept time.Duration
	rep, err := Scan(context.Background(), Options{Base: srv.URL, MaxRequests: 25, PerSecond: 2, Active: true,
		Identities: []protocol.AppIdentity{ayse()},
		Now:        func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			now, slept = now.Add(d), slept+d
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(weak.Requests()); n > 25 || rep.Requests != n {
		t.Errorf("the app got %d requests, the report says %d; at most 25 allowed", n, rep.Requests)
	}
	if want := time.Duration(rep.Requests-1) * 500 * time.Millisecond; slept != want {
		t.Errorf("waited %v between %d requests, want %v", slept, rep.Requests, want)
	}
	if !slices.ContainsFunc(rep.Skipped, func(s string) bool { return strings.Contains(s, "25 requests") }) {
		t.Errorf("running out of requests is not told of: %v", rep.Skipped)
	}
}

func TestScope(t *testing.T) {
	base, _ := url.Parse("https://shop.example.com/app/")
	s := &scanner{base: base, opt: Options{Exclude: []string{"/app/admin", "/reports"}}}
	for raw, want := range map[string]bool{
		"https://shop.example.com/app/":                    true,
		"https://shop.example.com/app":                     true,
		"https://shop.example.com/app/products?q=1":        true,
		"https://shop.example.com/app/dropdown":            true,
		"https://shop.example.com/other/":                  false,
		"https://evil.example.com/app/":                    false,
		"http://shop.example.com/app/":                     false,
		"https://shop.example.com/app/admin/users":         false,
		"https://shop.example.com/app/reports/1":           false,
		"https://shop.example.com/app/a/%2e%2e/b":          false,
		"https://shop.example.com/app/logout":              false,
		"https://shop.example.com/app/Account/LogOut":      false,
		"https://shop.example.com/app/sign-out":            false,
		"https://shop.example.com/app/api/users/1/delete":  false,
		"https://shop.example.com/app/api/userDelete":      false,
		"https://shop.example.com/app/items?action=remove": false,
		"https://shop.example.com/app/session/reset":       false,
	} {
		u, _ := url.Parse(raw)
		if got := s.inScope(u); got != want {
			t.Errorf("inScope(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestOptions(t *testing.T) {
	good := ayse()
	for name, o := range map[string]Options{
		"no scheme":     {Base: "shop.example.com"},
		"ftp":           {Base: "ftp://shop.example.com/"},
		"user in URL":   {Base: "https://a:b@shop.example.com/"},
		"Host header":   {Base: "https://x/", Identities: []protocol.AppIdentity{{Name: "a", Header: "Host", Value: "x"}}},
		"line break":    {Base: "https://x/", Identities: []protocol.AppIdentity{{Name: "a", Header: "Authorization", Value: "Bearer x\r\nX-Evil: 1"}}},
		"bad name":      {Base: "https://x/", Identities: []protocol.AppIdentity{{Name: "a b", Header: "Authorization", Value: "x"}}},
		"twice":         {Base: "https://x/", Identities: []protocol.AppIdentity{good, good}},
		"many requests": {Base: "https://x/", MaxRequests: MaxRequests + 1},
		"fast":          {Base: "https://x/", PerSecond: MaxPerSecond + 1},
		"bad path":      {Base: "https://x/", Paths: []string{"api"}},
	} {
		if err := o.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (Options{Base: "https://x/app", Identities: []protocol.AppIdentity{good}, Paths: []string{"/api/"}}).Check(); err != nil {
		t.Error(err)
	}
}

func TestTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(appscantest.Good())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10}
	srv.StartTLS()
	defer srv.Close()
	ends := srv.Certificate().NotAfter
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Sleep: noSleep,
		Now: func() time.Time { return ends.Add(-10 * 24 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	got := checks(rep)
	for _, want := range []string{"app-cert-untrusted", "app-cert-expiring", "app-old-tls", "app-no-hsts"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s not found; found %v", want, got)
		}
	}
	if f, _ := findingOf(rep, "app-cert-expiring"); f.Severity != "MEDIUM" {
		t.Errorf("a certificate that ends in 10 days is %s, want MEDIUM", f.Severity)
	}
	if slices.Contains(got, "app-cert-name") {
		t.Error("the certificate is for 127.0.0.1 too")
	}
}

func TestUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()
	if _, err := Scan(context.Background(), Options{Base: addr, Sleep: noSleep}); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("err = %v, want the app does not answer", err)
	}
}

func TestJWTIn(t *testing.T) {
	tok := appscantest.Token
	for v, want := range map[string]bool{
		"Bearer " + tok:                     true,
		tok:                                 true,
		"session=abc; jwt=" + tok + "; x=1": true,
		"Bearer x" + tok:                    false,
		"Bearer not-a-token":                false,
	} {
		before, got, after, ok := jwtIn(v)
		if ok != want || ok && (got != tok || before+got+after != v) {
			t.Errorf("jwtIn(%q) = %q, %q, %q, %v", v, before, got, after, ok)
		}
	}
}

// A token's letters are not words of an address: one whose signature spells
// "rm" or "Delete" is still tried in the address.
func TestTokenSpellsAWord(t *testing.T) {
	parts := strings.Split(appscantest.Token, ".")
	odd := parts[0] + "." + parts[1] + "." + "aRmBxDeleteQ"
	if !risky("/api/me?access_token=" + odd) {
		t.Fatal("the token does not spell a word the scope refuses: the test tests nothing")
	}
	srv := httptest.NewServer(&appscantest.Weak{})
	defer srv.Close()
	rep, err := Scan(context.Background(), Options{Base: srv.URL, Active: true, Sleep: noSleep,
		Identities: []protocol.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + odd}}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(checks(rep), "app-token-in-query") {
		t.Errorf("the token in the address not tried: %v", checks(rep))
	}
}
