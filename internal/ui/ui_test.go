package ui

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestPolicyAllowsTheInlineScript(t *testing.T) {
	script := InlineScript(index.body)
	if !strings.Contains(script, "location.replace") {
		t.Fatalf("inline script not found: %q", script)
	}
	sum := sha256.Sum256([]byte(script))
	if want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(policy, want) {
		t.Errorf("policy %q does not allow the inline script (%s)", policy, want)
	}
	if n := strings.Count(string(index.body), "<script"); n != 2 {
		t.Errorf("index.html has %d scripts; the policy expects one inline script and app.js", n)
	}
}

// The UI must work without internet access: nothing may be loaded from
// another origin.
func TestNothingComesFromElsewhere(t *testing.T) {
	files := map[string]string{"index.html": string(index.body)}
	for name, a := range assets {
		if strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css") {
			files[name] = string(a.body)
		}
	}
	for _, name := range []string{"app.js", "app.css", "yaml.js", "chart.js", "plot.js", "versions.js", "registry.js", "netmap.js", "logs.js", "databases.js", "buckets.js", "words.js"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("%s is not embedded", name)
		}
	}
	// The allowed uses: links to the hosts of the cluster's ingresses, and
	// the SVG namespace, which is a name and never fetched.
	files["app.js"] = strings.Replace(files["app.js"], "(tls ? 'https://' : 'http://')", "", 1)
	// Examples of a data source's address, in a help text and a placeholder.
	for _, example := range []string{"http://prometheus-server.monitoring.svc:9090", "https://elastic.example.org:9200"} {
		files["app.js"] = strings.ReplaceAll(files["app.js"], example, "")
	}
	// Examples of the image registry's sources' addresses, likewise.
	for _, example := range []string{"https://harbor.example.org", "https://nexus.example.org", "https://minio.example.org:9000"} {
		files["app.js"] = strings.ReplaceAll(files["app.js"], example, "")
		files["registry.js"] = strings.ReplaceAll(files["registry.js"], example, "")
	}
	// What versions.js asks, only where the server lets the page reach it
	// (Page), and the links to what it found.
	for _, o := range append(LookupOrigins, "https://github.com/", "https://osv.dev/vulnerability/") {
		if !strings.Contains(files["versions.js"], "'"+o+"'") {
			t.Errorf("versions.js does not use %s", o)
		}
		files["versions.js"] = strings.Replace(files["versions.js"], "'"+o+"'", "", 1)
	}
	files["app.js"] = strings.Replace(files["app.js"], "outLink('https://github.com/'", "outLink(", 1)
	files["chart.js"] = strings.Replace(files["chart.js"], "'http://www.w3.org/2000/svg'", "", 1)
	files["app.js"] = strings.Replace(files["app.js"], "'http://www.w3.org/2000/svg'", "", 1)
	files["plot.js"] = strings.Replace(files["plot.js"], "'http://www.w3.org/2000/svg'", "", 1)
	files["netmap.js"] = strings.Replace(files["netmap.js"], "'http://www.w3.org/2000/svg'", "", 1)
	files["logs.js"] = strings.Replace(files["logs.js"], "'http://www.w3.org/2000/svg'", "", 1)
	// The examples of webhooks' addresses, the longest first: shown in the
	// address's field, never reached.
	for _, example := range []string{"https://argocd-image-updater-webhook.argocd.svc:8080/webhook?type=cloudevents",
		"https://argocd-image-updater-webhook.argocd.svc:8080/webhook?type=harbor", "https://hooks.slack.com/services/…",
		"https://…logic.azure.com/workflows/…", "https://discord.com/api/webhooks/…", "https://jenkins.example.org/generic-webhook-trigger/invoke?token=…",
		"https://…"} {
		files["registry.js"] = strings.ReplaceAll(files["registry.js"], "'"+example+"'", "")
	}
	// The example of the log store's address, for a server's logship.
	files["logs.js"] = strings.Replace(files["logs.js"], "https://logs.example.org", "", 1)
	// The example of a bucket's address, for the databases' backups and for
	// the buckets, and the place for it in a command to copy.
	files["databases.js"] = strings.Replace(files["databases.js"], "'https://s3.example.org'", "", 1)
	files["databases.js"] = strings.Replace(files["databases.js"], "'https://S3-ADDRESS'", "", 1)
	files["buckets.js"] = strings.Replace(files["buckets.js"], "'https://s3.example.org'", "", 1)
	// The example of an app's address, for the app scan.
	files["app.js"] = strings.Replace(files["app.js"], "'https://shop.example.com/'", "", 1)
	for name, body := range files {
		for _, bad := range []string{"http://", "https://", "//cdn", "@import"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

func TestPageReachesOnlyWhatItIsAllowed(t *testing.T) {
	csp := func(h http.HandlerFunc) string { return get(h, "/").Header().Get("Content-Security-Policy") }
	if got := csp(Index); !strings.Contains(got, "connect-src 'self';") || got != policy {
		t.Errorf("Index: %s", got)
	}
	if got := csp(Page(LookupOrigins...)); !strings.Contains(got, "connect-src 'self' https://api.github.com https://api.osv.dev;") ||
		!strings.Contains(got, "default-src 'none'") {
		t.Errorf("Page: %s", got)
	}
}

func get(h http.Handler, path string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAssets(t *testing.T) {
	h := Assets()
	for name, ctype := range map[string]string{"app.js": "text/javascript", "app.css": "text/css", "eagle.svg": "image/svg+xml"} {
		rec := get(h, "/_ui/"+name)
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), ctype) {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Header().Get("Content-Type"))
			continue
		}
		if again := get(h, "/_ui/"+name, "If-None-Match", rec.Header().Get("ETag")); again.Code != http.StatusNotModified {
			t.Errorf("%s: revalidation got %d, want 304", name, again.Code)
		}
	}

	// Every typeface app.css names is embedded, served as a font and allowed
	// by the page's policy, and no font is embedded that app.css leaves out.
	if !strings.Contains(policy, "font-src 'self'") {
		t.Errorf("policy %q does not allow the page's fonts", policy)
	}
	fonts := regexp.MustCompile(`url\("([^"]+\.woff2)"\)`).FindAllStringSubmatch(string(assets["app.css"].body), -1)
	if len(fonts) == 0 {
		t.Error("app.css names no fonts")
	}
	named := map[string]bool{}
	for _, m := range fonts {
		named[m[1]] = true
		if rec := get(h, "/_ui/"+m[1]); rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "font/woff2" {
			t.Errorf("%s: %d %q", m[1], rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	for name := range assets {
		if strings.HasSuffix(name, ".woff2") && !named[name] {
			t.Errorf("%s is embedded but app.css does not use it", name)
		}
	}

	rec := get(h, "/_ui/app.js", "Accept-Encoding", "gzip")
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("app.js was not compressed for a gzip-capable client")
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(zr); string(b) != string(assets["app.js"].body) {
		t.Error("compressed app.js does not match the original")
	}

	for _, path := range []string{"/_ui/nope.js", "/_ui/index.html", "/_ui/"} {
		if rec := get(h, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, rec.Code)
		}
	}
}

// A module may declare each name once at its top level; a second one makes
// the browser refuse the whole script, and the page stays blank.
func TestScriptsDeclareEachNameOnce(t *testing.T) {
	decl := regexp.MustCompile(`(?m)^(?:async\s+)?(?:function\*?|const|let|var|class)\s+([A-Za-z_$][\w$]*)`)
	for name, a := range assets {
		if !strings.HasSuffix(name, ".js") {
			continue
		}
		seen := map[string]bool{}
		for _, m := range decl.FindAllStringSubmatch(string(a.body), -1) {
			if seen[m[1]] {
				t.Errorf("%s declares %s twice at its top level", name, m[1])
			}
			seen[m[1]] = true
		}
	}
}

// What others made comes with their notices: every copy of the program holds
// them, as it holds their work.
func TestLicenses(t *testing.T) {
	rec := get(Assets(), "/_ui/licenses.txt")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	text := rec.Body.String()
	for _, want := range []string{
		"SIL OPEN FONT LICENSE Version 1.1", "Copyright 2009 The Go Authors.", "Redistributions in binary form must reproduce",
		"Tabler Icons: Copyright", "Iconoir: Copyright", "Permission is hereby granted, free of charge, to any person obtaining a copy\nof this software",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("licenses.txt lacks %q", want)
		}
	}
	for _, m := range regexp.MustCompile(`@font-face \{ font-family: "([^"]+)"`).FindAllStringSubmatch(string(assets["app.css"].body), -1) {
		if !strings.Contains(text, m[1]) {
			t.Errorf("licenses.txt does not name the typeface %s", m[1])
		}
	}
	// The notices of the typefaces' authors, as their own files have them.
	files, _ := filepath.Glob("fonts/OFL-*.txt")
	if len(files) == 0 {
		t.Error("no licenses in fonts")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
			if (strings.HasPrefix(line, "Copyright ") || strings.HasPrefix(line, "Portions Copyright ")) && !strings.Contains(text, line) {
				t.Errorf("licenses.txt lacks %q of %s", line, f)
			}
		}
	}
	if app := string(assets["app.js"].body); !strings.Contains(app, "'_ui/licenses.txt'") {
		t.Error("no page links to licenses.txt")
	}
}

// Chrome draws the text of what scrolls without subpixel smoothing unless it
// has a solid background of its own: then all of it looks soft on a plain
// screen.
func TestWhatScrollsHasABackground(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(assets["app.css"].body), "")
	scrolls, solid := map[string]bool{}, map[string]bool{}
	scroll := regexp.MustCompile(`overflow(?:-[xy])?:\s*(?:auto|scroll)`)
	background := regexp.MustCompile(`background(?:-color)?:\s*var\(--(?:bg|side|panel|panel-2|term-bg)\)`)
	for _, m := range regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`).FindAllStringSubmatch(css, -1) {
		for _, sel := range strings.Split(m[1], ",") {
			sel = strings.TrimSpace(sel)
			if scroll.MatchString(m[2]) {
				scrolls[sel] = true
			}
			if background.MatchString(m[2]) {
				solid[sel] = true
			}
		}
	}
	if !scrolls[".main"] || !scrolls[".side"] {
		t.Fatalf("the page's own scrollers were not found: %v", scrolls)
	}
	// The see-through layer dialogs lie on; their text has their background.
	delete(scrolls, ".overlay")
	for sel := range scrolls {
		// .dialog.wide is a .dialog.
		base := sel
		if i := strings.LastIndex(sel, "."); i > 0 && sel[i-1] != ' ' {
			base = sel[:i]
		}
		if !solid[sel] && !solid[base] {
			t.Errorf("%s scrolls without a background of its own", sel)
		}
	}
}
