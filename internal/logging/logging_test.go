package logging

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A handler behind the request log can still say how long it may take, as a
// long download does.
func TestRequestsKeepsDeadlines(t *testing.T) {
	var log bytes.Buffer
	var errs []error
	srv := httptest.NewServer(Requests(slog.New(slog.NewTextHandler(&log, nil)), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rc := http.NewResponseController(w)
		errs = append(errs, rc.SetReadDeadline(time.Time{}), rc.SetWriteDeadline(time.Now().Add(time.Minute)), rc.Flush())
		w.WriteHeader(http.StatusTeapot)
	})))
	defer srv.Close()
	resp, err := http.Post(srv.URL, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	srv.Close() // the answer may be here before the handler is done
	for i, err := range errs {
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
	}
	if len(errs) != 3 {
		t.Errorf("%d calls", len(errs))
	}
}

// What a warning is worth depends on what is not one.
func TestRequestLevels(t *testing.T) {
	for _, c := range []struct {
		method, path, credentials string
		status                    int
		level                     string
	}{
		{"GET", "/api/v1/clusters", "", 200, "DEBUG"},
		{"POST", "/agent/v1/report", "", 204, "DEBUG"},
		{"POST", "/api/v1/clusters/a/scale", "", 200, "INFO"},
		{"DELETE", "/api/v1/mcp", "", 405, "WARN"},
		{"GET", "/api/v1/clusters", "", 401, "WARN"},
		{"GET", "/api/v1/clusters", "", 502, "ERROR"},
		// What is only asked, by POST.
		{"POST", "/api/v1/registry/authorize", "Bearer x", 200, "DEBUG"},
		{"POST", "/api/v1/registry/authorize", "Bearer x", 401, "WARN"},
		{"POST", "/admin/v1/scans/lookup", "Bearer x", 200, "DEBUG"},
		{"POST", "/admin/v1/scan", "Bearer x", 202, "INFO"},
		// Below another path, too.
		{"POST", "/devops/kartal/api/v1/mcp", "Bearer x", 200, "DEBUG"},
		{"POST", "/devops/kartal/api/v1/mcp", "Bearer x", 401, "WARN"},
		// An image client's first question, and one that did not sign in.
		{"GET", "/v2/", "", 401, "DEBUG"},
		{"HEAD", "/v2/shop/web/manifests/1", "", 401, "DEBUG"},
		{"GET", "/v2/", "Basic x", 401, "WARN"},
		{"GET", "/v2/shop/web/manifests/1", "Bearer x", 403, "WARN"},
		// Whether a layer is there already, and an image that is not.
		{"HEAD", "/v2/shop/web/blobs/sha256:1", "Bearer x", 404, "DEBUG"},
		{"GET", "/v2/shop/web/blobs/sha256:1", "Bearer x", 404, "WARN"},
		{"HEAD", "/v2/shop/web/manifests/1", "Bearer x", 404, "WARN"},
		{"HEAD", "/v2/shop/web/blobs/sha256:1", "Bearer x", 500, "ERROR"},
		{"PUT", "/v2/shop/web/manifests/1", "Bearer x", 201, "INFO"},
	} {
		var log bytes.Buffer
		h := Requests(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(c.status) }))
		req := httptest.NewRequest(c.method, c.path, nil)
		if c.credentials != "" {
			req.Header.Set("Authorization", c.credentials)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if !strings.Contains(log.String(), "level="+c.level+" ") {
			t.Errorf("%s %s (%s) answered %d, not at %s: %s", c.method, c.path, c.credentials, c.status, c.level, log.String())
		}
	}
}
