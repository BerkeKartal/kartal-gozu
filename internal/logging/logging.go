// Package logging sets up structured JSON logs and request logging.
package logging

import (
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

func New(level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn", "warning":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection: a download
// that lasts longer than the server's timeouts asks for more time there.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// asked are the paths that POST only asks something of, and those by which
// the parts of Kartal Gözü tell each other what is logged, or audited, on
// its own: an MCP tool, who pushed what. The server may be below another
// path, such as /devops/kartal.
var asked = []string{
	"/api/v1/mcp",
	"/api/v1/logs/search", "/api/v1/logs/patterns", "/api/v1/logs/context",
	"/api/v1/registry/authorize", "/api/v1/registry/events",
	"/admin/v1/search", "/admin/v1/patterns", "/admin/v1/context",
	"/admin/v1/scans/lookup",
}

// routine tells a request that changes nothing people would look for.
func routine(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead || strings.Contains(r.URL.Path, "/agent/v1/") ||
		slices.ContainsFunc(asked, func(path string) bool { return strings.HasSuffix(r.URL.Path, path) })
}

// expected tells an answer that is an error by its number only: an image
// client asks the registry without credentials first, to be told where to
// sign in, and before it uploads a layer whether that is there already.
func expected(r *http.Request, status int) bool {
	if !strings.HasPrefix(r.URL.Path, "/v2/") {
		return false
	}
	return (status == http.StatusUnauthorized && r.Header.Get("Authorization") == "") ||
		(status == http.StatusNotFound && r.Method == http.MethodHead && strings.Contains(r.URL.Path, "/blobs/"))
}

// Requests logs every request. Successful reads (the UI refreshes every few
// seconds), routine traffic between Kartal Gözü's parts and what image
// clients do each time are logged at debug level so they do not flood the
// log; changes such as restart and scale, and all errors, are always visible.
func Requests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		level := slog.LevelInfo
		switch {
		case rec.status >= 500:
			level = slog.LevelError
		case rec.status >= 400 && !expected(r, rec.status):
			level = slog.LevelWarn
		case rec.status >= 400 || routine(r):
			level = slog.LevelDebug
		}
		log.Log(r.Context(), level, "request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "took", time.Since(start).Round(time.Millisecond))
	})
}
