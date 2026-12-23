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
