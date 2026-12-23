package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

func TestDeliver(t *testing.T) {
	for _, x := range []struct {
		name  string
		codes []int // what the server answers, one after another
		tries int
		err   bool
		last  string // in the last result's error
	}{
		{name: "taken", codes: []int{204}, tries: 1},
		{name: "away for a moment", codes: []int{502, 503, 204}, tries: 3},
		{name: "away", codes: []int{502, 502, 502, 502, 204}, tries: 4, err: true},
		{name: "nobody waits", codes: []int{404, 204}, tries: 1, err: true},
		{name: "too large", codes: []int{413, 204}, tries: 2, last: "413"},
		{name: "refused altogether", codes: []int{400, 400, 204}, tries: 2, err: true, last: "400"},
	} {
		tries, last := 0, protocol.Result{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			last = protocol.Result{}
			json.NewDecoder(r.Body).Decode(&last)
			w.WriteHeader(x.codes[tries])
			tries++
		}))
		a := &Agent{ServerURL: srv.URL, HTTP: srv.Client(), Collector: &Collector{}, retryAfter: time.Millisecond, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		err := a.deliver(context.Background(), protocol.Result{CommandID: "7", OK: true, Output: strings.Repeat("x", 4096)})
		srv.Close()
		if (err != nil) != x.err || tries != x.tries || last.CommandID != "7" {
			t.Errorf("%s: %d tries, %v, last %+v", x.name, tries, err, last)
		}
		if last.OK == (x.last != "") || !strings.Contains(last.Error, x.last) {
			t.Errorf("%s: the last result is OK %v, %q", x.name, last.OK, last.Error)
		}
	}
}
