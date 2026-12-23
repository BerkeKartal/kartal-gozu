package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// The kubelet stops after limitBytes, counted from the first of the lines
// asked for. The newest lines, which tell why a container crashed, are
// kept whatever the lines' length.
func TestLogsKeepTheNewest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tail, _ := strconv.Atoi(r.URL.Query().Get("tailLines"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limitBytes"))
		var b strings.Builder
		for i := 5000 - tail; i < 5000; i++ {
			fmt.Fprintf(&b, "2026-12-22T10:00:00Z line %04d %s\n", i, strings.Repeat("x", 200))
		}
		io.WriteString(w, b.String()[:min(limit, b.Len())])
	}))
	defer srv.Close()
	e := &Executor{Kube: kube.New(srv.URL, "", false), MaxLogBytes: 10 << 10}

	res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandLogs, Namespace: "demo", Name: "api", TailLines: 1000})
	if !res.OK {
		t.Fatal(res.Error)
	}
	note, lines, _ := strings.Cut(res.Output, "\n")
	if !strings.Contains(res.Output, "line 4999 ") || !strings.Contains(note, "older ones are left out") ||
		!strings.HasPrefix(lines, "2026-12-22T") || len(res.Output) > 11<<10 {
		t.Errorf("%d bytes: %.200s", len(res.Output), res.Output)
	}

	res = e.Run(context.Background(), protocol.Command{Type: protocol.CommandLogs, Namespace: "demo", Name: "api", TailLines: 10})
	if !res.OK || strings.Count(res.Output, "\n") != 10 || !strings.HasPrefix(res.Output, "2026-12-22T") {
		t.Errorf("ten lines: %+v", res)
	}
}
