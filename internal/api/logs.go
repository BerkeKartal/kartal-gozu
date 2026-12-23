package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/httpx"
	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
)

// The log store (kartal-logs) is a module of its own: when Config.LogsURL
// is set, the server searches it for the signed-in user, never past what
// the user may see. A source named as a cluster is seen as the cluster's
// namespaces are: all of it with a role over the whole cluster, otherwise
// the namespaces the user has a role in. A source of servers outside the
// clusters is seen with a role over everything.

func (s *Server) routeLogs(mux *http.ServeMux) {
	if s.cfg.LogsURL == "" {
		return
	}
	mux.HandleFunc("POST /api/v1/logs/search", s.signedIn(s.logsQuery("/admin/v1/search")))
	mux.HandleFunc("POST /api/v1/logs/patterns", s.signedIn(s.logsQuery("/admin/v1/patterns")))
	mux.HandleFunc("POST /api/v1/logs/context", s.signedIn(s.logsContext))
	mux.HandleFunc("GET /api/v1/logs/sources", s.signedIn(s.logsSources))
}

// logSourceCache keeps the names of the log store's sources for a while:
// every search needs them, to say what the user sees.
type logSourceCache struct {
	mu    sync.Mutex
	names []string
	at    time.Time
}

func (s *Server) logSourceNames(ctx context.Context) ([]string, error) {
	c := &s.logSources
	asked := s.now()
	c.mu.Lock()
	names, at := c.names, c.at
	c.mu.Unlock()
	if names != nil && asked.Sub(at) < 30*time.Second {
		return names, nil
	}
	// Asked without the lock: while the store is slow to answer, the others'
	// searches would wait for one another, each its turn.
	var st logstore.Stats
	if err := s.logsCall(ctx, http.MethodGet, "/admin/v1/stats", nil, &st); err != nil {
		return nil, err
	}
	names = st.SourceNames
	if names == nil {
		names = []string{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.names == nil || asked.After(c.at) {
		c.names, c.at = names, asked
	}
	return names, nil
}

// logScope is what of the log store a user sees: everything, or some
// sources and namespaces of them.
func (s *Server) logScope(ctx context.Context, u auth.User) (everything bool, scope []logstore.Scope, err error) {
	if u.Everywhere() >= auth.Viewer {
		return true, nil, nil
	}
	names, err := s.logSourceNames(ctx)
	if err != nil {
		return false, nil, err
	}
	scope = []logstore.Scope{}
	for _, src := range names {
		ci, ok := s.st.Cluster(src)
		if !ok {
			continue
		}
		if u.RoleIn(src, "") >= auth.Viewer {
			scope = append(scope, logstore.Scope{Source: src})
			continue
		}
		if ci.Snapshot == nil {
			continue
		}
		for _, n := range ci.Snapshot.Namespaces {
			if u.RoleIn(src, n.Name) >= auth.Viewer {
				scope = append(scope, logstore.Scope{Source: src, Namespace: n.Name})
			}
		}
	}
	return false, scope, nil
}

// logsQuery searches, or finds patterns, within what the user sees,
// whatever the body says it may see.
func (s *Server) logsQuery(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var q logstore.Query
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q); err != nil {
			writeError(w, http.StatusBadRequest, "the body is not a search: "+err.Error())
			return
		}
		every, scope, err := s.logScope(r.Context(), userOf(r))
		if err != nil {
			writeError(w, http.StatusBadGateway, "the log store: "+err.Error())
			return
		}
		q.Everything, q.Scope = every, scope
		s.logsRelay(w, r, path, q)
	}
}

func (s *Server) logsContext(w http.ResponseWriter, r *http.Request) {
	var q logstore.ContextQuery
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&q); err != nil {
		writeError(w, http.StatusBadRequest, "the body is not a context query: "+err.Error())
		return
	}
	every, scope, err := s.logScope(r.Context(), userOf(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, "the log store: "+err.Error())
		return
	}
	q.Everything, q.Scope = every, scope
	s.logsRelay(w, r, "/admin/v1/context", q)
}

// logsSources are the sources the user sees, with how much each sends;
// those who see everything also get how much the store holds.
func (s *Server) logsSources(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	var st logstore.Stats
	if err := s.logsCall(r.Context(), http.MethodGet, "/admin/v1/stats", nil, &st); err != nil {
		writeError(w, http.StatusBadGateway, "the log store: "+err.Error())
		return
	}
	every, scope, err := s.logScope(r.Context(), u)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the log store: "+err.Error())
		return
	}
	type source struct {
		Name    string                `json:"name"`
		Cluster bool                  `json:"cluster"`
		Stats   *logstore.SourceStats `json:"stats,omitempty"`
	}
	sees := map[string]bool{}
	for _, sc := range scope {
		sees[sc.Source] = true
	}
	out := map[string]any{}
	list := []source{}
	for _, name := range st.SourceNames {
		if !every && !sees[name] {
			continue
		}
		_, cluster := s.st.Cluster(name)
		list = append(list, source{Name: name, Cluster: cluster, Stats: st.Sources[name]})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	out["sources"] = list
	if every {
		st.Sources, st.SourceNames = nil, nil
		out["store"] = st
	}
	writeJSON(w, http.StatusOK, out)
}

// logsRelay makes a call on the log store's admin API and hands its answer
// on.
func (s *Server) logsRelay(w http.ResponseWriter, r *http.Request, path string, body any) {
	code, b, err := s.logsRaw(r.Context(), http.MethodPost, path, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, "the log store: "+err.Error())
		return
	}
	writeRawJSONCode(w, r, code, b)
}

func writeRawJSONCode(w http.ResponseWriter, r *http.Request, code int, b []byte) {
	w.Header().Set("Cache-Control", "no-store")
	httpx.Write(w, r, code, "application/json", b)
}

func (s *Server) logsCall(ctx context.Context, method, path string, body, out any) error {
	code, b, err := s.logsRaw(ctx, method, path, body)
	if err != nil {
		return err
	}
	if code/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(b, &e)
		return fmt.Errorf("%d %s", code, e.Error)
	}
	return json.Unmarshal(b, out)
}

// maxLogsAnswer is the most of an answer of the log store the server
// reads: 5000 lines of up to 32 KiB each, with room to spare.
const maxLogsAnswer = 256 << 20

func (s *Server) logsRaw(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(s.cfg.LogsURL, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.LogsSecret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := s.cfg.LogsHTTP
	if client == nil {
		client = &http.Client{Timeout: 45 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLogsAnswer+1))
	if err == nil && len(b) > maxLogsAnswer {
		return 0, nil, fmt.Errorf("its answer is larger than %d MiB", maxLogsAnswer>>20)
	}
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		status, b := refusedSecret("the log store", "KARTAL_LOGS_SECRET")
		return status, b, nil
	}
	return resp.StatusCode, b, err
}
