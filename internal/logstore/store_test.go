package logstore

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var t0 = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func open(t *testing.T, dir string, c *clock, opt Options) *Store {
	t.Helper()
	opt.Now = c.Now
	s, err := Open(dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	// Closed however a test ends: Windows removes no open file.
	t.Cleanup(func() { s.Close() })
	return s
}

func at(sec int) int64 { return t0.Add(time.Duration(sec) * time.Second).UnixNano() }

// shop writes the lines of two pods of a shop and one of a team's.
func shop(t *testing.T, s *Store) {
	t.Helper()
	web := func(pod string) Labels {
		return Labels{Namespace: "shop", Pod: pod, Container: "web", Workload: "Deployment/web", Node: "n1"}
	}
	pushes := []Push{
		{Labels: web("web-1"), Entries: []Entry{
			{Time: at(1), Level: LevelInfo, Text: "GET /api/orders 200 12ms"},
			{Time: at(2), Level: LevelError, Text: "connection refused to db:5432"},
			{Time: at(3), Level: LevelInfo, Text: `{"level":"info","msg":"order placed","status":201,"duration":"1.5s","user":{"id":7}}`},
		}},
		{Labels: web("web-2"), Entries: []Entry{
			{Time: at(4), Level: LevelError, Text: "connection refused to db:5432"},
			{Time: at(5), Level: LevelWarn, Stderr: true, Text: "slow query took 2300ms"},
		}},
		{Labels: Labels{Namespace: "team", Pod: "api-1", Container: "api"}, Entries: []Entry{
			{Time: at(6), Level: LevelInfo, Text: "method=GET path=/health status=200 took=3"},
		}},
	}
	if acc, drop, err := s.Append("prod", pushes); err != nil || acc != 6 || drop != 0 {
		t.Fatalf("append: %d %d %v", acc, drop, err)
	}
}

func texts(r *Result) []string {
	var out []string
	for _, l := range r.Lines {
		out = append(out, l.Text)
	}
	return out
}

func search(t *testing.T, s *Store, q Query) *Result {
	t.Helper()
	q.Everything = q.Everything || q.Scope == nil
	r, err := s.Search(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestStoreKeepsAndFinds(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, dir, c, Options{})
	shop(t, s)
	check := func(when string) {
		t.Helper()
		r := search(t, s, Query{Facets: true, Buckets: 10, From: Nanos(at(0)), To: Nanos(at(60))})
		if r.Total != 6 || len(r.Lines) != 6 || r.Lines[0].Text != "method=GET path=/health status=200 took=3" {
			t.Fatalf("%s: total %d, lines %v", when, r.Total, texts(r))
		}
		if l := r.Streams[r.Lines[0].Stream]; l.Source != "prod" || l.Namespace != "team" || l.Pod != "api-1" {
			t.Errorf("%s: labels %+v", when, l)
		}
		var pods []string
		for _, v := range r.Facets["pod"] {
			pods = append(pods, v.Value+":"+itoa(v.Count)+"/"+itoa(v.Errors))
		}
		if strings.Join(pods, ",") != "web-1:3/1,web-2:2/1,api-1:1/0" {
			t.Errorf("%s: pods %v", when, pods)
		}
		var levels []string
		for _, v := range r.Facets["level"] {
			levels = append(levels, v.Value+":"+itoa(v.Count))
		}
		if strings.Join(levels, ",") != "info:3,error:2,warn:1" {
			t.Errorf("%s: levels %v", when, levels)
		}
		var sum int64
		for _, b := range r.Histogram.Counts {
			for _, n := range b {
				sum += n
			}
		}
		if sum != 6 || r.Histogram.Step != int64(10*time.Second) {
			t.Errorf("%s: histogram %+v", when, r.Histogram)
		}
		// Oldest first, a page of two.
		r = search(t, s, Query{Asc: true, Limit: 2, From: Nanos(at(0)), To: Nanos(at(60))})
		if got := texts(r); len(got) != 2 || got[0] != "GET /api/orders 200 12ms" || got[1] != "connection refused to db:5432" {
			t.Errorf("%s: asc %v", when, got)
		}
	}
	check("in memory")
	c.now = c.now.Add(time.Minute)
	if err := s.Flush(false); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Waiting != 0 || st.Chunks != 3 || st.Streams != 3 || st.Lines != 6 {
		t.Fatalf("stats: %+v", st)
	}
	check("on disk")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir, c, Options{})
	defer s.Close()
	check("reopened")
	// More lines go on in the same hour's segment, after a restart.
	if _, _, err := s.Append("prod", []Push{{Labels: Labels{Namespace: "shop", Pod: "web-1", Container: "web", Workload: "Deployment/web", Node: "n1"},
		Entries: []Entry{{Time: at(30), Level: LevelError, Text: "connection refused to db:5432"}}}}); err != nil {
		t.Fatal(err)
	}
	s.Flush(true)
	if r := search(t, s, Query{Text: "refused", From: Nanos(at(0)), To: Nanos(at(60))}); r.Total != 3 {
		t.Errorf("after restart: %v", texts(r))
	}
	if st := s.Stats(); st.Segments != 1 || st.Streams != 3 {
		t.Errorf("stats: %+v", st)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestFiltersAndText(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	shop(t, s)
	s.Flush(true)
	for _, tc := range []struct {
		q    Query
		want []string
	}{
		{Query{Text: "refused"}, []string{"connection refused to db:5432", "connection refused to db:5432"}},
		{Query{Text: `"to db" -web`, Filters: map[string][]string{"pod": {"web-2"}}}, []string{"connection refused to db:5432"}},
		{Query{Text: "/took=\\d+$/"}, []string{"method=GET path=/health status=200 took=3"}},
		{Query{Text: "status>=200 status<300"}, []string{"method=GET path=/health status=200 took=3",
			`{"level":"info","msg":"order placed","status":201,"duration":"1.5s","user":{"id":7}}`}},
		{Query{Text: "duration>1 user.id=7"}, []string{`{"level":"info","msg":"order placed","status":201,"duration":"1.5s","user":{"id":7}}`}},
		{Query{Text: "path~^/he"}, []string{"method=GET path=/health status=200 took=3"}},
		{Query{Levels: []Level{LevelWarn, LevelError}, Filters: map[string][]string{"namespace": {"shop"}}},
			[]string{"slow query took 2300ms", "connection refused to db:5432", "connection refused to db:5432"}},
		{Query{Filters: map[string][]string{"container": {"api"}}}, []string{"method=GET path=/health status=200 took=3"}},
		// Outside the time asked for.
		{Query{From: Nanos(at(4)), To: Nanos(at(5))}, []string{"slow query took 2300ms", "connection refused to db:5432"}},
	} {
		q := tc.q
		if q.From == 0 {
			q.From, q.To = Nanos(at(0)), Nanos(at(60))
		}
		if got := texts(search(t, s, q)); !slices.Equal(got, tc.want) {
			t.Errorf("%+v:\n got %q\nwant %q", tc.q, got, tc.want)
		}
	}
	if _, err := s.Search(context.Background(), Query{Everything: true, Text: "/[/"}); err == nil {
		t.Error("a broken expression is an error")
	}
	// A path is looked for as it is written, not as an expression; and
	// what only looks like a comparison is text.
	for text, want := range map[string]int{"/api/orders": 1, "/health": 1, "/healt/": 1, "GET->x": 0} {
		if r := search(t, s, Query{Text: text, From: Nanos(at(0)), To: Nanos(at(60))}); len(r.Lines) != want {
			t.Errorf("%q: %v", text, texts(r))
		}
	}
}

func TestFacetsLeaveOutTheirOwnFilter(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	shop(t, s)
	for _, flushed := range []bool{false, true} {
		for _, text := range []string{"", "o"} {
			r := search(t, s, Query{Facets: true, Text: text, From: Nanos(at(0)), To: Nanos(at(60)),
				Filters: map[string][]string{"pod": {"web-2"}}, Levels: []Level{LevelError}})
			// The pods: every pod's errors, though one pod is chosen.
			got := map[string]int64{}
			for _, v := range r.Facets["pod"] {
				got[v.Value] = v.Count
			}
			if got["web-1"] != 1 || got["web-2"] != 1 || len(got) != 2 || r.Total != 1 {
				t.Errorf("flushed %v text %q: pods %v total %d", flushed, text, got, r.Total)
			}
			// The levels: every level of the chosen pod.
			lv := map[string]int64{}
			for _, v := range r.Facets["level"] {
				lv[v.Value] = v.Count
			}
			if lv["error"] != 1 || lv["warn"] != 1 || len(lv) != 2 {
				t.Errorf("flushed %v text %q: levels %v", flushed, text, lv)
			}
		}
		s.Flush(true)
	}
}

func TestScope(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	shop(t, s)
	s.Append("other", []Push{{Labels: Labels{Host: "db1", File: "/var/log/x.log"}, Entries: []Entry{{Time: at(7), Text: "other"}}}})
	// A line of no level is counted as such.
	r0 := search(t, s, Query{Facets: true, From: Nanos(at(0)), To: Nanos(at(60))})
	if lv := r0.Facets["level"]; len(lv) != 4 || !slices.ContainsFunc(lv, func(v FacetValue) bool { return v.Value == "" && v.Count == 1 }) {
		t.Errorf("levels: %+v", lv)
	}
	r := search(t, s, Query{Scope: []Scope{{Source: "prod", Namespace: "team"}}, Facets: true, From: Nanos(at(0)), To: Nanos(at(60))})
	if got := texts(r); !slices.Equal(got, []string{"method=GET path=/health status=200 took=3"}) {
		t.Errorf("one namespace: %v", got)
	}
	for _, v := range r.Facets["namespace"] {
		if v.Value != "team" {
			t.Errorf("a namespace out of scope counted: %+v", v)
		}
	}
	if r := search(t, s, Query{Scope: []Scope{}, From: Nanos(at(0)), To: Nanos(at(60))}); r.Total != 0 {
		t.Errorf("an empty scope sees nothing: %v", texts(r))
	}
	if r := search(t, s, Query{Scope: []Scope{{Source: "other"}}, From: Nanos(at(0)), To: Nanos(at(60))}); r.Total != 1 {
		t.Errorf("a whole source: %v", texts(r))
	}
	// Context checks the scope too.
	id := search(t, s, Query{Text: "slow", From: Nanos(at(0)), To: Nanos(at(60))}).Lines[0].Stream
	if _, err := s.Context(ContextQuery{Scope: []Scope{{Source: "prod", Namespace: "team"}}, Stream: id, Time: Nanos(at(5))}); err != ErrNoStream {
		t.Errorf("context out of scope: %v", err)
	}
}

func TestContextAndPatterns(t *testing.T) {
	c := &clock{now: t0.Add(time.Hour)}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	var entries []Entry
	for i := 0; i < 40; i++ {
		text := "user 1" + strings.Repeat("0", i%3) + " logged in from 10.0.0." + string(rune('1'+i%9))
		lv := LevelInfo
		if i%10 == 0 {
			text, lv = `request "abc" failed after 3 retries: id=4f2a9c1e-7d3b-4c5a-9e8f-0a1b2c3d4e5f`, LevelError
		}
		entries = append(entries, Entry{Time: at(i), Level: lv, Text: text})
	}
	s.Append("prod", []Push{{Labels: Labels{Namespace: "a", Pod: "p1"}, Entries: entries[:20]}})
	s.Flush(true)
	s.Append("prod", []Push{{Labels: Labels{Namespace: "a", Pod: "p1"}, Entries: entries[20:]}})
	r := search(t, s, Query{Text: "failed", From: Nanos(at(0)), To: Nanos(at(60)), Asc: true})
	if len(r.Lines) != 4 {
		t.Fatalf("failed: %v", texts(r))
	}
	ctx, err := s.Context(ContextQuery{Everything: true, Stream: r.Lines[2].Stream, Time: Nanos(r.Lines[2].Time), Before: 2, After: 3})
	if err != nil {
		t.Fatal(err)
	}
	var ts []int64
	for _, l := range ctx.Lines {
		ts = append(ts, (l.Time-t0.UnixNano())/int64(time.Second))
	}
	if !slices.Equal(ts, []int64{18, 19, 20, 21, 22, 23}) || ctx.Labels.Pod != "p1" {
		t.Errorf("context across a chunk's edge: %v %+v", ts, ctx.Labels)
	}
	pr, err := s.Patterns(context.Background(), Query{Everything: true, From: Nanos(at(0)), To: Nanos(at(60))})
	if err != nil {
		t.Fatal(err)
	}
	if len(pr.Patterns) != 2 || pr.Lines != 40 {
		t.Fatalf("patterns: %d of %d lines", len(pr.Patterns), pr.Lines)
	}
	top, second := pr.Patterns[0], pr.Patterns[1]
	if top.Template != "user # logged in from #" || top.Count != 36 || top.Levels[LevelInfo] != 36 || top.Sources[0].Value != "p1" {
		t.Errorf("top: %+v", top)
	}
	if second.Template != `request "…" failed after # retries: id=#` || second.Count != 4 || second.Last != at(30) {
		t.Errorf("second: %+v", second)
	}
}

func TestExpire(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{Retention: 2 * time.Hour})
	defer s.Close()
	for h := 0; h < 4; h++ {
		c.now = t0.Add(time.Duration(h) * time.Hour)
		s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: strings.Repeat("x", 1000)}}}})
		s.Flush(true)
	}
	if st := s.Stats(); st.Segments != 4 {
		t.Fatalf("segments: %d", st.Segments)
	}
	// Just short of two hours after the third: the first two are past the
	// retention.
	c.now = t0.Add(4*time.Hour - time.Minute)
	if n := s.Expire(); n != 2 {
		t.Errorf("expired %d", n)
	}
	// A size limit takes the oldest too, but never the hour being written.
	s.opt.MaxBytes = 1
	if n := s.Expire(); n != 1 {
		t.Errorf("by size %d", n)
	}
	if names, _ := filepath.Glob(filepath.Join(dir, "segments", "*")); len(names) != 2 {
		t.Errorf("files: %v", names)
	}
	// Lines older than the retention are not taken.
	if _, dropped, _ := s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: t0.UnixNano(), Text: "old"}}}}); dropped != 1 {
		t.Errorf("dropped %d", dropped)
	}
}

func TestTornWrites(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: at(1), Text: "one"}}}})
	s.Flush(true)
	s.Close()
	// A crash halfway through the next chunk and its index entry.
	seg := filepath.Join(dir, "segments", t0.Format("2006010215"))
	appendTo(t, seg+".seg", []byte("half a chunk"))
	appendTo(t, seg+".idx", make([]byte, metaSize/2))
	s = open(t, dir, c, Options{})
	defer s.Close()
	s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: at(2), Text: "two"}}}})
	s.Flush(true)
	s.Close()
	s = open(t, dir, c, Options{})
	if got := texts(search(t, s, Query{From: Nanos(at(0)), To: Nanos(at(10)), Asc: true})); !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("after a torn write: %v", got)
	}
}

func appendTo(t *testing.T, path string, b []byte) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(b)
	f.Close()
}

func TestDetectLevel(t *testing.T) {
	for text, want := range map[string]Level{
		"2026-11-29 10:00:00,123 ERROR [org.jboss] boom":      LevelError,
		"time=... level=warn msg=slow":                        LevelWarn,
		`{"severity":"DEBUG","message":"x"}`:                  LevelDebug,
		`{"@timestamp":"x","log":{"level":"warn"},"msg":"x"}`: LevelWarn,
		`{"Level":"Error","MessageTemplate":"x"}`:             LevelError,
		"[INFO] started in 3s, no error so far":               LevelInfo,
		"E1129 10:00:00.000000 1 main.go:1] failed":           LevelError,
		"I1129 10:00:00.000000 1 main.go:1] hello":            LevelInfo,
		"Caused by: java.lang.NullPointerException":           LevelUnknown,
		"WARNING: the disk is filling up":                     LevelWarn,
		"panic: runtime error: index out of range":            LevelError,
		"terror is no level; neither is information-free":     LevelUnknown,
		// Numbers: of pino and bunyan, and of syslog in GELF.
		`{"level":30,"time":1764410400000,"msg":"error page built"}`: LevelInfo,
		`{"level":50,"msg":"x"}`: LevelError,
		`{"level": 40}`:          LevelWarn,
		`{"version":"1.1","short_message":"x","level":3}`:        LevelError,
		`{"version":"1.1","short_message":"x","level":6,"_a":1}`: LevelInfo,
		`{"level":300,"msg":"ERROR: x"}`:                         LevelError,
		// Serilog's compact lines.
		`{"@t":"2026-11-29T10:00:00Z","@mt":"x","@l":"Warning"}`: LevelWarn,
		// A field that says there was no error is none.
		`{"msg":"done","error":null,"status":200}`:          LevelUnknown,
		`{"msg":"done","Error" : "","status":200}`:          LevelUnknown,
		`{"status":200,"err":{},"warn":[],"debug":false}`:   LevelUnknown,
		`{"error":0,"msg":"INFO: done"}`:                    LevelInfo,
		`{"error":"connection refused","status":502}`:       LevelError,
		`{"error":{"code":7},"status":502}`:                 LevelError,
		`the answer was {"error":null} WARN try it by hand`: LevelError,
	} {
		if got := DetectLevel(text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

func TestIngest(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	h := Ingest(s, map[string]string{"token-of-prod-0123": "prod"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	push := func(token string, body any, zip bool) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		var rd io.Reader = bytes.NewReader(b)
		req := httptest.NewRequest(http.MethodPost, "/logs/v1/push", nil)
		if zip {
			var z bytes.Buffer
			w := gzip.NewWriter(&z)
			w.Write(b)
			w.Close()
			rd = &z
			req.Header.Set("Content-Encoding", "gzip")
		}
		req.Body = io.NopCloser(rd)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	good := map[string]any{"streams": []any{map[string]any{
		"labels": map[string]string{"namespace": "shop", "pod": "web-1"},
		"entries": []any{
			map[string]any{"t": at(1), "m": "2026-11-29 ERROR boom\n"},
			map[string]any{"t": t0.Add(2 * time.Second).Format(time.RFC3339Nano), "m": "fine", "l": "warning", "e": true},
			map[string]any{"m": "no time"},
		},
	}}}
	if rec := push("", good, false); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", rec.Code)
	}
	if rec := push("not-a-token-0123", good, false); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", rec.Code)
	}
	if rec := push("token-of-prod-0123", good, true); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"accepted":3`) {
		t.Fatalf("push: %d %s", rec.Code, rec.Body)
	}
	bad := map[string]any{"streams": []any{map[string]any{"labels": map[string]string{"source": "someone-else"}, "entries": []any{}}}}
	if rec := push("token-of-prod-0123", bad, false); rec.Code != http.StatusBadRequest {
		t.Errorf("the source is the token's, never the body's: %d", rec.Code)
	}
	r := search(t, s, Query{From: Nanos(at(0)), To: Nanos(t0.Add(time.Minute).UnixNano()), Asc: true})
	if len(r.Lines) != 3 {
		t.Fatalf("lines: %v", texts(r))
	}
	// A line without a time is now, before the other two.
	third, first, second := r.Lines[0], r.Lines[1], r.Lines[2]
	if first.Text != "2026-11-29 ERROR boom" || first.Level != LevelError || r.Streams[first.Stream].Source != "prod" {
		t.Errorf("first: %+v %+v", first, r.Streams[first.Stream])
	}
	if second.Level != LevelWarn || !second.Stderr || second.Time != at(2) {
		t.Errorf("second: %+v", second)
	}
	if third.Time != t0.UnixNano() {
		t.Errorf("no time is now: %+v", third)
	}
	// A file of a long path, and a host with a control character, in the
	// same push as another file: every line is kept, the labels made sane.
	long := "/srv/" + strings.Repeat("deep/", 60) + "app-1.log"
	mixed := map[string]any{"streams": []any{
		map[string]any{"labels": map[string]string{"host": "h\x01", "file": long}, "entries": []any{map[string]any{"t": at(30), "m": "from the long one"}}},
		map[string]any{"labels": map[string]string{"host": "h", "file": "/var/log/short.log"}, "entries": []any{map[string]any{"t": at(31), "m": "from the short one"}}},
	}}
	if rec := push("token-of-prod-0123", mixed, false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"accepted":2`) {
		t.Fatalf("a long label: %d %s", rec.Code, rec.Body)
	}
	r = search(t, s, Query{From: Nanos(at(30)), To: Nanos(at(40)), Asc: true})
	if len(r.Lines) != 2 {
		t.Fatalf("lines: %v", texts(r))
	}
	ls := r.Streams[r.Lines[0].Stream]
	if n := utf8.RuneCountInString(ls.File); n != maxLabelLen || !strings.HasPrefix(ls.File, "/srv/deep/") || !strings.HasSuffix(ls.File, "/app-1.log") || !strings.Contains(ls.File, "…") {
		t.Errorf("the long file: %d %q", n, ls.File)
	}
	if ls.Host != "h�" {
		t.Errorf("the host: %q", ls.Host)
	}
}

func TestAdmin(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	shop(t, s)
	h := Admin(s, "shared-secret-0123456789")
	call := func(secret, path, body string) *httptest.ResponseRecorder {
		method := http.MethodPost
		if body == "" {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("wrong", "/admin/v1/stats", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d", rec.Code)
	}
	rec := call("shared-secret-0123456789", "/admin/v1/search", `{"scope":[{"source":"prod","namespace":"team"}],"from":"`+itoa64(at(0))+`","to":"`+itoa64(at(60))+`"}`)
	var res Result
	json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || len(res.Lines) != 1 || res.Lines[0].Level != LevelInfo {
		t.Errorf("search: %d %s", rec.Code, rec.Body)
	}
	if rec := call("shared-secret-0123456789", "/admin/v1/search", `{"everything":true,"text":"/(/"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("a bad query: %d", rec.Code)
	}
	if rec := call("shared-secret-0123456789", "/admin/v1/context", `{"everything":true,"stream":99,"time":"1"}`); rec.Code != http.StatusNotFound {
		t.Errorf("no stream: %d", rec.Code)
	}
	if rec := call("shared-secret-0123456789", "/admin/v1/stats", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sourceNames":["prod"]`) {
		t.Errorf("stats: %d %s", rec.Code, rec.Body)
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

func TestPerStream(t *testing.T) {
	c := &clock{now: t0.Add(time.Minute)}
	s := open(t, t.TempDir(), c, Options{})
	defer s.Close()
	shop(t, s)
	for _, flushed := range []bool{false, true} {
		for _, text := range []string{"", "refused"} {
			r := search(t, s, Query{PerStream: true, Text: text, From: Nanos(at(0)), To: Nanos(at(60)), Filters: map[string][]string{"namespace": {"shop"}}})
			var got []string
			for _, sc := range r.PerStream {
				got = append(got, sc.Labels.Pod+":"+itoa(sc.Count)+"/"+itoa(sc.Levels[LevelError]))
			}
			want, last := []string{"web-1:3/1", "web-2:2/1"}, at(3)
			if text != "" {
				want, last = []string{"web-1:1/1", "web-2:1/1"}, at(2)
			}
			if !slices.Equal(got, want) || r.PerStream[0].Last != last {
				t.Errorf("flushed %v text %q: %v", flushed, text, got)
			}
		}
		s.Flush(true)
	}
}

func TestQueryTimes(t *testing.T) {
	// The UI sends nanoseconds as strings, and none as "".
	for body, want := range map[string]Query{
		`{"from":"1795961830635454418","to":""}`: {From: 1795961830635454418},
		`{"from":1795961830,"to":"12"}`:          {From: 1795961830, To: 12},
		`{}`:                                     {},
	} {
		var q Query
		if err := json.Unmarshal([]byte(body), &q); err != nil || q.From != want.From || q.To != want.To {
			t.Errorf("%s: %+v %v", body, q, err)
		}
	}
	var q Query
	if err := json.Unmarshal([]byte(`{"from":"yesterday"}`), &q); err == nil {
		t.Error("a time that is no number")
	}
	if b, _ := json.Marshal(Query{From: 1795961830635454418}); !strings.Contains(string(b), `"from":"1795961830635454418"`) {
		t.Errorf("marshal: %s", b)
	}
}

// However many bars a search asks for, its histogram has about a thousand
// at most: a second's bars over the week kept would be 604,800.
func TestHistogramBars(t *testing.T) {
	c := &clock{now: t0}
	s := open(t, t.TempDir(), c, Options{})
	shop(t, s)
	c.now = t0.Add(time.Minute)
	r := search(t, s, Query{Buckets: 1 << 30})
	if n := len(r.Histogram.Counts); n > 2000 {
		t.Errorf("%d bars", n)
	}
	var lines int64
	for _, b := range r.Histogram.Counts {
		for _, n := range b {
			lines += n
		}
	}
	if lines != 6 {
		t.Errorf("%d lines in the bars", lines)
	}
}

// A search that took an hour's chunks as it was compacted reads them all
// the same: the old file stays open a while.
func TestSearchWhileCompacting(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	for i := 0; i < 6; i++ {
		c.now = t0.Add(time.Duration(i) * 10 * time.Minute)
		s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "line " + strconv.Itoa(i)}}}})
		s.Flush(true)
	}
	// Three hours later, another hour is being written.
	c.now = t0.Add(3 * time.Hour)
	s.Append("prod", []Push{{Labels: Labels{Pod: "p"}, Entries: []Entry{{Time: c.now.UnixNano(), Text: "later"}}}})
	s.Flush(true)
	q := Query{Everything: true, From: Nanos(t0.UnixNano()), To: Nanos(t0.Add(time.Hour).UnixNano())}
	p, err := s.plan(q)
	if err != nil {
		t.Fatal(err)
	}
	cands := s.candidates(q, p, false)
	if len(cands) != 6 {
		t.Fatalf("candidates: %d", len(cands))
	}
	if n, err := s.Compact(); n != 1 || err != nil {
		t.Fatalf("compact: %d %v", n, err)
	}
	for i := range cands {
		if _, err := cands[i].read(); err != nil {
			t.Errorf("chunk %d: %v", i, err)
		}
	}
	if len(s.retired) != 1 {
		t.Fatalf("retired: %d", len(s.retired))
	}
	// Closed once no search can still read it.
	c.now = c.now.Add(retireAfter)
	s.Compact()
	if len(s.retired) != 0 {
		t.Errorf("still open: %d", len(s.retired))
	}
	if got := search(t, s, q); got.Total != 6 {
		t.Errorf("after: %d lines", got.Total)
	}
}

// Lines that could not be written stay in memory, every stream's, for the
// next flush.
func TestFlushKeepsWhatItCouldNotWrite(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	var pushes []Push
	for _, pod := range []string{"a", "b", "c"} {
		pushes = append(pushes, Push{Labels: Labels{Pod: pod}, Entries: []Entry{{Time: at(1), Text: "from " + pod}}})
	}
	s.Append("prod", pushes)
	// The segments' directory cannot be written into.
	segs := filepath.Join(dir, "segments")
	if err := os.RemoveAll(segs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(segs, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(true); err == nil {
		t.Fatal("flushed into a file")
	}
	os.Remove(segs)
	os.Mkdir(segs, 0o755)
	if err := s.Flush(true); err != nil {
		t.Fatal(err)
	}
	if got := search(t, s, Query{From: Nanos(at(0)), To: Nanos(at(10))}); got.Total != 3 {
		t.Errorf("kept %d lines: %v", got.Total, texts(got))
	}
}

func TestCompact(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: t0}
	s := open(t, dir, c, Options{})
	// An hour of a busy stream and a quiet one, written every ten seconds.
	busy, quiet := Labels{Pod: "busy"}, Labels{Pod: "quiet"}
	for i := 0; i < 360; i++ {
		c.now = t0.Add(time.Duration(i) * 10 * time.Second)
		entries := make([]Entry, 10)
		for j := range entries {
			entries[j] = Entry{Time: c.now.Add(time.Duration(j) * time.Second).UnixNano(), Level: Level(1 + (i+j)%4), Text: "busy line " + strconv.Itoa(i*10+j) + " " + strings.Repeat("x", 100)}
		}
		push := []Push{{Labels: busy, Entries: entries}}
		if i%6 == 0 {
			push = append(push, Push{Labels: quiet, Entries: []Entry{{Time: c.now.UnixNano(), Level: LevelInfo, Text: "quiet " + strconv.Itoa(i)}}})
		}
		s.Append("prod", push)
		c.now = c.now.Add(10 * time.Second)
		s.Flush(false)
	}
	s.Flush(true)
	q := Query{Everything: true, Facets: true, Buckets: 12, PerStream: true, From: Nanos(t0.UnixNano()), To: Nanos(t0.Add(time.Hour).UnixNano())}
	before := search(t, s, q)
	chunks := s.Stats().Chunks
	if before.Total != 3660 || chunks < 360 {
		t.Fatalf("before: %d lines in %d chunks", before.Total, chunks)
	}
	// Not yet two hours past: left alone.
	c.now = t0.Add(2 * time.Hour)
	if n, err := s.Compact(); n != 0 || err != nil {
		t.Fatalf("too soon: %d %v", n, err)
	}
	c.now = t0.Add(3*time.Hour + time.Minute)
	if n, err := s.Compact(); n != 1 || err != nil {
		t.Fatalf("compact: %d %v", n, err)
	}
	after := search(t, s, q)
	// The busy stream in its twelve five minutes, the quiet one whole; the
	// last flush went to the next hour.
	compacted := 0
	for _, g := range s.segs {
		if g.name == g.hour+".c" {
			compacted = len(g.chunks)
		}
	}
	if compacted != 13 {
		t.Errorf("chunks after: %d", compacted)
	}
	// The same lines and counts; lines of the same time may come in another
	// order.
	same := func(a, b *Result) bool {
		key := func(r *Result) string {
			var ls []string
			for _, l := range r.Lines {
				ls = append(ls, strconv.FormatInt(l.Time, 10)+l.Text)
			}
			slices.Sort(ls)
			j, _ := json.Marshal([]any{r.Total, r.Facets, r.PerStream, ls})
			return string(j)
		}
		return key(a) == key(b)
	}
	if !same(before, after) {
		t.Errorf("compacting changed what a search finds")
	}
	// The histogram from the index alone, and exact: 300 busy and 5 quiet
	// lines in each five minutes.
	for i, b := range after.Histogram.Counts[:12] {
		var n int64
		for _, x := range b {
			n += x
		}
		if n != 305 {
			t.Errorf("bar %d: %d", i, n)
		}
	}
	hour := t0.Format("2006010215")
	s.Close()
	if _, err := os.Stat(filepath.Join(dir, "segments", hour+".seg")); !os.IsNotExist(err) {
		t.Errorf("the hour before compacting is still there: %v", err)
	}
	// A crash before the old files went: both are there; the compacted
	// ones win, and nothing is twice.
	for _, ext := range []string{".seg", ".idx"} {
		b, _ := os.ReadFile(filepath.Join(dir, "segments", hour+".c"+ext))
		os.WriteFile(filepath.Join(dir, "segments", hour+ext), b, 0o644)
	}
	os.WriteFile(filepath.Join(dir, "segments", hour+".c.seg.tmp"), []byte("half"), 0o644)
	s = open(t, dir, c, Options{})
	defer s.Close()
	if again := search(t, s, q); !same(after, again) {
		t.Errorf("after a crash: %d lines", again.Total)
	}
	names, _ := filepath.Glob(filepath.Join(dir, "segments", hour+"*"))
	if len(names) != 2 {
		t.Errorf("files: %v", names)
	}
}

// BenchmarkSearch searches half a million lines of 200 streams, by text,
// with the counts and the histogram the UI asks for.
func BenchmarkSearch(b *testing.B) {
	c := &clock{now: t0}
	s, err := Open(b.TempDir(), Options{Now: c.Now})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	for st := 0; st < 200; st++ {
		entries := make([]Entry, 2500)
		for i := range entries {
			lv := LevelInfo
			if i%50 == 0 {
				lv = LevelError
			}
			entries[i] = Entry{Time: t0.Add(time.Duration(i) * time.Second).UnixNano(), Level: lv,
				Text: `{"level":"` + lv.String() + `","msg":"request","path":"/api/orders/` + strconv.Itoa(i) + `","status":200,"duration_ms":` + strconv.Itoa(i%300) + `}`}
		}
		s.Append("prod", []Push{{Labels: Labels{Namespace: "ns" + strconv.Itoa(st%10), Pod: "pod-" + strconv.Itoa(st)}, Entries: entries}})
	}
	s.Flush(true)
	c.now = t0.Add(time.Hour)
	q := Query{Everything: true, Text: "orders/12 duration_ms>100", Facets: true, Buckets: 90, From: Nanos(t0.UnixNano())}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := s.Search(context.Background(), q)
		if err != nil || r.Total == 0 {
			b.Fatal(err, r.Total)
		}
	}
}

// When a source stops sending, nothing begins another hour: the last one it
// wrote is compacted and goes in its time all the same, and lines that come
// after days go on well.
func TestLastHourGoesToo(t *testing.T) {
	now := time.Date(2026, 11, 27, 10, 30, 0, 0, time.UTC)
	dir := t.TempDir()
	s, err := Open(dir, Options{Retention: 24 * time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	line := func() {
		t.Helper()
		if _, _, err := s.Append("prod", []Push{{Labels: Labels{Namespace: "shop", Pod: "a"}, Entries: []Entry{{Time: now.UnixNano(), Text: "hello"}}}}); err != nil {
			t.Fatal(err)
		}
		if err := s.Flush(true); err != nil {
			t.Fatal(err)
		}
	}
	line()
	if n := s.Expire(); n != 0 {
		t.Errorf("%d segments went in their hour", n)
	}
	line()
	now = now.Add(4 * time.Hour)
	if n := s.Expire(); n != 0 {
		t.Errorf("%d segments went before their time", n)
	}
	if n, err := s.Compact(); n != 1 || err != nil {
		t.Errorf("%d segments compacted: %v", n, err)
	}
	now = now.Add(48 * time.Hour)
	if n := s.Expire(); n != 1 || s.Stats().Lines != 0 {
		t.Errorf("%d segments went after two days, %d lines stay", n, s.Stats().Lines)
	}
	line()
	if st := s.Stats(); st.Lines != 1 || st.Segments != 1 {
		t.Errorf("after the first line in days: %+v", st)
	}
}
