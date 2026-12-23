package logstore

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The push API: POST /logs/v1/push with "Authorization: Bearer <token>",
// the token deciding the source, and a body (gzip with Content-Encoding:
// gzip, or plain) of
//
//	{"streams": [{"labels": {"namespace": "shop", "pod": "web-1", "container": "web",
//	                         "workload": "Deployment/web", "node": "n1"},
//	              "entries": [{"t": 1764410400000000000, "m": "GET /api 200", "l": "info", "e": false}]}]}
//
// A server outside the clusters labels its lines with "host" and "file". t
// is Unix nanoseconds or an RFC 3339 time, none being now; l is the level,
// found in the line when left out; e says the line went to stderr.

// BatchHeader names a push, anyhow but each its own: sent again, as when
// its answer was lost on the way, it is not kept twice.
const BatchHeader = "Kartal-Batch"

// errBodyCut is a body that did not come whole, for no fault of its own.
var errBodyCut = errors.New("the body did not come whole; send it again")

// PushBody is what a push carries.
type PushBody struct {
	Streams []PushStream `json:"streams"`
}

// PushStream is one stream's lines in a push.
type PushStream struct {
	Labels  map[string]string `json:"labels"`
	Entries []PushEntry       `json:"entries"`
}

// PushEntry is a line in a push.
type PushEntry struct {
	Time   PushTime `json:"t"`
	Text   string   `json:"m"`
	Level  string   `json:"l,omitempty"`
	Stderr bool     `json:"e,omitempty"`
}

// PushTime is a time in Unix nanoseconds, given as a number or in RFC 3339.
type PushTime int64

func (t *PushTime) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s == "" {
			*t = 0
			return nil
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			*t = PushTime(n)
			return nil
		}
		v, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return err
		}
		*t = PushTime(v.UnixNano())
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	if i, err := n.Int64(); err == nil {
		*t = PushTime(i)
		return nil
	}
	f, err := n.Float64()
	if err != nil {
		return err
	}
	*t = PushTime(int64(f))
	return nil
}

const (
	maxPushBody    = 32 << 20
	maxPushDecoded = 256 << 20
	maxLineBytes   = 64 << 10
	maxLabelLen    = 253
	// maxShownLine is how much of a line an answer holds.
	maxShownLine = 32 << 10
)

// pushLabels are the labels a push may give its streams.
var pushLabels = map[string]bool{"namespace": true, "pod": true, "container": true, "workload": true, "node": true, "host": true, "file": true}

// Ingest is the push API: each token is a source's.
func Ingest(s *Store, tokens map[string]string, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	mux.HandleFunc("POST /logs/v1/push", func(w http.ResponseWriter, r *http.Request) {
		source := sourceOf(tokens, r)
		if source == "" {
			writeError(w, http.StatusUnauthorized, "a valid token is needed")
			return
		}
		batch := r.Header.Get(BatchHeader)
		if len(batch) > 64 {
			writeError(w, http.StatusBadRequest, BatchHeader+" is longer than 64 characters")
			return
		}
		body, err := readBody(w, r)
		if errors.Is(err, errBodyCut) {
			// A shipper drops what is refused as 400.
			writeError(w, http.StatusRequestTimeout, err.Error())
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var pb PushBody
		if err := json.Unmarshal(body, &pb); err != nil {
			writeError(w, http.StatusBadRequest, "the body is not a push: "+err.Error())
			return
		}
		pushes, err := convert(pb, s.opt.Now())
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		accepted, dropped, err := s.AppendBatch(source, batch, pushes)
		if err != nil {
			log.Error("keeping lines", "source", source, "err", err)
			writeError(w, http.StatusServiceUnavailable, "the lines could not be kept; send them again")
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"accepted": accepted, "dropped": dropped})
	})
	return mux
}

func sourceOf(tokens map[string]string, r *http.Request) string {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || got == "" {
		return ""
	}
	source := ""
	for token, name := range tokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(got)) == 1 {
			source = name
		}
	}
	return source
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	in := &failing{Reader: http.MaxBytesReader(w, r.Body, maxPushBody)}
	var rd io.Reader = in
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(rd)
		if in.cut() {
			return nil, errBodyCut
		}
		if err != nil {
			return nil, errors.New("the body is not gzip")
		}
		defer zr.Close()
		rd = zr
	}
	b, err := io.ReadAll(io.LimitReader(rd, maxPushDecoded+1))
	if in.cut() {
		return nil, errBodyCut
	}
	if err != nil {
		return nil, errors.New("reading the body: " + err.Error())
	}
	if len(b) > maxPushDecoded {
		return nil, errors.New("the body is larger than 256 MiB")
	}
	return b, nil
}

// failing keeps the error reading ended with.
type failing struct {
	io.Reader
	err error
}

func (f *failing) Read(b []byte) (int, error) {
	n, err := f.Reader.Read(b)
	if err != nil {
		f.err = err
	}
	return n, err
}

// cut tells whether the connection ended before the body did.
func (f *failing) cut() bool {
	return f.err != nil && f.err != io.EOF && !errors.As(f.err, new(*http.MaxBytesError))
}

// convert checks a push and makes it the store's: known labels, made sane
// (labelValue), lines cut at 64 KiB, the level found where it was left
// out.
func convert(pb PushBody, now time.Time) ([]Push, error) {
	out := make([]Push, 0, len(pb.Streams))
	soon := now.Add(10 * time.Minute).UnixNano()
	for _, ps := range pb.Streams {
		var l Labels
		for k, v := range ps.Labels {
			if !pushLabels[k] {
				return nil, errors.New("a stream has the label " + strconv.Quote(k) + "; the labels are namespace, pod, container, workload, node, host and file")
			}
			v = labelValue(v)
			switch k {
			case "namespace":
				l.Namespace = v
			case "pod":
				l.Pod = v
			case "container":
				l.Container = v
			case "workload":
				l.Workload = v
			case "node":
				l.Node = v
			case "host":
				l.Host = v
			case "file":
				l.File = v
			}
		}
		if len(ps.Entries) == 0 {
			// No lines, no stream.
			continue
		}
		p := Push{Labels: l, Entries: make([]Entry, 0, len(ps.Entries))}
		for _, e := range ps.Entries {
			t := int64(e.Time)
			if t <= 0 || t > soon {
				t = now.UnixNano()
			}
			text := cut(strings.TrimRight(e.Text, "\r\n"), maxLineBytes)
			lv, ok := ParseLevel(e.Level)
			if !ok {
				lv = DetectLevel(text)
			}
			p.Entries = append(p.Entries, Entry{Time: t, Level: lv, Stderr: e.Stderr, Text: text})
		}
		out = append(out, p)
	}
	return out, nil
}

// labelValue is a label's value with its control characters replaced and,
// past 253 characters, cut in the middle, where a long path's start and
// its file name stay: refused, a push would lose every other stream's
// lines with it.
func labelValue(v string) string {
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return utf8.RuneError
			}
			return r
		}, v)
	}
	if utf8.RuneCountInString(v) <= maxLabelLen {
		return v
	}
	r := []rune(v)
	head := (maxLabelLen - 1) / 2
	return string(r[:head]) + "…" + string(r[len(r)-(maxLabelLen-1-head):])
}

// cut shortens a text to at most n bytes, at a character's edge.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := n - len("…")
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}

// maxSearches is how many searches run at once; the next ones wait for
// one to end. Each may read gigabytes.
const maxSearches = 4

// searchWait is how long a search waits for its turn: with the time it may
// take then, less than kartal-server waits for an answer.
const searchWait = 10 * time.Second

var errBusy = errors.New("other searches are running, and this one did not get its turn; try again in a moment")

// turns are the searches that may run at once.
type turns chan struct{}

// take waits for a turn, to be given back with leave: errBusy when none
// comes in time, or why the asker gave up.
func (t turns) take(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case t <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errBusy
	}
}

func (t turns) leave() { <-t }

// Admin is the API kartal-server searches with, behind the secret both
// share. The server says what the user may see (Scope); the store never
// widens it.
func Admin(s *Store, secret string) http.Handler {
	mux := http.NewServeMux()
	running := make(turns, maxSearches)
	// turn waits for a search's turn; false when there is none.
	turn := func(w http.ResponseWriter, r *http.Request) bool {
		err := running.take(r.Context(), searchWait)
		if errors.Is(err, errBusy) {
			writeError(w, http.StatusServiceUnavailable, err.Error())
		}
		return err == nil
	}
	mux.HandleFunc("GET /healthz", healthz)
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if secret == "" || subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
				writeError(w, http.StatusUnauthorized, "the shared secret is needed")
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("POST /admin/v1/search", guard(func(w http.ResponseWriter, r *http.Request) {
		var q Query
		if !readJSON(w, r, &q) || !turn(w, r) {
			return
		}
		defer running.leave()
		res, err := s.Search(r.Context(), q)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))
	mux.HandleFunc("POST /admin/v1/patterns", guard(func(w http.ResponseWriter, r *http.Request) {
		var q Query
		if !readJSON(w, r, &q) || !turn(w, r) {
			return
		}
		defer running.leave()
		res, err := s.Patterns(r.Context(), q)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))
	mux.HandleFunc("POST /admin/v1/context", guard(func(w http.ResponseWriter, r *http.Request) {
		var q ContextQuery
		if !readJSON(w, r, &q) {
			return
		}
		res, err := s.Context(q)
		if errors.Is(err, ErrNoStream) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))
	mux.HandleFunc("GET /admin/v1/stats", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Stats())
	}))
	return mux
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "the body is not a query: "+err.Error())
		return false
	}
	return true
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, "ok\n")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
