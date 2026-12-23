package registry

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
)

// The access log: who pulled, pushed, tagged and deleted which image, when,
// from where and with what. Pulls are many, so it is kept apart from the
// metadata: a file a day (UTC) of JSON lines in AccessDir, kept AccessDays
// days, or the last accessMemory in memory without a directory.

// Access is a line of the access log.
type Access struct {
	Time    time.Time `json:"time"`
	Action  string    `json:"action"`
	User    string    `json:"user,omitempty"`
	Project string    `json:"project"`
	Repo    string    `json:"repo"`
	Tag     string    `json:"tag,omitempty"`
	// Tags are an image's tags when it was pulled by its digest, as
	// containerd pulls: it asks for the tag's digest first.
	Tags   []string `json:"tags,omitempty"`
	Digest string   `json:"digest,omitempty"`
	// IP is the address the request came from; Forwarded the client's, as
	// the proxy in front (the ingress) told it: the last of
	// X-Forwarded-For.
	IP        string `json:"ip,omitempty"`
	Forwarded string `json:"forwarded,omitempty"`
	// Agent is the client's User-Agent, such as containerd/2.0.4.
	Agent  string `json:"agent,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// The access log's actions; the metadata's events give the same names to
// what they share.
const (
	AccessPull       = "pull"
	AccessPullDenied = "pull-denied"
	AccessPush       = "push"
	AccessTag        = "tag"
	AccessUntag      = "untag"
	AccessDelete     = "delete"
	AccessRepoDelete = "repository-delete"
)

// AccessActions are the access log's actions.
var AccessActions = []string{AccessPull, AccessPullDenied, AccessPush, AccessTag, AccessUntag, AccessDelete, AccessRepoDelete}

const (
	// accessMemory is how many lines are kept without a directory, at the
	// least.
	accessMemory = 10000
	// DefaultAccessDays is how many days of the access log are kept.
	DefaultAccessDays = 90
	// accessFlush is how often what was written reaches the file.
	accessFlush = 2 * time.Second
	// AccessLimit is the most lines a query gives.
	AccessLimit = 1000
)

type accessLog struct {
	dir  string
	days int
	log  *slog.Logger

	mu  sync.Mutex
	f   *os.File
	w   *bufio.Writer
	day string
	mem []Access
	// failed is when the file last could not be opened or written: it is
	// tried again a while later, not at every line.
	failed time.Time
}

func newAccessLog(dir string, days int, log *slog.Logger) *accessLog {
	if days <= 0 {
		days = DefaultAccessDays
	}
	return &accessLog{dir: dir, days: days, log: log}
}

// add writes a line. The writes of a day go to its file; the file of a new
// day sees those older than the log keeps go.
func (l *accessLog) add(a Access) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dir == "" {
		// Cut now and then, not at each line.
		l.mem = append(l.mem, a)
		if len(l.mem) >= 2*accessMemory {
			l.mem = append([]Access(nil), l.mem[len(l.mem)-accessMemory:]...)
		}
		return
	}
	day := a.Time.UTC().Format(time.DateOnly)
	if day != l.day || l.w == nil {
		if time.Since(l.failed) < accessRetry {
			return
		}
		if err := l.open(day); err != nil {
			l.broke(err)
			return
		}
	}
	b, err := json.Marshal(a)
	if err != nil {
		return
	}
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		l.broke(err)
	}
}

// accessRetry is how long after the log could not be written it is tried
// again.
const accessRetry = 10 * time.Second

// broke lets go of a file that could not be written, as on a full disk. A
// bufio.Writer that failed once fails for good: without this, nothing more
// of the day would be written, even with room again.
func (l *accessLog) broke(err error) {
	l.log.Warn("registry: the access log cannot be written; some of its lines are lost", "err", err)
	if l.f != nil {
		l.f.Close()
	}
	l.f, l.w, l.day, l.failed = nil, nil, "", time.Now()
}

func (l *accessLog) open(day string) error {
	l.closeFile()
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(l.dir, day+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.f, l.w, l.day = f, bufio.NewWriterSize(f, 64<<10), day
	// Half a line, as a full disk or a crash leaves it, does not take the
	// next one along.
	if whole, err := endsLine(f.Name()); err == nil && !whole {
		l.w.WriteByte('\n')
	}
	l.prune(day)
	return nil
}

// endsLine tells whether a file is empty or ends with a line's end.
func endsLine(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return err == nil, err
	}
	var last [1]byte
	_, err = f.ReadAt(last[:], fi.Size()-1)
	return last[0] == '\n', err
}

// prune removes the days older than the log keeps.
func (l *accessLog) prune(today string) {
	t, err := time.Parse(time.DateOnly, today)
	if err != nil {
		return
	}
	oldest := t.AddDate(0, 0, -(l.days - 1)).Format(time.DateOnly)
	for _, day := range l.files() {
		if day < oldest {
			if err := os.Remove(filepath.Join(l.dir, day+".jsonl")); err != nil && !errors.Is(err, fs.ErrNotExist) {
				l.log.Warn("registry: an old day of the access log stays", "day", day, "err", err)
			}
		}
	}
}

// files are the days the log has a file of, oldest first.
func (l *accessLog) files() []string {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		day, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if _, err := time.Parse(time.DateOnly, day); ok && err == nil && !e.IsDir() {
			out = append(out, day)
		}
	}
	sort.Strings(out)
	return out
}

func (l *accessLog) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w != nil {
		if err := l.w.Flush(); err != nil {
			l.broke(err)
		}
	}
}

func (l *accessLog) closeFile() {
	if l.w != nil {
		l.w.Flush()
	}
	if l.f != nil {
		l.f.Close()
	}
	l.f, l.w, l.day = nil, nil, ""
}

// Close writes what the log holds.
func (l *accessLog) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeFile()
}

// AccessQuery says which lines a query wants: those of a project, a
// repository, a user and some actions (all when empty), with Text in one
// of their words, from Since until before Until (now when zero; Since a
// week before Until when zero). At most Limit (200 when zero), newest
// first.
type AccessQuery struct {
	Project string
	Repo    string
	User    string
	Actions []string
	Text    string
	Since   time.Time
	Until   time.Time
	Limit   int
}

// AccessPage is what a query found, and whether older lines match too:
// the next page is of those before the last one's time.
type AccessPage struct {
	Entries []Access `json:"entries"`
	More    bool     `json:"more"`
}

func (q AccessQuery) keeps(a Access) bool {
	if !a.Time.Before(q.Until) || a.Time.Before(q.Since) {
		return false
	}
	if q.Project != "" && a.Project != q.Project || q.Repo != "" && a.Repo != q.Repo || q.User != "" && a.User != q.User {
		return false
	}
	if len(q.Actions) > 0 && !slices.Contains(q.Actions, a.Action) {
		return false
	}
	if q.Text == "" {
		return true
	}
	text := strings.ToLower(q.Text)
	for _, s := range append([]string{a.User, a.Repo, a.Tag, a.Digest, a.IP, a.Forwarded, a.Agent, a.Detail}, a.Tags...) {
		if strings.Contains(strings.ToLower(s), text) {
			return true
		}
	}
	return false
}

func (l *accessLog) query(q AccessQuery, now time.Time) AccessPage {
	if q.Until.IsZero() {
		q.Until = now
	}
	if q.Since.IsZero() {
		q.Since = q.Until.AddDate(0, 0, -7)
	}
	if q.Limit <= 0 {
		q.Limit = 200
	}
	q.Limit = min(q.Limit, AccessLimit)
	out := AccessPage{Entries: []Access{}}
	take := func(a Access) bool {
		if !q.keeps(a) {
			return true
		}
		if len(out.Entries) == q.Limit {
			out.More = true
			return false
		}
		out.Entries = append(out.Entries, a)
		return true
	}
	l.mu.Lock()
	if l.dir == "" {
		defer l.mu.Unlock()
		for i := len(l.mem) - 1; i >= 0; i-- {
			if !take(l.mem[i]) {
				break
			}
		}
		return out
	}
	if l.w != nil {
		l.w.Flush()
	}
	l.mu.Unlock()
	first, last := q.Since.UTC().Format(time.DateOnly), q.Until.UTC().Format(time.DateOnly)
	days := l.files()
	for i := len(days) - 1; i >= 0; i-- {
		day := days[i]
		if day > last {
			continue
		}
		if day < first {
			break
		}
		full := false
		if err := linesBack(filepath.Join(l.dir, day+".jsonl"), func(line []byte) bool {
			var a Access
			// A line being written is not read.
			full = json.Unmarshal(line, &a) == nil && !take(a)
			return !full
		}); err != nil && !errors.Is(err, fs.ErrNotExist) {
			l.log.Warn("registry: a day of the access log cannot be read", "day", day, "err", err)
		}
		if full {
			return out
		}
	}
	return out
}

// backBlock is how much of a day linesBack reads at a time.
const backBlock = 256 << 10

// linesBack reads a file's lines from the last to the first, until use
// says that is enough. A busy registry's day may be larger than memory, and
// the newest lines are mostly all that is wanted.
func linesBack(path string, use func(line []byte) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	// rest is the start of a line whose earlier part is not read yet.
	var rest []byte
	for off := fi.Size(); off > 0; {
		n := min(off, backBlock)
		off -= n
		block := make([]byte, n, int(n)+len(rest))
		if _, err := f.ReadAt(block, off); err != nil {
			return err
		}
		block = append(block, rest...)
		for {
			i := bytes.LastIndexByte(block, '\n')
			if i < 0 {
				break
			}
			if line := block[i+1:]; len(line) > 0 && !use(line) {
				return nil
			}
			block = block[:i]
		}
		rest = block
	}
	if len(rest) > 0 {
		use(rest)
	}
	return nil
}

// ---------------------------------------------------------------- the requests

// client is where a request came from, and with what.
type client struct {
	ip, forwarded, agent string
}

func clientOf(r *http.Request) client {
	var c client
	c.ip = r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		c.ip = host
	}
	if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
		parts := strings.Split(v[len(v)-1], ",")
		if ip := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(ip) != nil {
			c.forwarded = ip
		}
	}
	c.agent = clip(r.UserAgent(), 200)
	return c
}

// pending is a request under way that changes a repository (a push, a
// delete): the events it makes take their client from it.
type pending struct {
	n int
	c client
}

// requestBy holds the client of a request that changes a repository while
// it runs: the metadata's events of it, which reach the access log, take
// the client from it. The done it gives ends that.
func (s *Server) requestBy(r *http.Request, user, repo string) (done func()) {
	key := [2]string{user, repo}
	s.clientMu.Lock()
	p := s.clients[key]
	if p == nil {
		p = &pending{}
		s.clients[key] = p
	}
	p.n++
	p.c = clientOf(r)
	s.clientMu.Unlock()
	return func() {
		s.clientMu.Lock()
		if p.n--; p.n <= 0 {
			delete(s.clients, key)
		}
		s.clientMu.Unlock()
	}
}

// ServerAgent is the client of the changes kartal-server asks for, for its
// users (the UI, the API): the request's own address is the server's.
const ServerAgent = "kartal-server"

// serverRequest is requestBy for a change kartal-server asks for.
func (s *Server) serverRequest(user, repo string) (done func()) {
	r := &http.Request{Header: http.Header{"User-Agent": {ServerAgent}}}
	return s.requestBy(r, user, repo)
}

func (s *Server) clientNow(user, repo string) (client, bool) {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()
	if p := s.clients[[2]string{user, repo}]; p != nil {
		return p.c, true
	}
	return client{}, false
}

// accessPulled writes down a pull of a manifest: by a tag, or by the digest
// of a tagged image. The parts of an index, and what refers to an image,
// come by digest after it: their pulls are its.
func (s *Server) accessPulled(r *http.Request, g *grant, repo, ref, digest string) {
	a := Access{Time: s.now().UTC(), Action: AccessPull, User: subject(g), Project: meta.ProjectOf(repo), Repo: repo, Digest: digest}
	if blobstore.ValidDigest(ref) {
		if a.Tags = s.cfg.DB.TagsOf(repo, digest); len(a.Tags) == 0 {
			return
		}
		sort.Strings(a.Tags)
	} else {
		a.Tag = ref
	}
	c := clientOf(r)
	a.IP, a.Forwarded, a.Agent = c.ip, c.forwarded, c.agent
	s.access.add(a)
}

// accessDenied writes down a pull the project's policy refused.
func (s *Server) accessDenied(r *http.Request, g *grant, repo, ref, digest, why string) {
	a := Access{Time: s.now().UTC(), Action: AccessPullDenied, User: subject(g), Project: meta.ProjectOf(repo), Repo: repo, Digest: digest, Detail: why}
	if !blobstore.ValidDigest(ref) {
		a.Tag = ref
	}
	c := clientOf(r)
	a.IP, a.Forwarded, a.Agent = c.ip, c.forwarded, c.agent
	s.access.add(a)
}

// accessEvent writes down what the metadata's events tell of images: a
// push of a tag (an index's parts come without one), a tag added or taken
// away, and deletions, by people's requests, the UI's, or the jobs'.
func (s *Server) accessEvent(e meta.Event) {
	switch e.Action {
	case AccessPush:
		if e.Tag == "" {
			return
		}
	case AccessTag, AccessUntag, AccessDelete, AccessRepoDelete:
	default:
		return
	}
	a := Access{Time: e.Time, Action: e.Action, User: e.User, Project: e.Project, Repo: e.Repo, Tag: e.Tag, Digest: e.Digest, Detail: e.Detail}
	if c, ok := s.clientNow(e.User, e.Repo); ok {
		a.IP, a.Forwarded, a.Agent = c.ip, c.forwarded, c.agent
	}
	s.access.add(a)
}

// AccessLog gives a page of the access log.
func (s *Server) AccessLog(q AccessQuery) AccessPage {
	return s.access.query(q, s.now().UTC())
}

// CloseAccessLog writes what the access log holds; for a registry that
// stops.
func (s *Server) CloseAccessLog() {
	s.access.Close()
}

// flushAccess writes what the access log holds every few seconds.
func (s *Server) flushAccess(done <-chan struct{}) {
	t := time.NewTicker(accessFlush)
	defer t.Stop()
	for {
		select {
		case <-done:
			s.access.flush()
			return
		case <-t.C:
			_ = guard.Do(s.cfg.Log, "writing the access log", s.access.flush)
		}
	}
}

// ---------------------------------------------------------------- admin API

// accessQuery reads a query of the access log from a request's parameters.
func accessQuery(r *http.Request) (AccessQuery, error) {
	v := r.URL.Query()
	q := AccessQuery{Project: v.Get("project"), Repo: v.Get("repo"), User: v.Get("user"), Text: strings.TrimSpace(v.Get("q"))}
	if s := v.Get("action"); s != "" {
		for _, a := range strings.Split(s, ",") {
			if !slices.Contains(AccessActions, a) {
				return q, errors.New("no such action: " + a)
			}
			q.Actions = append(q.Actions, a)
		}
	}
	for _, f := range []struct {
		name string
		to   *time.Time
	}{{"since", &q.Since}, {"until", &q.Until}} {
		if s := v.Get(f.name); s != "" {
			t, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return q, errors.New(f.name + " must be a time as 2006-01-02T15:04:05Z")
			}
			*f.to = t
		}
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && q.Until.Sub(q.Since) > 400*24*time.Hour {
		return q, errors.New("a query reaches at most 400 days back")
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return q, errors.New("limit must be a number above 0")
		}
		q.Limit = n
	}
	return q, nil
}

func (s *Server) accessLogAPI(w http.ResponseWriter, r *http.Request) {
	q, err := accessQuery(r)
	if err != nil {
		adminError(w, http.StatusBadRequest, err.Error())
		return
	}
	adminJSON(w, http.StatusOK, s.AccessLog(q))
}
