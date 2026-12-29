package logstore

import (
	"cmp"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Scope is a part of the store a search may see: a source, or one
// namespace of it.
type Scope struct {
	Source    string `json:"source"`
	Namespace string `json:"namespace,omitempty"`
}

// Query is a search: the time (Unix nanoseconds; From 0 is as far back as
// the store keeps, To 0 is now), what it may see (Everything, or Scope),
// the labels and levels to keep (none named: all), the text (see match.go)
// and what to answer with.
type Query struct {
	From       Nanos               `json:"from,omitempty"`
	To         Nanos               `json:"to,omitempty"`
	Everything bool                `json:"everything,omitempty"`
	Scope      []Scope             `json:"scope,omitempty"`
	Filters    map[string][]string `json:"filters,omitempty"`
	Levels     []Level             `json:"levels,omitempty"`
	Text       string              `json:"text,omitempty"`
	// Limit is how many lines to answer with: 200, at most 5000; the
	// newest, or with Asc the oldest.
	Limit int  `json:"limit,omitempty"`
	Asc   bool `json:"asc,omitempty"`
	// Buckets asks for a histogram of about that many bars; Facets for
	// the lines of each value of each label and level.
	Buckets int  `json:"buckets,omitempty"`
	Facets  bool `json:"facets,omitempty"`
	// PerStream asks for each stream's lines: of every container of every
	// pod, every file of every host.
	PerStream bool `json:"perStream,omitempty"`
}

// StreamCount is how many lines of each level a stream has in a search,
// and when its last one was written.
type StreamCount struct {
	Stream uint32           `json:"stream"`
	Labels Labels           `json:"labels"`
	Count  int64            `json:"count"`
	Levels [numLevels]int64 `json:"levels"`
	Last   int64            `json:"last,string"`
}

// Nanos is a time in Unix nanoseconds, written as a string, which
// JavaScript's numbers cannot hold; read from a string or a number, and
// none from "".
type Nanos int64

func (n Nanos) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatInt(int64(n), 10) + `"`), nil
}

func (n *Nanos) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("%s is no time in Unix nanoseconds", b)
	}
	*n = Nanos(v)
	return nil
}

// Line is a line found: its stream, time, level, whether it went to
// stderr, and its text.
type Line struct {
	Stream uint32 `json:"s"`
	Time   int64  `json:"t,string"`
	Level  Level  `json:"l"`
	Stderr bool   `json:"e,omitempty"`
	Text   string `json:"m"`
}

// Result is what a search found: the lines, the labels of their streams,
// how many lines matched, and the histogram and counts asked for.
// Truncated says the search stopped at how much it may read: counts are
// then of the newest part of the time.
type Result struct {
	Lines     []Line                  `json:"lines"`
	Streams   map[uint32]Labels       `json:"streams"`
	Total     int64                   `json:"total"`
	Histogram *Histogram              `json:"histogram,omitempty"`
	Facets    map[string][]FacetValue `json:"facets,omitempty"`
	PerStream []StreamCount           `json:"perStream,omitempty"`
	Truncated bool                    `json:"truncated,omitempty"`
	Scanned   int64                   `json:"scanned"`
	Took      int64                   `json:"tookMs"`
	From      int64                   `json:"from,string"`
	To        int64                   `json:"to,string"`
}

// Histogram counts the lines of each level in bars of Step nanoseconds
// from Start.
type Histogram struct {
	Start  int64              `json:"start,string"`
	Step   int64              `json:"step,string"`
	Counts [][numLevels]int64 `json:"counts"`
}

// FacetValue is a value of a label and how many lines, and error lines,
// have it.
type FacetValue struct {
	Value  string `json:"value"`
	Count  int64  `json:"count"`
	Errors int64  `json:"errors,omitempty"`
}

const (
	defaultLimit = 200
	maxLimit     = 5000
	// maxScan is how much a search decompresses at most.
	maxScan        = 4 << 30
	maxFacetValues = 50
	searchTimeout  = 25 * time.Second
	// lookUp is after how many lines of a chunk a search looks whether its
	// time is over: one chunk may hold hundreds of thousands.
	lookUp = 512
)

// candidate is a chunk a search may read: written (file) or in memory
// (raw), and how its stream stands with the filters: fail is -1 when it
// passes all, the field it alone fails, or -2.
type candidate struct {
	// n is its place in what was written.
	n      int
	meta   chunkMeta
	file   *os.File
	raw    []byte
	labels Labels
	fail   int
}

// facetFields are the fields counted: the labels, and the level last.
var facetFields = append(append([]string(nil), Fields...), "level")

var levelField = len(Fields)

type plan struct {
	from, to int64
	m        *matcher
	filters  []map[string]bool // by field, nil for none
	levels   map[Level]bool
}

func (s *Store) plan(q Query) (*plan, error) {
	m, err := parseText(q.Text)
	if err != nil {
		return nil, err
	}
	now := s.opt.Now()
	p := &plan{from: int64(q.From), to: int64(q.To), m: m, filters: make([]map[string]bool, len(Fields))}
	if p.to <= 0 {
		p.to = now.UnixNano()
	}
	if p.from > p.to {
		return nil, errors.New("the search ends before it starts")
	}
	// A time the store keeps no lines of any more has none; it is no
	// mistake to ask.
	if oldest := now.Add(-s.opt.Retention).UnixNano(); p.from < oldest {
		p.from = min(oldest, p.to)
	}
	for name, values := range q.Filters {
		i := indexOf(Fields, name)
		if i < 0 {
			return nil, errors.New("there is no label " + name)
		}
		if len(values) == 0 {
			continue
		}
		set := map[string]bool{}
		for _, v := range values {
			set[v] = true
		}
		p.filters[i] = set
	}
	if len(q.Levels) > 0 {
		p.levels = map[Level]bool{}
		for _, l := range q.Levels {
			p.levels[l] = true
		}
	}
	return p, nil
}

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

func (q Query) sees(l Labels) bool {
	if q.Everything {
		return true
	}
	for _, sc := range q.Scope {
		if sc.Source == l.Source && (sc.Namespace == "" || sc.Namespace == l.Namespace) {
			return true
		}
	}
	return false
}

// fail tells how a stream stands with the label filters.
func (p *plan) fail(l Labels) int {
	fail := -1
	for i, set := range p.filters {
		if set != nil && !set[l.Field(Fields[i])] {
			if fail != -1 {
				return -2
			}
			fail = i
		}
	}
	return fail
}

// candidates are the chunks in the time of a search, of the streams it may
// see; with facets also those of streams that fail one filter, whose lines
// count for that filter's values.
func (s *Store) candidates(q Query, p *plan, facets bool) []candidate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []candidate
	consider := func(c chunkMeta, f *os.File, raw []byte) {
		if c.MaxT < p.from || c.MinT > p.to || c.Stream == 0 || int(c.Stream) > len(s.streams) {
			return
		}
		st := s.streams[c.Stream-1]
		if st == nil || !q.sees(st.Labels) {
			return
		}
		fail := p.fail(st.Labels)
		if fail == -2 || (fail >= 0 && !facets) {
			return
		}
		out = append(out, candidate{n: len(out), meta: c, file: f, raw: raw, labels: st.Labels, fail: fail})
	}
	for _, g := range s.segs {
		if g.maxT < p.from || g.minT > p.to {
			continue
		}
		for _, c := range g.chunks {
			consider(c, g.data, nil)
		}
	}
	for _, b := range s.head {
		if b.meta.Lines > 0 {
			// Lines are only ever added after these.
			consider(b.meta, nil, b.raw[:len(b.raw):len(b.raw)])
		}
	}
	return out
}

func (c *candidate) read() ([]byte, error) {
	if c.file == nil {
		return c.raw, nil
	}
	return readChunk(c.file, c.meta)
}

// placed is a line with its place in what was written: its chunk's, and its
// own in it. That orders the lines of the same moment, as those of a file
// that names whole seconds.
type placed struct {
	Line
	chunk, n int
}

func inOrder(a, b placed) int {
	return cmp.Or(cmp.Compare(a.Time, b.Time), cmp.Compare(a.chunk, b.chunk), cmp.Compare(a.n, b.n))
}

// lineHeap keeps the lines to answer with: those nearest the start of the
// order, the one farthest of them on top.
type lineHeap struct {
	lines []placed
	asc   bool
}

func (h *lineHeap) Len() int           { return len(h.lines) }
func (h *lineHeap) Less(i, j int) bool { return h.before(h.lines[j], h.lines[i]) }
func (h *lineHeap) Swap(i, j int)      { h.lines[i], h.lines[j] = h.lines[j], h.lines[i] }
func (h *lineHeap) Push(x any)         { h.lines = append(h.lines, x.(placed)) }
func (h *lineHeap) Pop() any {
	n := len(h.lines) - 1
	x := h.lines[n]
	h.lines = h.lines[:n]
	return x
}

// before tells whether a line comes before another in the answer.
func (h *lineHeap) before(a, b placed) bool {
	if h.asc {
		return inOrder(a, b) < 0
	}
	return inOrder(a, b) > 0
}

// beyond tells whether a time is past the farthest line kept.
func (h *lineHeap) beyond(t int64) bool {
	if h.asc {
		return t > h.lines[0].Time
	}
	return t < h.lines[0].Time
}

// histogramSteps are the bar widths a histogram picks from.
var histogramSteps = []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute,
	5 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour}

// maxBars is the most bars a histogram is asked for: a second's bars over
// a year would take gigabytes.
const maxBars = 1000

func newHistogram(from, to int64, bars int) *Histogram {
	want := (to - from) / int64(min(max(bars, 1), maxBars))
	step := int64(histogramSteps[len(histogramSteps)-1])
	for _, s := range histogramSteps {
		if int64(s) >= want {
			step = int64(s)
			break
		}
	}
	start := from - from%step
	n := (to-start)/step + 1
	return &Histogram{Start: start, Step: step, Counts: make([][numLevels]int64, n)}
}

func (h *Histogram) add(t int64, l Level, n int64) {
	if h == nil {
		return
	}
	i := (t - h.Start) / h.Step
	if i >= 0 && i < int64(len(h.Counts)) {
		h.Counts[i][l] += n
	}
}

type facetCount struct{ count, errors int64 }

// Search finds lines.
func (s *Store) Search(ctx context.Context, q Query) (*Result, error) {
	began := time.Now()
	p, err := s.plan(q)
	if err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, maxLimit)
	ctx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()

	cands := s.candidates(q, p, q.Facets)
	sort.Slice(cands, func(i, j int) bool {
		if q.Asc {
			return cands[i].meta.MinT < cands[j].meta.MinT
		}
		return cands[i].meta.MaxT > cands[j].meta.MaxT
	})
	res := &Result{Streams: map[uint32]Labels{}, From: p.from, To: p.to}
	if q.Buckets > 0 {
		res.Histogram = newHistogram(p.from, p.to, q.Buckets)
	}
	var facets []map[string]*facetCount
	if q.Facets {
		facets = make([]map[string]*facetCount, len(facetFields))
		for i := range facets {
			facets[i] = map[string]*facetCount{}
		}
	}
	countFacet := func(field int, value string, n, errs int64) {
		if facets == nil {
			return
		}
		fc := facets[field][value]
		if fc == nil {
			fc = &facetCount{}
			facets[field][value] = fc
		}
		fc.count += n
		fc.errors += errs
	}
	levelOK := func(l Level) bool { return p.levels == nil || p.levels[l] }
	var perStream map[uint32]*StreamCount
	if q.PerStream {
		perStream = map[uint32]*StreamCount{}
	}
	countStream := func(c *candidate, l Level, n, last int64) {
		if perStream == nil {
			return
		}
		sc := perStream[c.meta.Stream]
		if sc == nil {
			sc = &StreamCount{Stream: c.meta.Stream, Labels: c.labels}
			perStream[c.meta.Stream] = sc
		}
		sc.Count += n
		sc.Levels[l] += n
		sc.Last = max(sc.Last, last)
	}
	kept := &lineHeap{asc: q.Asc}
	stopped := false
	for i := range cands {
		c := &cands[i]
		wantLines := c.fail == -1 && (kept.Len() < limit || !kept.beyond(edge(c.meta, q.Asc)))
		inside := c.meta.MinT >= p.from && c.meta.MaxT <= p.to
		oneBar := res.Histogram == nil || (c.meta.MaxT-c.meta.MinT) < res.Histogram.Step
		byIndex := p.m == nil && inside && oneBar
		if byIndex {
			// The index's counts are the chunk's lines.
			var passing, errs int64
			for l, n := range c.meta.Levels {
				if levelOK(Level(l)) {
					passing += int64(n)
					if Level(l) == LevelError {
						errs += int64(n)
					}
				}
			}
			mid := c.meta.MinT + (c.meta.MaxT-c.meta.MinT)/2
			if c.fail == -1 {
				res.Total += passing
				for l, n := range c.meta.Levels {
					if levelOK(Level(l)) {
						res.Histogram.add(mid, Level(l), int64(n))
						if n > 0 {
							countStream(c, Level(l), int64(n), c.meta.MaxT)
						}
					}
					countFacet(levelField, Level(l).String(), int64(n), 0)
				}
			}
			for f := range Fields {
				if c.fail == -1 || c.fail == f {
					countFacet(f, c.labels.Field(Fields[f]), passing, errs)
				}
			}
			if !wantLines {
				continue
			}
		}
		if stopped {
			continue
		}
		if ctx.Err() != nil || res.Scanned > maxScan {
			res.Truncated, stopped = true, true
			continue
		}
		raw, err := c.read()
		if err != nil {
			continue
		}
		res.Scanned += int64(len(raw))
		n := 0
		decode(raw, func(e Entry) bool {
			if n++; n%lookUp == 0 && ctx.Err() != nil {
				res.Truncated, stopped = true, true
				return false
			}
			if e.Time < p.from || e.Time > p.to || !p.m.match(e.Text) {
				return true
			}
			ok := levelOK(e.Level)
			if !byIndex {
				var errs int64
				if e.Level == LevelError {
					errs = 1
				}
				if c.fail == -1 {
					countFacet(levelField, e.Level.String(), 1, 0)
				}
				if ok {
					for f := range Fields {
						if c.fail == -1 || c.fail == f {
							countFacet(f, c.labels.Field(Fields[f]), 1, errs)
						}
					}
					if c.fail == -1 {
						res.Total++
						res.Histogram.add(e.Time, e.Level, 1)
						countStream(c, e.Level, 1, e.Time)
					}
				}
			}
			if ok && c.fail == -1 {
				line := placed{Line{Stream: c.meta.Stream, Time: e.Time, Level: e.Level, Stderr: e.Stderr, Text: cut(e.Text, maxShownLine)}, c.n, n}
				switch {
				case kept.Len() < limit:
					heap.Push(kept, line)
				case kept.before(line, kept.lines[0]):
					kept.lines[0] = line
					heap.Fix(kept, 0)
				}
			}
			return true
		})
	}
	sort.Slice(kept.lines, func(i, j int) bool { return kept.before(kept.lines[i], kept.lines[j]) })
	res.Lines = make([]Line, len(kept.lines))
	for i, l := range kept.lines {
		res.Lines[i] = l.Line
	}
	s.labelLines(res)
	if facets != nil {
		res.Facets = map[string][]FacetValue{}
		for i, name := range facetFields {
			var vals []FacetValue
			for v, fc := range facets[i] {
				if (v == "" && name != "level") || fc.count == 0 {
					continue
				}
				vals = append(vals, FacetValue{Value: v, Count: fc.count, Errors: fc.errors})
			}
			if len(vals) == 0 {
				continue
			}
			sort.Slice(vals, func(a, b int) bool {
				if vals[a].Count != vals[b].Count {
					return vals[a].Count > vals[b].Count
				}
				return vals[a].Value < vals[b].Value
			})
			// The values filtered on stay, whatever their counts.
			if len(vals) > maxFacetValues {
				top := vals[:maxFacetValues:maxFacetValues]
				if i < len(Fields) {
					for _, v := range vals[maxFacetValues:] {
						if p.filters[i][v.Value] {
							top = append(top, v)
						}
					}
				}
				vals = top
			}
			res.Facets[name] = vals
		}
	}
	for _, sc := range perStream {
		res.PerStream = append(res.PerStream, *sc)
	}
	sort.Slice(res.PerStream, func(i, j int) bool {
		if res.PerStream[i].Count != res.PerStream[j].Count {
			return res.PerStream[i].Count > res.PerStream[j].Count
		}
		return res.PerStream[i].Stream < res.PerStream[j].Stream
	})
	if len(res.PerStream) > maxStreamCounts {
		res.PerStream = res.PerStream[:maxStreamCounts]
	}
	res.Took = time.Since(began).Milliseconds()
	return res, nil
}

// maxStreamCounts is how many streams' counts a search answers with.
const maxStreamCounts = 2000

// edge is the time of a chunk nearest the start of an order.
func edge(c chunkMeta, asc bool) int64 {
	if asc {
		return c.MinT
	}
	return c.MaxT
}

func (s *Store) labelLines(res *Result) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, l := range res.Lines {
		if _, ok := res.Streams[l.Stream]; ok {
			continue
		}
		if int(l.Stream) <= len(s.streams) && s.streams[l.Stream-1] != nil {
			res.Streams[l.Stream] = s.streams[l.Stream-1].Labels
		}
	}
}

// ContextQuery asks for the lines around one: of its stream, before and
// after its time.
type ContextQuery struct {
	Everything bool    `json:"everything,omitempty"`
	Scope      []Scope `json:"scope,omitempty"`
	Stream     uint32  `json:"stream"`
	Time       Nanos   `json:"time"`
	Before     int     `json:"before,omitempty"`
	After      int     `json:"after,omitempty"`
}

// ContextResult is the lines around one, in the order they were written.
type ContextResult struct {
	Labels Labels `json:"labels"`
	Lines  []Line `json:"lines"`
}

// ErrNoStream is a stream the store does not have, or one the asker may
// not see.
var ErrNoStream = errors.New("no such stream")

// Context finds the lines of a stream around a time: those written at it,
// up to Before before and After after, within an hour either way.
func (s *Store) Context(q ContextQuery) (*ContextResult, error) {
	before, after := clamp(q.Before, 50), clamp(q.After, 50)
	s.mu.RLock()
	if q.Stream == 0 || int(q.Stream) > len(s.streams) || s.streams[q.Stream-1] == nil {
		s.mu.RUnlock()
		return nil, ErrNoStream
	}
	labels := s.streams[q.Stream-1].Labels
	s.mu.RUnlock()
	if !(Query{Everything: q.Everything, Scope: q.Scope}).sees(labels) {
		return nil, ErrNoStream
	}
	window, at := int64(time.Hour), int64(q.Time)
	p := &plan{from: at - window, to: at + window, filters: make([]map[string]bool, len(Fields))}
	cands := slices.DeleteFunc(s.candidates(Query{Everything: true}, p, false), func(c candidate) bool { return c.meta.Stream != q.Stream })
	// The chunks nearest the time first, each line with its place in what
	// was written, which orders those of the same moment. Only the lines
	// to answer with are held: a pod may write gigabytes an hour.
	sorted := func(l []placed) { slices.SortFunc(l, inOrder) }
	order := make([]int, len(cands))
	for i := range order {
		order[i] = i
	}
	away := func(c chunkMeta) int64 { return max(c.MinT-at, at-c.MaxT, 0) }
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(away(cands[a].meta), away(cands[b].meta)) })
	var earlier, same, later []placed
	for _, i := range order {
		c := &cands[i]
		if c.meta.MaxT < at && len(earlier) == before && c.meta.MaxT < earlier[0].Time ||
			c.meta.MinT > at && len(later) == after && c.meta.MinT > later[after-1].Time {
			continue
		}
		raw, err := c.read()
		if err != nil {
			continue
		}
		n := 0
		decode(raw, func(e Entry) bool {
			n++
			if e.Time < p.from || e.Time > p.to {
				return true
			}
			l := placed{Line{Stream: q.Stream, Time: e.Time, Level: e.Level, Stderr: e.Stderr, Text: cut(e.Text, maxShownLine)}, i, n}
			switch {
			case e.Time < at:
				earlier = append(earlier, l)
			case e.Time > at:
				later = append(later, l)
			case len(same) < maxLimit:
				same = append(same, l)
			}
			return true
		})
		sorted(earlier)
		sorted(later)
		earlier = slices.Clone(earlier[max(0, len(earlier)-before):])
		later = slices.Clone(later[:min(len(later), after)])
	}
	sorted(same)
	out := make([]Line, 0, len(earlier)+len(same)+len(later))
	for _, part := range [][]placed{earlier, same, later} {
		for _, l := range part {
			out = append(out, l.Line)
		}
	}
	return &ContextResult{Labels: labels, Lines: out}, nil
}

func clamp(n, def int) int {
	if n <= 0 {
		return def
	}
	return min(n, 500)
}

// Pattern is lines that differ only in their numbers, IDs, addresses and
// quoted values: how many, of what levels, when, an example and the pods
// (or hosts) that wrote most of them.
type Pattern struct {
	Template string           `json:"template"`
	Count    int64            `json:"count"`
	Levels   [numLevels]int64 `json:"levels"`
	First    int64            `json:"first,string"`
	Last     int64            `json:"last,string"`
	Sample   Line             `json:"sample"`
	Sources  []FacetValue     `json:"sources"`
	where    map[string]int64
}

// PatternResult is the patterns of the lines a search finds, most common
// first.
type PatternResult struct {
	Patterns  []*Pattern        `json:"patterns"`
	Streams   map[uint32]Labels `json:"streams"`
	Lines     int64             `json:"lines"`
	Truncated bool              `json:"truncated,omitempty"`
	Took      int64             `json:"tookMs"`
}

const (
	maxPatternLines = 200_000
	maxPatterns     = 200
	maxTemplates    = 20_000
)

// Patterns groups the lines a search finds, newest first, up to 200,000
// of them.
func (s *Store) Patterns(ctx context.Context, q Query) (*PatternResult, error) {
	began := time.Now()
	p, err := s.plan(q)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()
	cands := s.candidates(q, p, false)
	sort.Slice(cands, func(i, j int) bool { return cands[i].meta.MaxT > cands[j].meta.MaxT })
	res := &PatternResult{Streams: map[uint32]Labels{}}
	byTemplate := map[string]*Pattern{}
	var scanned int64
	for i := range cands {
		c := &cands[i]
		if res.Lines >= maxPatternLines || ctx.Err() != nil || scanned > maxScan {
			res.Truncated = true
			break
		}
		raw, err := c.read()
		if err != nil {
			continue
		}
		scanned += int64(len(raw))
		where := c.labels.Pod
		if where == "" {
			where = c.labels.Host
		}
		n := 0
		decode(raw, func(e Entry) bool {
			if n++; n%lookUp == 0 && ctx.Err() != nil {
				res.Truncated = true
				return false
			}
			if e.Time < p.from || e.Time > p.to || (p.levels != nil && !p.levels[e.Level]) || !p.m.match(e.Text) {
				return true
			}
			res.Lines++
			t := template(e.Text)
			pt := byTemplate[t]
			if pt == nil {
				if len(byTemplate) >= maxTemplates {
					t = "…"
					pt = byTemplate[t]
				}
				if pt == nil {
					pt = &Pattern{Template: t, First: e.Time, Last: e.Time, where: map[string]int64{},
						Sample: Line{Stream: c.meta.Stream, Time: e.Time, Level: e.Level, Stderr: e.Stderr, Text: cut(e.Text, maxShownLine)}}
					byTemplate[t] = pt
				}
			}
			pt.Count++
			pt.Levels[e.Level]++
			pt.First = min(pt.First, e.Time)
			if e.Time > pt.Last {
				pt.Last = e.Time
				pt.Sample = Line{Stream: c.meta.Stream, Time: e.Time, Level: e.Level, Stderr: e.Stderr, Text: cut(e.Text, maxShownLine)}
			}
			if where != "" {
				pt.where[where]++
			}
			return res.Lines < maxPatternLines
		})
	}
	for _, pt := range byTemplate {
		res.Patterns = append(res.Patterns, pt)
	}
	sort.Slice(res.Patterns, func(i, j int) bool {
		if res.Patterns[i].Count != res.Patterns[j].Count {
			return res.Patterns[i].Count > res.Patterns[j].Count
		}
		return res.Patterns[i].Template < res.Patterns[j].Template
	})
	if len(res.Patterns) > maxPatterns {
		res.Patterns = res.Patterns[:maxPatterns]
	}
	for _, pt := range res.Patterns {
		for w, n := range pt.where {
			pt.Sources = append(pt.Sources, FacetValue{Value: w, Count: n})
		}
		sort.Slice(pt.Sources, func(i, j int) bool {
			if pt.Sources[i].Count != pt.Sources[j].Count {
				return pt.Sources[i].Count > pt.Sources[j].Count
			}
			return pt.Sources[i].Value < pt.Sources[j].Value
		})
		if len(pt.Sources) > 5 {
			pt.Sources = pt.Sources[:5]
		}
		s.mu.RLock()
		if id := pt.Sample.Stream; int(id) <= len(s.streams) && s.streams[id-1] != nil {
			res.Streams[id] = s.streams[id-1].Labels
		}
		s.mu.RUnlock()
	}
	if res.Patterns == nil {
		res.Patterns = []*Pattern{}
	}
	res.Took = time.Since(began).Milliseconds()
	return res, nil
}

// variable finds what changes between lines of the same kind: dates, UUIDs,
// addresses, hexadecimal IDs, numbers, quoted values. It finds two things
// besides that stay as they are, so that nothing else is taken for a part of
// them: an apostrophe within a word, which opens no quote, and a word that
// could be an ID but has no digit.
var variable = regexp.MustCompile(`\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? +)?(?:\d{1,2}[ /-]` + month + `[ /-]\d{2,4}|` + month + ` +\d{1,2})\b` +
	`|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}` +
	`|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b` +
	`|\b0x[0-9a-fA-F]+\b` +
	`|\b[0-9a-fA-F]*[0-9][0-9a-fA-F]*[a-fA-F][0-9a-fA-F]*\b` +
	`|\b[a-fA-F][0-9a-fA-F]{7,}\b` +
	`|\d+(?:[.,]\d+)*` +
	`|(?:\pL\pL|\bI)'\pL` +
	`|"[^"]*"|'[^']*'`)

// month is a month's name as dates in logs have it.
const month = `(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)`

// template is a line with what changes between lines like it taken out;
// of a JSON line, its message.
func template(text string) string {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "{") {
		if f := fieldsOf(t); f != nil {
			for _, k := range []string{"msg", "message", "MESSAGE", "log", "error"} {
				if v, ok := f[k].(string); ok && v != "" {
					t = v
					break
				}
			}
		}
	}
	if i := strings.IndexByte(t, '\n'); i >= 0 {
		// The first line of a stack trace says what it is.
		t = t[:i]
	}
	if cut := start(t, 400); cut != t {
		t = cut
		// Nor is half a quoted value left at the end.
		if strings.Count(t, `"`)%2 == 1 {
			t = t[:strings.LastIndexByte(t, '"')] + `""`
		}
	}
	t = variable.ReplaceAllStringFunc(t, func(m string) string {
		switch {
		case m[0] == '"' || m[0] == '\'':
			return `"…"`
		case !strings.ContainsAny(m, "0123456789"):
			return m
		}
		return "#"
	})
	return start(t, 200)
}

// start is the first n bytes of a text at most, without half a character
// at its end.
func start(t string, n int) string {
	if len(t) <= n {
		return t
	}
	for n > 0 && !utf8.RuneStart(t[n]) {
		n--
	}
	return t[:n]
}
