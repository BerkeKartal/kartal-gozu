// Package logstore keeps log lines on disk and finds them again: the lines
// of every pod, and of servers outside the clusters, as kartal-logship (or
// anything speaking its push API) sends them.
//
// Lines belong to streams, each one source's container of a pod, or file of
// a host, by its labels. A stream's lines gather in memory until there are
// enough of them or they have waited long enough (FlushAfter), then go to
// disk as one compressed chunk, into the segment of the hour it is written
// in. Each chunk's place, time span, line count and lines of each level are
// in the segment's index, so that counts and time histograms need no
// decompressing, and a search reads only the chunks of the streams and the
// time it asks for. Segments older than the retention go, and the oldest
// first when the store grows past its size.
//
// A crash loses what was still in memory: at most FlushAfter of lines.
package logstore

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/disk"
)

// Labels say where a line comes from: the source (the cluster, or the
// name a group of servers was given) and, in a cluster, the namespace, the
// pod, its container, the workload that runs the pod and the node; on a
// server, the host and the file.
type Labels struct {
	Source    string `json:"source"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Container string `json:"container,omitempty"`
	Workload  string `json:"workload,omitempty"`
	Node      string `json:"node,omitempty"`
	Host      string `json:"host,omitempty"`
	File      string `json:"file,omitempty"`
}

func (l Labels) key() string {
	return strings.Join([]string{l.Source, l.Namespace, l.Pod, l.Container, l.Workload, l.Node, l.Host, l.File}, "\x00")
}

// Fields are the labels by name, as filters and counts name them.
var Fields = []string{"source", "namespace", "workload", "pod", "container", "node", "host", "file"}

// Field is a label by its name.
func (l Labels) Field(name string) string {
	switch name {
	case "source":
		return l.Source
	case "namespace":
		return l.Namespace
	case "pod":
		return l.Pod
	case "container":
		return l.Container
	case "workload":
		return l.Workload
	case "node":
		return l.Node
	case "host":
		return l.Host
	case "file":
		return l.File
	}
	return ""
}

// Entry is one line: when it was written (Unix nanoseconds), its level,
// whether it went to stderr, and its text.
type Entry struct {
	Time   int64
	Level  Level
	Stderr bool
	Text   string
}

// Options tune a store; the zero value of each has a default.
type Options struct {
	// Retention is how long lines are kept: 7 days.
	Retention time.Duration
	// MaxBytes is the most the segments may take on disk; 0 is no limit.
	MaxBytes int64
	// FlushAfter is the longest a line waits in memory: 10 seconds.
	FlushAfter time.Duration
	// ChunkBytes is how much of a stream gathers before it is written:
	// 512 KiB.
	ChunkBytes int
	Now        func() time.Time
}

// Store keeps the lines of a directory.
type Store struct {
	dir string
	opt Options

	mu      sync.RWMutex
	streams []*Stream // by ID-1
	byKey   map[string]*Stream
	sw      io.WriteCloser // streams.jsonl, appended to
	swTorn  bool           // it ends with half a line
	swNew   bool           // it has lines not synced yet
	// stuck says the last chunk could not be written, as on a full disk.
	stuck   bool
	segs    []*segment
	head    map[uint32]*chunkBuf
	closed  bool
	sources map[string]*SourceStats
	// took is what was kept and dropped of the batches taken lately, by
	// source and name; tookOrder is their names, oldest first.
	took      map[string][2]int
	tookOrder []string
	// retired are the data files of hours compacted since, which searches
	// that began before may still read: they close a while later.
	retired []retiredFile
}

// retiredFile is a data file a compaction replaced, and the files that
// could not be removed while it was open (Windows removes no open file).
type retiredFile struct {
	f     *os.File
	at    time.Time
	paths []string
}

// retireAfter is how long a replaced data file stays open: longer than a
// search runs.
const retireAfter = searchTimeout + 35*time.Second

// Stream is one source of lines: its ID and labels.
type Stream struct {
	ID     uint32 `json:"id"`
	Labels Labels `json:"labels"`
}

// SourceStats say how much a source sends.
type SourceStats struct {
	LastPush time.Time `json:"lastPush"`
	// Lines and Bytes are counted since the store started.
	Lines   int64 `json:"lines"`
	Bytes   int64 `json:"bytes"`
	Dropped int64 `json:"dropped"`
	// PerMinute is the lines of the last full minute.
	PerMinute int64 `json:"perMinute"`
	minute    int64
	thisMin   int64
}

type segment struct {
	hour string // 2006010215, in UTC
	// name is its files' name: the hour, and ".c" once compacted.
	name  string
	data  *os.File
	write bool // the hour being written
	// size is where the next chunk goes: the end of the data the index
	// knows of.
	size   int64
	chunks []chunkMeta
	minT   int64
	maxT   int64
	idx    *os.File
}

// chunkMeta is where a chunk is and what is in it.
type chunkMeta struct {
	Stream uint32
	Lines  uint32
	MinT   int64
	MaxT   int64
	Off    int64
	Len    uint32
	Raw    uint32
	CRC    uint32
	Levels [numLevels]uint32
}

const metaSize = 4 + 4 + 8 + 8 + 8 + 4 + 4 + 4 + 4*int(numLevels)

func (c *chunkMeta) marshal(b []byte) {
	le := binary.LittleEndian
	le.PutUint32(b[0:], c.Stream)
	le.PutUint32(b[4:], c.Lines)
	le.PutUint64(b[8:], uint64(c.MinT))
	le.PutUint64(b[16:], uint64(c.MaxT))
	le.PutUint64(b[24:], uint64(c.Off))
	le.PutUint32(b[32:], c.Len)
	le.PutUint32(b[36:], c.Raw)
	le.PutUint32(b[40:], c.CRC)
	for i, n := range c.Levels {
		le.PutUint32(b[44+4*i:], n)
	}
}

func (c *chunkMeta) unmarshal(b []byte) {
	le := binary.LittleEndian
	c.Stream = le.Uint32(b[0:])
	c.Lines = le.Uint32(b[4:])
	c.MinT = int64(le.Uint64(b[8:]))
	c.MaxT = int64(le.Uint64(b[16:]))
	c.Off = int64(le.Uint64(b[24:]))
	c.Len = le.Uint32(b[32:])
	c.Raw = le.Uint32(b[36:])
	c.CRC = le.Uint32(b[40:])
	for i := range c.Levels {
		c.Levels[i] = le.Uint32(b[44+4*i:])
	}
}

// chunkBuf is a stream's lines not written yet.
type chunkBuf struct {
	meta  chunkMeta
	raw   []byte
	prev  int64
	since time.Time
}

func (c *chunkBuf) add(e Entry) {
	if c.meta.Lines == 0 || e.Time < c.meta.MinT {
		c.meta.MinT = e.Time
	}
	if c.meta.Lines == 0 || e.Time > c.meta.MaxT {
		c.meta.MaxT = e.Time
	}
	c.meta.Lines++
	c.meta.Levels[e.Level]++
	c.raw = appendEntry(c.raw, c.prev, e)
	c.prev = e.Time
}

// appendEntry encodes a line: its time as the difference to the one before
// (zigzag), level and stderr in a byte, the text's length and the text.
func appendEntry(b []byte, prev int64, e Entry) []byte {
	b = binary.AppendVarint(b, e.Time-prev)
	flags := byte(e.Level)
	if e.Stderr {
		flags |= 0x10
	}
	b = append(b, flags)
	b = binary.AppendUvarint(b, uint64(len(e.Text)))
	return append(b, e.Text...)
}

// decode calls fn with each line of a chunk's raw bytes, until it returns
// false.
func decode(raw []byte, fn func(Entry) bool) error {
	var prev int64
	for len(raw) > 0 {
		d, n := binary.Varint(raw)
		if n <= 0 || len(raw) < n+1 {
			return errors.New("logstore: a damaged chunk")
		}
		raw = raw[n:]
		flags := raw[0]
		raw = raw[1:]
		l, n := binary.Uvarint(raw)
		if n <= 0 || uint64(len(raw)-n) < l {
			return errors.New("logstore: a damaged chunk")
		}
		raw = raw[n:]
		prev += d
		e := Entry{Time: prev, Level: Level(flags & 0x0f), Stderr: flags&0x10 != 0, Text: string(raw[:l])}
		if e.Level >= numLevels {
			e.Level = LevelUnknown
		}
		raw = raw[l:]
		if !fn(e) {
			return nil
		}
	}
	return nil
}

// Open opens the store in a directory, making it if it is not there.
func Open(dir string, opt Options) (*Store, error) {
	if opt.Retention <= 0 {
		opt.Retention = 7 * 24 * time.Hour
	}
	if opt.FlushAfter <= 0 {
		opt.FlushAfter = 10 * time.Second
	}
	if opt.ChunkBytes <= 0 {
		opt.ChunkBytes = 512 << 10
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if err := os.MkdirAll(filepath.Join(dir, "segments"), 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, opt: opt, byKey: map[string]*Stream{}, head: map[uint32]*chunkBuf{}, sources: map[string]*SourceStats{}, took: map[string][2]int{}}
	if err := s.loadSegments(); err != nil {
		s.closeFiles()
		return nil, err
	}
	if err := s.loadStreams(); err != nil {
		s.closeFiles()
		return nil, err
	}
	return s, nil
}

// loadSegments reads the segments' indexes; a chunk whose data did not
// all reach the disk is left out. An hour compacted (Compact) is read from
// its compacted files, and what a crash left of the rest goes.
func (s *Store) loadSegments() error {
	dir := filepath.Join(s.dir, "segments")
	tmps, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	for _, t := range tmps {
		os.Remove(t)
	}
	names, err := filepath.Glob(filepath.Join(dir, "*.idx"))
	if err != nil {
		return err
	}
	compacted := map[string]bool{}
	for _, n := range names {
		if hour, ok := strings.CutSuffix(filepath.Base(n), ".c.idx"); ok {
			compacted[hour] = true
		}
	}
	keep := map[string]bool{}
	var bases []string
	for _, n := range names {
		base := strings.TrimSuffix(filepath.Base(n), ".idx")
		if compacted[base] {
			// The hour before it was compacted, which a crash left.
			os.Remove(filepath.Join(dir, base+".seg"))
			os.Remove(n)
			continue
		}
		keep[base] = true
		bases = append(bases, base)
	}
	// Data whose index is gone: a compaction's, cut short.
	datas, _ := filepath.Glob(filepath.Join(dir, "*.seg"))
	for _, d := range datas {
		if !keep[strings.TrimSuffix(filepath.Base(d), ".seg")] {
			os.Remove(d)
		}
	}
	sort.Strings(bases)
	for _, name := range bases {
		idxPath := filepath.Join(dir, name+".idx")
		hour, _, _ := strings.Cut(name, ".")
		data, err := os.Open(filepath.Join(dir, name+".seg"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				os.Remove(idxPath)
				continue
			}
			return err
		}
		fi, err := data.Stat()
		if err != nil {
			data.Close()
			return err
		}
		b, err := os.ReadFile(idxPath)
		if err != nil {
			data.Close()
			return err
		}
		seg := &segment{hour: hour, name: name, data: data}
		whole := 0
		for len(b) >= metaSize {
			var c chunkMeta
			c.unmarshal(b)
			b = b[metaSize:]
			if c.Off+int64(c.Len) > fi.Size() {
				break
			}
			if c.Stream == 0 || c.Len == 0 || c.Lines == 0 || c.MinT <= 0 || c.MaxT < c.MinT {
				// A power cut can leave zeros where the last entries were
				// (ext4 does). An entry has its place in the file, so where
				// others follow, this one stays, empty.
				c = chunkMeta{}
			}
			seg.addMeta(c)
			if c.Stream != 0 {
				seg.size = max(seg.size, c.Off+int64(c.Len))
				whole = len(seg.chunks)
			}
		}
		seg.chunks = seg.chunks[:whole]
		if len(seg.chunks) == 0 {
			// Nothing of it can be read, and nothing else would remove it.
			data.Close()
			os.Remove(filepath.Join(dir, name+".seg"))
			os.Remove(idxPath)
			continue
		}
		s.segs = append(s.segs, seg)
	}
	return nil
}

// disk is what the segment takes on disk.
func (g *segment) disk() int64 { return g.size + int64(len(g.chunks)*metaSize) }

// done ends the writing of a segment, its hour being over.
func (g *segment) done() {
	g.write = false
	g.idx.Close()
	g.idx = nil
}

func (g *segment) addMeta(c chunkMeta) {
	g.chunks = append(g.chunks, c)
	if c.Stream == 0 {
		return
	}
	if g.maxT == 0 || c.MinT < g.minT {
		g.minT = c.MinT
	}
	if g.maxT == 0 || c.MaxT > g.maxT {
		g.maxT = c.MaxT
	}
}

// loadStreams reads the streams and writes again those the segments still
// have, dropping the rest: pods come and go.
func (s *Store) loadStreams() error {
	path := filepath.Join(s.dir, "streams.jsonl")
	used := map[uint32]bool{}
	var maxID uint32
	for _, g := range s.segs {
		for _, c := range g.chunks {
			used[c.Stream] = true
			// A chunk of a stream whose line a crash lost: a new stream
			// must not take its ID, and its lines.
			maxID = max(maxID, c.Stream)
		}
	}
	var keep []*Stream
	was, err := os.ReadFile(path)
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return err
	}
	for _, line := range bytes.Split(was, []byte("\n")) {
		var st Stream
		if json.Unmarshal(line, &st) != nil || st.ID == 0 {
			continue
		}
		maxID = max(maxID, st.ID)
		if used[st.ID] {
			keep = append(keep, &st)
		}
	}
	// IDs stay what the chunks say; the gaps of streams gone stay empty.
	s.streams = make([]*Stream, maxID)
	var buf bytes.Buffer
	for _, st := range keep {
		s.streams[st.ID-1] = st
		s.byKey[st.Labels.key()] = st
		b, _ := json.Marshal(st)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if fresh || !bytes.Equal(was, buf.Bytes()) {
		if err := disk.Replace(path, buf.Bytes(), 0o644); err != nil {
			if fresh {
				return err
			}
			// A full disk has no room for it: the file goes on as it is,
			// as only a store that opens can let old hours go. It may end
			// with half a line.
			s.swTorn = true
		}
	}
	sw, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	s.sw = sw
	return nil
}

// Push is lines of one stream, as a source sent them.
type Push struct {
	Labels  Labels
	Entries []Entry
}

// Append keeps lines: all of them, or none when it fails, so that a source
// that sends them again does not have them kept twice. Lines older than the
// retention are dropped, and counted as such.
func (s *Store) Append(source string, pushes []Push) (accepted, dropped int, err error) {
	return s.AppendBatch(source, "", pushes)
}

// batchesKept is how many batches' names are remembered: those of the
// minutes in which one may be sent again, of hundreds of sources.
const batchesKept = 10_000

// AppendBatch is Append of a batch with a name: one its source sends
// again, not having heard that it was taken, is not kept again.
func (s *Store) AppendBatch(source, batch string, pushes []Push) (accepted, dropped int, err error) {
	now := s.opt.Now()
	oldest := now.Add(-s.opt.Retention).UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, 0, errors.New("logstore: closed")
	}
	if batch != "" {
		name := source + "\x00" + batch
		if was, ok := s.took[name]; ok {
			return was[0], was[1], nil
		}
		defer func() {
			if err != nil {
				return
			}
			s.took[name] = [2]int{accepted, dropped}
			s.tookOrder = append(s.tookOrder, name)
			if len(s.tookOrder) > batchesKept {
				delete(s.took, s.tookOrder[0])
				s.tookOrder = s.tookOrder[1:]
			}
		}()
	}
	// While the disk takes nothing, lines wait where they are: kept here,
	// they would fill the memory.
	if s.stuck {
		if err := s.tryFlush(now); err != nil {
			return 0, 0, err
		}
	}
	streams := make([]*Stream, len(pushes))
	for i, p := range pushes {
		p.Labels.Source = source
		if streams[i], err = s.stream(p.Labels); err != nil {
			return 0, 0, err
		}
	}
	var bytesIn int64
	for i, p := range pushes {
		st := streams[i]
		buf := s.head[st.ID]
		for _, e := range p.Entries {
			if e.Time < oldest {
				dropped++
				continue
			}
			if buf == nil {
				buf = &chunkBuf{meta: chunkMeta{Stream: st.ID}, since: now}
				s.head[st.ID] = buf
			}
			buf.add(e)
			accepted++
			bytesIn += int64(len(e.Text))
			// One that cannot be written waits in memory; Flush tries it
			// again, and says so.
			if len(buf.raw) >= s.opt.ChunkBytes && !s.stuck && s.flushLocked(buf, now) == nil {
				delete(s.head, st.ID)
				buf = nil
			}
		}
	}
	src := s.sources[source]
	if src == nil {
		src = &SourceStats{}
		s.sources[source] = src
	}
	src.LastPush = now
	src.Lines += int64(accepted)
	src.Bytes += bytesIn
	src.Dropped += int64(dropped)
	if m := now.Unix() / 60; m != src.minute {
		if m == src.minute+1 {
			src.PerMinute = src.thisMin
		} else {
			src.PerMinute = 0
		}
		src.minute, src.thisMin = m, 0
	}
	src.thisMin += int64(accepted)
	return accepted, dropped, nil
}

// stream finds a stream by its labels, adding it when it is new.
func (s *Store) stream(l Labels) (*Stream, error) {
	k := l.key()
	if st := s.byKey[k]; st != nil {
		return st, nil
	}
	st := &Stream{ID: uint32(len(s.streams) + 1), Labels: l}
	b, _ := json.Marshal(st)
	b = append(b, '\n')
	if s.swTorn {
		// The half a line a full disk took must not take this one along.
		b = append([]byte{'\n'}, b...)
	}
	if n, err := s.sw.Write(b); err != nil {
		s.swTorn = s.swTorn || n > 0
		return nil, fmt.Errorf("logstore: writing a stream: %w", err)
	}
	s.swTorn, s.swNew = false, true
	s.streams = append(s.streams, st)
	s.byKey[k] = st
	return st, nil
}

// Flush writes the lines that have waited long enough, or all of them.
func (s *Store) Flush(all bool) error {
	now := s.opt.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	for id, buf := range s.head {
		if !all && now.Sub(buf.since) < s.opt.FlushAfter {
			continue
		}
		// Lines that could not be written wait for the next time, and so
		// do the others': the disk that did not take these takes none.
		if err := s.flushLocked(buf, now); err != nil {
			return err
		}
		delete(s.head, id)
	}
	return nil
}

// tryFlush writes one of the chunks in memory, to see whether the disk
// takes them again.
func (s *Store) tryFlush(now time.Time) error {
	for id, buf := range s.head {
		if err := s.flushLocked(buf, now); err != nil {
			return err
		}
		delete(s.head, id)
		return nil
	}
	s.stuck = false
	return nil
}

func (s *Store) flushLocked(buf *chunkBuf, now time.Time) error {
	err := s.writeChunk(buf, now)
	s.stuck = err != nil
	return err
}

// writeChunk writes a chunk at the end of the hour's segment, then its
// place in the segment's index.
func (s *Store) writeChunk(buf *chunkBuf, now time.Time) error {
	g, err := s.writing(now)
	if err != nil {
		return err
	}
	// The names reach the disk before the lines: a chunk of a stream that
	// a power cut took the name of could never be read again.
	if f, ok := s.sw.(interface{ Sync() error }); ok && s.swNew {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("logstore: writing the streams: %w", err)
		}
		s.swNew = false
	}
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestSpeed)
	w.Write(buf.raw)
	w.Close()
	c := buf.meta
	c.Off, c.Len, c.Raw, c.CRC = g.size, uint32(z.Len()), uint32(len(buf.raw)), crc32.ChecksumIEEE(z.Bytes())
	if _, err := g.data.WriteAt(z.Bytes(), c.Off); err != nil {
		return fmt.Errorf("logstore: writing a chunk: %w", err)
	}
	var m [metaSize]byte
	c.marshal(m[:])
	if n, err := g.idx.Write(m[:]); err != nil {
		// Half an entry would shift every one after it: it goes, and the
		// next goes where it was.
		if n > 0 {
			whole := int64(len(g.chunks) * metaSize)
			if g.idx.Truncate(whole) == nil {
				g.idx.Seek(whole, io.SeekStart)
			}
		}
		return fmt.Errorf("logstore: writing an index: %w", err)
	}
	g.size += int64(c.Len)
	g.addMeta(c)
	return nil
}

// writing is the segment of the hour now, opened for writing.
func (s *Store) writing(now time.Time) (*segment, error) {
	hour := now.UTC().Format("2006010215")
	if n := len(s.segs); n > 0 && s.segs[n-1].hour == hour && s.segs[n-1].write {
		return s.segs[n-1], nil
	}
	for _, g := range s.segs {
		if g.write {
			g.done()
		}
	}
	// An hour compacted already is written again when the clock was put
	// back: it goes on in its compacted files, since Open takes others of
	// the same hour for what was before the compaction.
	name := hour
	for _, g := range s.segs {
		if g.hour == hour {
			name = g.name
		}
	}
	base := filepath.Join(s.dir, "segments", name)
	data, err := os.OpenFile(base+".seg", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	idx, err := os.OpenFile(base+".idx", os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		data.Close()
		return nil, err
	}
	known := 0
	var old *segment
	for i, g := range s.segs {
		if g.hour == hour {
			old, known = g, len(g.chunks)
			s.segs = append(s.segs[:i:i], s.segs[i+1:]...)
			break
		}
	}
	// What a crash left half written goes: an index entry torn in two
	// would shift every one after it.
	if err := idx.Truncate(int64(known * metaSize)); err != nil {
		data.Close()
		idx.Close()
		return nil, err
	}
	// Entries go on at its end; only this writes it.
	if _, err := idx.Seek(0, io.SeekEnd); err != nil {
		data.Close()
		idx.Close()
		return nil, err
	}
	if old != nil {
		// The hour from before a restart: go on with it.
		if err := data.Truncate(old.size); err != nil {
			data.Close()
			idx.Close()
			return nil, err
		}
		// A search may read the old one still.
		s.retired = append(s.retired, retiredFile{f: old.data, at: s.opt.Now()})
		old.data, old.idx, old.write = data, idx, true
		s.segs = append(s.segs, old)
		return old, nil
	}
	if err := data.Truncate(0); err != nil {
		data.Close()
		idx.Close()
		return nil, err
	}
	g := &segment{hour: hour, name: hour, data: data, idx: idx, write: true}
	s.segs = append(s.segs, g)
	return g, nil
}

// Expire removes the segments older than the retention, then the oldest
// ones while the store is larger than it may be. It returns how many went.
func (s *Store) Expire() int {
	now := s.opt.Now()
	cutoff := now.Add(-s.opt.Retention).UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	total := int64(0)
	for _, g := range s.segs {
		total += g.disk()
		// When no more lines come, nothing begins another hour: this one is
		// over all the same.
		if g.write && g.hour < now.UTC().Format("2006010215") {
			g.done()
		}
	}
	for len(s.segs) > 0 {
		g := s.segs[0]
		if g.write || (g.maxT >= cutoff && (s.opt.MaxBytes <= 0 || total <= s.opt.MaxBytes)) {
			break
		}
		g.data.Close()
		os.Remove(filepath.Join(s.dir, "segments", g.name+".seg"))
		os.Remove(filepath.Join(s.dir, "segments", g.name+".idx"))
		total -= g.disk()
		s.segs = s.segs[1:]
		removed++
	}
	if removed > 0 {
		s.forgetStreams()
	}
	return removed
}

// forgetStreams lets go of the streams no line is left of: pods come and
// go, and a CronJob's every few minutes. Their lines in streams.jsonl go
// when the store is next opened.
func (s *Store) forgetStreams() {
	used := make([]bool, len(s.streams))
	for _, g := range s.segs {
		for _, c := range g.chunks {
			if c.Stream > 0 && int(c.Stream) <= len(used) {
				used[c.Stream-1] = true
			}
		}
	}
	for id := range s.head {
		used[id-1] = true
	}
	for i, st := range s.streams {
		if st != nil && !used[i] {
			delete(s.byKey, st.Labels.key())
			s.streams[i] = nil
		}
	}
}

// Close writes what is in memory and closes the files.
func (s *Store) Close() error {
	err := s.Flush(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.closeFiles()
	return err
}

func (s *Store) closeFiles() {
	for _, g := range s.segs {
		if g.data != nil {
			g.data.Close()
		}
		if g.idx != nil {
			g.idx.Close()
		}
	}
	if s.sw != nil {
		s.sw.Close()
	}
	s.closeRetired(true)
}

// Stats say what the store holds.
type Stats struct {
	Bytes    int64                   `json:"bytes"`
	Segments int                     `json:"segments"`
	Chunks   int                     `json:"chunks"`
	Lines    int64                   `json:"lines"`
	Streams  int                     `json:"streams"`
	Oldest   int64                   `json:"oldest,string,omitempty"`
	Newest   int64                   `json:"newest,string,omitempty"`
	Waiting  int                     `json:"waiting"`
	Sources  map[string]*SourceStats `json:"sources"`
	// SourceNames are all the sources the store has lines of, including
	// those that sent nothing since it started.
	SourceNames []string `json:"sourceNames"`
	Retention   int64    `json:"retentionSeconds"`
	MaxBytes    int64    `json:"maxBytes,omitempty"`
}

func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Stats{Segments: len(s.segs), Sources: map[string]*SourceStats{}, Retention: int64(s.opt.Retention / time.Second), MaxBytes: s.opt.MaxBytes}
	for _, g := range s.segs {
		st.Bytes += g.disk()
		st.Chunks += len(g.chunks)
		for _, c := range g.chunks {
			st.Lines += int64(c.Lines)
		}
		if st.Oldest == 0 || g.minT < st.Oldest {
			st.Oldest = g.minT
		}
		st.Newest = max(st.Newest, g.maxT)
	}
	names := map[string]bool{}
	for _, x := range s.streams {
		if x != nil {
			st.Streams++
			names[x.Labels.Source] = true
		}
	}
	for _, b := range s.head {
		st.Waiting += int(b.meta.Lines)
		st.Lines += int64(b.meta.Lines)
		st.Newest = max(st.Newest, b.meta.MaxT)
	}
	now := s.opt.Now().Unix() / 60
	for name, src := range s.sources {
		c := *src
		switch now - c.minute {
		case 0:
		case 1:
			c.PerMinute = c.thisMin
		default:
			c.PerMinute = 0
		}
		st.Sources[name] = &c
		names[name] = true
	}
	for n := range names {
		st.SourceNames = append(st.SourceNames, n)
	}
	sort.Strings(st.SourceNames)
	return st
}

// Compaction: a segment's chunks are each stream's lines of up to
// FlushAfter. Once its hour is two hours past, it is written again, each
// stream's lines in time order: in chunks of five minutes, on the clock's
// five minutes, where a stream writes enough for them to be worth it, so
// that the counts and histograms of hours and days come from the index;
// in one chunk of up to the hour otherwise, cheap to read whole.
const (
	compactWindow = 5 * time.Minute
	compactMin    = 32 << 10
	compactMax    = 1 << 20
)

// compactRaw is how much of a stream's hour is put in order at once: a pod
// that writes gigabytes an hour would not fit in memory whole.
var compactRaw = 64 << 20

// inParts splits a stream's chunks, in the order they were written, into
// parts of about compactRaw. A chunk's lines are of a few seconds, so the
// parts are in time order but for what overlaps at their edges.
func inParts(chunks []chunkMeta) [][]chunkMeta {
	var out [][]chunkMeta
	start, raw := 0, 0
	for i, c := range chunks {
		if i > start && raw+int(c.Raw) > compactRaw {
			out = append(out, chunks[start:i])
			start, raw = i, 0
		}
		raw += int(c.Raw)
	}
	return append(out, chunks[start:])
}

// Compact compacts the segments whose hour is two hours past and that have
// not been. It returns how many it did.
func (s *Store) Compact() (int, error) {
	cutoff := s.opt.Now().Add(-2 * time.Hour).UTC().Format("2006010215")
	s.mu.Lock()
	s.closeRetired(false)
	s.mu.Unlock()
	s.mu.RLock()
	var todo []*segment
	for _, g := range s.segs {
		if !g.write && g.name == g.hour && g.hour < cutoff {
			todo = append(todo, g)
		}
	}
	s.mu.RUnlock()
	done := 0
	var first error
	for _, g := range todo {
		if err := s.compact(g); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		done++
	}
	return done, first
}

func (s *Store) compact(g *segment) error {
	s.mu.RLock()
	chunks := append([]chunkMeta(nil), g.chunks...)
	f := g.data
	s.mu.RUnlock()
	ofStream := map[uint32][]chunkMeta{}
	var ids []uint32
	for _, c := range chunks {
		if c.Stream == 0 {
			continue
		}
		if ofStream[c.Stream] == nil {
			ids = append(ids, c.Stream)
		}
		ofStream[c.Stream] = append(ofStream[c.Stream], c)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	dir := filepath.Join(s.dir, "segments")
	base := filepath.Join(dir, g.hour+".c")
	data, err := os.Create(base + ".seg.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(base + ".seg.tmp")
	defer data.Close()
	var idx bytes.Buffer
	var metas []chunkMeta
	var off int64
	write := func(buf *chunkBuf) error {
		var z bytes.Buffer
		w, _ := flate.NewWriter(&z, flate.BestCompression)
		w.Write(buf.raw)
		w.Close()
		c := buf.meta
		c.Off, c.Len, c.Raw, c.CRC = off, uint32(z.Len()), uint32(len(buf.raw)), crc32.ChecksumIEEE(z.Bytes())
		if _, err := data.Write(z.Bytes()); err != nil {
			return err
		}
		off += int64(c.Len)
		var m [metaSize]byte
		c.marshal(m[:])
		idx.Write(m[:])
		metas = append(metas, c)
		return nil
	}
	order := func(id uint32, part []chunkMeta) error {
		var entries []Entry
		for _, c := range part {
			raw, err := readChunk(f, c)
			if errors.Is(err, errDamaged) {
				// A damaged chunk is left out, as a search leaves it out.
				continue
			}
			if err != nil {
				return fmt.Errorf("logstore: compacting %s: %w", g.hour, err)
			}
			decode(raw, func(e Entry) bool { entries = append(entries, e); return true })
		}
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time < entries[j].Time })
		buf := &chunkBuf{meta: chunkMeta{Stream: id}}
		window := int64(-1)
		for _, e := range entries {
			w := e.Time - e.Time%int64(compactWindow)
			if buf.meta.Lines > 0 && (len(buf.raw) >= compactMax || (w != window && len(buf.raw) >= compactMin)) {
				if err := write(buf); err != nil {
					return err
				}
				buf = &chunkBuf{meta: chunkMeta{Stream: id}}
			}
			if buf.meta.Lines == 0 {
				window = w
			}
			buf.add(e)
		}
		if buf.meta.Lines > 0 {
			return write(buf)
		}
		return nil
	}
	for _, id := range ids {
		for _, part := range inParts(ofStream[id]) {
			if err := order(id, part); err != nil {
				return err
			}
		}
	}
	if err := data.Sync(); err != nil {
		return err
	}
	if err := data.Close(); err != nil {
		return err
	}
	defer os.Remove(base + ".idx.tmp")
	if err := os.WriteFile(base+".idx.tmp", idx.Bytes(), 0o644); err != nil {
		return err
	}
	if f, err := os.Open(base + ".idx.tmp"); err == nil {
		f.Sync()
		f.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Retention may have taken it meanwhile, or the store closed.
	if s.closed || !slices.Contains(s.segs, g) || len(g.chunks) != len(chunks) || g.write {
		return nil
	}
	// The data first: the index being there says the files are whole.
	if err := os.Rename(base+".seg.tmp", base+".seg"); err != nil {
		return err
	}
	if err := os.Rename(base+".idx.tmp", base+".idx"); err != nil {
		return err
	}
	nd, err := os.Open(base + ".seg")
	if err != nil {
		return err
	}
	old := g.data
	g.name, g.data, g.chunks, g.size = g.hour+".c", nd, nil, off
	for _, c := range metas {
		g.addMeta(c)
	}
	// A search that took the hour's chunks before reads them from the old
	// file still: it is closed later.
	r := retiredFile{f: old, at: s.opt.Now()}
	for _, p := range []string{filepath.Join(dir, g.hour+".seg"), filepath.Join(dir, g.hour+".idx")} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			r.paths = append(r.paths, p)
		}
	}
	s.retired = append(s.retired, r)
	return nil
}

// closeRetired closes the replaced data files no search reads any more, or
// all of them; the lock is held.
func (s *Store) closeRetired(all bool) {
	now := s.opt.Now()
	kept := s.retired[:0]
	for _, r := range s.retired {
		if !all && now.Sub(r.at) < retireAfter {
			kept = append(kept, r)
			continue
		}
		r.f.Close()
		for _, p := range r.paths {
			os.Remove(p)
		}
	}
	clear(s.retired[len(kept):])
	s.retired = kept
}

// errDamaged is a chunk whose bytes are not what were written.
var errDamaged = errors.New("logstore: a damaged chunk")

// readChunk reads and decompresses a written chunk.
func readChunk(f *os.File, c chunkMeta) ([]byte, error) {
	z := make([]byte, c.Len)
	if _, err := f.ReadAt(z, c.Off); err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(z) != c.CRC {
		return nil, fmt.Errorf("%w: it does not match its checksum", errDamaged)
	}
	r := flate.NewReader(bytes.NewReader(z))
	defer r.Close()
	raw := make([]byte, 0, c.Raw)
	buf := bytes.NewBuffer(raw)
	if _, err := io.Copy(buf, io.LimitReader(r, int64(c.Raw)+1)); err != nil {
		return nil, err
	}
	if buf.Len() != int(c.Raw) {
		return nil, fmt.Errorf("%w: it is not as long as its index says", errDamaged)
	}
	return buf.Bytes(), nil
}
