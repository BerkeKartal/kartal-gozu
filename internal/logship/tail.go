package logship

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/disk"
)

const (
	// readChunk is how much of a file one round reads at most.
	readChunk = 256 << 10
	// maxMessage is how long a joined message grows before it is sent as
	// it is.
	maxMessage = 64 << 10
	// settle is how long a message waits for more of it, such as the rest
	// of a stack trace.
	settle = 2 * time.Second
)

// Source is a file to follow: where it is, the labels of its lines and
// its format.
type Source struct {
	Path   string
	Labels map[string]string
	Format int
}

// follow is a file being followed.
type follow struct {
	src  Source
	f    *os.File
	id   string
	off  int64  // how far it was read
	rest []byte // the end of what was read, not a whole line yet
	// partial and pending are of stdout and of stderr, whose lines a
	// container's log has as they came: one's do not end the other's.
	partial [2]*message
	pending [2]*message
	// lastData is when the file last gained something, last when each
	// stream had a line; sent is how far each stream's lines were sent
	// before a restart, when one was sent further than the other.
	lastData time.Time
	last     [2]time.Time
	sent     [2]int64
	seen     bool // its path was found in the last look
	// run counts the times the file had been read to its end and then
	// gained more. base is the time of the last line of a program's own
	// file, baseRun when that was read, and after how many have had the
	// same since (plain).
	run     int
	base    int64
	baseRun int
	after   int64
}

// message is a line, or the lines of one message, waiting to be sent,
// and where in its file it began.
type message struct {
	start int64
	rec   record
	lines int
}

// Position is how far a file was sent.
type Position struct {
	ID     string `json:"id,omitempty"`
	Offset int64  `json:"offset"`
	// Stdout and Stderr are how far the lines of each were sent, when not
	// as far as each other: something of one still waited for more of it.
	Stdout int64 `json:"stdout,omitempty"`
	Stderr int64 `json:"stderr,omitempty"`
}

// Tailer follows the files its sources say.
type Tailer struct {
	// Find lists the files to follow now.
	Find func() []Source
	// Start is what the first line of a message looks like; without it,
	// lines that start with a space, a tab, "Caused by:" or "... n more"
	// carry on the one before, as in a Java stack trace.
	Start *regexp.Regexp
	// FromEnd starts a file first seen when the tailer starts at its
	// end, rather than its beginning; files that appear later are read
	// from their beginning.
	FromEnd bool
	Loc     *time.Location
	Now     func() time.Time

	files     map[string]*follow
	positions map[string]Position
	started   bool
	buf       []byte
	round     int
}

// Batch is lines read and not yet sent, by the labels of their files,
// and how far each file may be marked as sent once they are.
type Batch struct {
	Streams map[string]*Stream
	Bytes   int
	Lines   int
	commit  map[string]Position
	// name is what it is sent as, however often.
	name string
}

// Stream is the lines of one file in a batch.
type Stream struct {
	Labels  map[string]string
	Entries []Entry
}

// Entry is a line to send.
type Entry struct {
	Time   int64
	Text   string
	Stderr bool
}

func (b *Batch) add(src Source, r record) {
	key := src.Path
	st := b.Streams[key]
	if st == nil {
		st = &Stream{Labels: src.Labels}
		b.Streams[key] = st
	}
	st.Entries = append(st.Entries, Entry{Time: r.time, Text: r.text, Stderr: r.stderr})
	b.Bytes += len(r.text) + 64
	b.Lines++
}

// Load sets how far each file was sent, as Positions said last time.
func (t *Tailer) Load(p map[string]Position) { t.positions = p }

// Positions are how far each file followed was sent.
func (t *Tailer) Positions() map[string]Position {
	out := make(map[string]Position, len(t.positions))
	for k, v := range t.positions {
		out[k] = v
	}
	return out
}

// Commit marks a batch's lines as sent.
func (t *Tailer) Commit(b *Batch) {
	for path, p := range b.commit {
		t.positions[path] = p
	}
}

// Read reads what the files gained, up to about max bytes of lines.
func (t *Tailer) Read(max int) *Batch {
	if t.files == nil {
		t.files = map[string]*follow{}
	}
	if t.positions == nil {
		t.positions = map[string]Position{}
	}
	now := t.Now()
	b := &Batch{Streams: map[string]*Stream{}, commit: map[string]Position{}}
	t.look(now)
	paths := make([]string, 0, len(t.files))
	for p := range t.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	// Each round starts at another file: a long one being caught up on
	// leaves the others their turn.
	if n := len(paths); n > 0 {
		t.round++
		k := t.round % n
		paths = append(paths[k:], paths[:k]...)
	}
	for _, p := range paths {
		fw := t.files[p]
		t.readFile(fw, b, max, now)
		if !fw.seen && !fw.waiting() && len(fw.rest) == 0 {
			// Gone, and all of it read: forget it.
			fw.f.Close()
			delete(t.files, p)
			delete(t.positions, p)
			continue
		}
		b.commit[p] = fw.position()
	}
	return b
}

// look finds the files to follow, opening the new ones.
func (t *Tailer) look(now time.Time) {
	for _, fw := range t.files {
		fw.seen = false
	}
	for _, src := range t.Find() {
		if fw := t.files[src.Path]; fw != nil {
			fw.seen = true
			fw.src.Labels = src.Labels
			continue
		}
		f, err := openShared(src.Path)
		if err != nil {
			continue
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			f.Close()
			continue
		}
		fw := &follow{src: src, f: f, id: fileID(fi), seen: true, lastData: now}
		switch p, ok := t.positions[src.Path]; {
		case ok && (p.ID == fw.id || p.ID == "") && p.Offset <= fi.Size():
			fw.off, fw.sent = p.Offset, [2]int64{p.Stdout, p.Stderr}
		case !ok && t.FromEnd && !t.started:
			fw.off = fi.Size()
		}
		t.files[src.Path] = fw
	}
	// A file that is there still was missed, as when a directory could not
	// be read: forgotten, all of it would be sent again.
	for path, fw := range t.files {
		if !fw.seen {
			_, err := os.Stat(path)
			fw.seen = !errors.Is(err, os.ErrNotExist)
		}
	}
	t.started = true
}

// position is how far the file may be marked as sent: up to the start of
// what is still waiting to be read whole or joined.
func (fw *follow) position() Position {
	var sent [2]int64
	for i := range sent {
		sent[i] = max(fw.off-int64(len(fw.rest)), fw.sent[i])
		for _, m := range []*message{fw.partial[i], fw.pending[i]} {
			if m != nil {
				sent[i] = min(sent[i], m.start)
			}
		}
	}
	p := Position{ID: fw.id, Offset: min(sent[0], sent[1])}
	if sent[0] != sent[1] {
		p.Stdout, p.Stderr = sent[0], sent[1]
	}
	return p
}

// waiting tells whether something read is still waiting for more of it.
func (fw *follow) waiting() bool {
	return fw.partial != [2]*message{} || fw.pending != [2]*message{}
}

// readFile reads what a file gained: first what is left of it when it was
// rotated or cut, then the new one from its start.
func (t *Tailer) readFile(fw *follow, b *Batch, max int, now time.Time) {
	if fi, err := os.Stat(fw.src.Path); err == nil {
		cur, _ := fw.f.Stat()
		switch {
		case cur != nil && !os.SameFile(cur, fi):
			// Rotated: read the old file to its end, a batch at a time as
			// any other (one of all of it may be more than kartal-logs
			// takes), then the new one.
			if !t.drain(fw, b, max, now) {
				return
			}
			if f, err := openShared(fw.src.Path); err == nil {
				fw.f.Close()
				// It may have been rotated once more since it was looked at.
				if now, err := f.Stat(); err == nil {
					fi = now
				}
				fw.f, fw.id, fw.off, fw.rest, fw.sent = f, fileID(fi), 0, nil, [2]int64{}
			}
		case fi.Size() < fw.off:
			// Cut short (copytruncate): from its start again.
			t.flushPending(fw, b)
			fw.off, fw.rest, fw.sent = 0, nil, [2]int64{}
		}
	}
	if !fw.seen {
		// Gone: what is left in it is all there will be.
		t.drain(fw, b, max, now)
		return
	}
	for b.Bytes < max {
		if t.readSome(fw, b, now) > 0 {
			continue
		}
		// A message that got nothing more for a while is whole, though the
		// other stream goes on. What has begun of a line may be its next.
		if len(fw.rest) > 0 && now.Sub(fw.lastData) < settle {
			return
		}
		for i := range fw.last {
			if now.Sub(fw.last[i]) >= settle {
				fw.flush(i, b)
			}
		}
		return
	}
}

// drain reads on an old file, as much as the batch takes; it tells
// whether the file was read to its end, and all of it handled.
func (t *Tailer) drain(fw *follow, b *Batch, max int, now time.Time) bool {
	for b.Bytes < max {
		if t.readSome(fw, b, now) > 0 {
			continue
		}
		if len(fw.rest) > 0 {
			t.line(fw, fw.rest, fw.off-int64(len(fw.rest)), b, now)
			fw.rest = nil
		}
		t.flushPending(fw, b)
		return true
	}
	return false
}

// readSome reads one chunk of a file and handles its whole lines.
func (t *Tailer) readSome(fw *follow, b *Batch, now time.Time) int {
	if t.buf == nil {
		t.buf = make([]byte, readChunk)
	}
	buf := t.buf
	n, err := fw.f.ReadAt(buf, fw.off)
	if n == 0 && err != nil && !errors.Is(err, io.EOF) {
		return 0
	}
	if n == 0 {
		fw.run++
		return 0
	}
	start := fw.off - int64(len(fw.rest))
	data := append(fw.rest, buf[:n]...)
	fw.off += int64(n)
	fw.lastData = now
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		t.line(fw, data[:i], start, b, now)
		start += int64(i + 1)
		data = data[i+1:]
	}
	if len(data) > maxMessage {
		// A line with no end in sight: send what there is of it.
		t.line(fw, data, start, b, now)
		data = nil
	}
	fw.rest = append([]byte(nil), data...)
	return n
}

// line handles one line of a file, which began at start.
func (t *Tailer) line(fw *follow, raw []byte, start int64, b *Batch, now time.Time) {
	raw = bytes.TrimRight(raw, "\r")
	var r record
	switch fw.src.Format {
	case formatCRI:
		var ok bool
		if r, ok = parseCRI(raw); !ok {
			r = record{time: now.UnixNano(), text: string(raw)}
		}
	case formatDocker:
		var ok bool
		if r, ok = parseDocker(raw); !ok {
			r = record{time: now.UnixNano(), text: string(raw)}
		}
	default:
		r = record{text: string(raw)}
		r.time = fw.plain(r.text, t.Loc, now)
	}
	of := 0
	if r.stderr {
		of = 1
	}
	if start < fw.sent[of] {
		return // before a restart
	}
	fw.last[of] = now
	// The pieces of a line the runtime split.
	if p := fw.partial[of]; p != nil {
		p.rec.text += r.text
		if r.partial && len(p.rec.text) < maxMessage {
			return
		}
		r, start = p.rec, p.start
		fw.partial[of] = nil
	} else if r.partial {
		fw.partial[of] = &message{start: start, rec: r}
		return
	}
	// The lines of one message, such as a stack trace.
	if m := fw.pending[of]; m != nil {
		if len(m.rec.text) < maxMessage && (joiner{start: t.Start}).carriesOn(r.text) {
			m.rec.text += "\n" + r.text
			m.lines++
			return
		}
		b.add(fw.src, m.rec)
	}
	fw.pending[of] = &message{start: start, rec: r, lines: 1}
}

// plain is the time of a line of a program's own file: the one it starts
// with; without one, that of the line before when both were there to be read
// at once, as when what a file held already is caught up on, and otherwise
// now: it was written since the last look. Lines of the same time, as of
// one second, get a nanosecond more each, which keeps their order.
func (fw *follow) plain(text string, loc *time.Location, now time.Time) int64 {
	ts, ok := plainTime(text, loc)
	if !ok {
		ts = now.UnixNano()
		if fw.base != 0 && fw.baseRun == fw.run {
			ts = fw.base
		}
	}
	if ts == fw.base {
		fw.after++
	} else {
		fw.base, fw.after = ts, 0
	}
	fw.baseRun = fw.run
	return ts + fw.after
}

func (t *Tailer) flushPending(fw *follow, b *Batch) {
	for i := range fw.pending {
		fw.flush(i, b)
	}
}

// flush sends what waits of one stream as it is.
func (fw *follow) flush(of int, b *Batch) {
	for _, m := range []*message{fw.pending[of], fw.partial[of]} {
		if m != nil {
			b.add(fw.src, m.rec)
		}
	}
	fw.pending[of], fw.partial[of] = nil, nil
}

// Close closes the files.
func (t *Tailer) Close() {
	for _, fw := range t.files {
		fw.f.Close()
	}
}

// LoadPositions reads the positions a file keeps; none is a first start.
func LoadPositions(path string) (map[string]Position, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Position{}, nil
	}
	if err != nil {
		return nil, err
	}
	p := map[string]Position{}
	if err := json.Unmarshal(b, &p); err != nil {
		// A broken file is a first start, not a reason not to send.
		return map[string]Position{}, nil
	}
	return p, nil
}

// SavePositions writes the positions, all at once.
func SavePositions(path string, p map[string]Position) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(p)
	return disk.Replace(path, b, 0o644)
}

// Globs follows the files that patterns match, labelled with the host and
// their path.
func Globs(patterns []string, host string) func() []Source {
	return func() []Source {
		var out []Source
		seen := map[string]bool{}
		for _, p := range patterns {
			names, _ := filepath.Glob(p)
			for _, n := range names {
				if seen[n] || strings.HasSuffix(n, ".gz") {
					continue
				}
				seen[n] = true
				out = append(out, Source{Path: n, Format: formatPlain, Labels: map[string]string{"host": host, "file": filepath.ToSlash(n)}})
			}
		}
		return out
	}
}
