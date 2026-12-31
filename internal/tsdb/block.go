package tsdb

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/BerkeKartal/kartal-gozu/internal/disk"
)

// A day of samples lives in a directory named after it (UTC):
//
//	series  one line per series that has samples that day:
//	        <id> TAB <type> TAB <labels as JSON>
//	chunks  records of a header and a chunk's encoded samples
//	open    today: the chunks not yet full, as records, as of the last flush
//	index   once the day is over: where each series' chunks are
//
// Days are independent: a query reads only the days it covers, and
// deleting a range removes or rewrites whole days. Pod names change with
// every rollout, so the series of a year would not fit in memory; a day's
// labels do, and its chunks are found through the index.

const (
	seriesFile = "series"
	chunksFile = "chunks"
	openFile   = "open"
	indexFile  = "index"
	dayLayout  = "2006-01-02"

	recordMagic  = 0x474b // "KG"
	recordHeader = 32

	indexMagic  = "KGI1"
	indexHeader = 12
	refSize     = 30
)

// record header, little endian:
//
//	0  magic   uint16
//	2  series  uint32
//	6  minT    int64
//	14 maxT    int64
//	22 count   uint16
//	24 length  uint32
//	28 crc32   uint32 (of the chunk bytes)
type chunkRef struct {
	off        int64 // of the chunk bytes
	length     uint32
	minT, maxT int64
	count      uint16
}

// index, little endian:
//
//	0  magic   "KGI1"
//	4  series  uint32 (n)
//	8  crc32   uint32 (of the offsets)
//	12 offsets (n+1) uint64: where each series' refs start, and the last end
//	   refs    30 bytes each: off int64, length uint32, minT int64,
//	           maxT int64, count uint16
func putRef(b []byte, r chunkRef) {
	binary.LittleEndian.PutUint64(b[0:], uint64(r.off))
	binary.LittleEndian.PutUint32(b[8:], r.length)
	binary.LittleEndian.PutUint64(b[12:], uint64(r.minT))
	binary.LittleEndian.PutUint64(b[20:], uint64(r.maxT))
	binary.LittleEndian.PutUint16(b[28:], r.count)
}

func getRef(b []byte) chunkRef {
	return chunkRef{
		off:    int64(binary.LittleEndian.Uint64(b[0:])),
		length: binary.LittleEndian.Uint32(b[8:]),
		minT:   int64(binary.LittleEndian.Uint64(b[12:])),
		maxT:   int64(binary.LittleEndian.Uint64(b[20:])),
		count:  binary.LittleEndian.Uint16(b[28:]),
	}
}

type blockSeries struct {
	labels Labels
	typ    string
	// chunks are today's; a closed day's are in its index.
	chunks []chunkRef
}

// lazyFile is read at offsets, opened on the first read; closing it lets
// the next read open it again.
type lazyFile struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

func (l *lazyFile) readAt(buf []byte, off int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		f, err := os.Open(l.path)
		if err != nil {
			return err
		}
		l.f = f
	}
	_, err := l.f.ReadAt(buf, off)
	return err
}

func (l *lazyFile) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// dayData reads a day's samples: through its index once it is over, or
// through refs held in memory.
type dayData struct {
	day    string
	chunks lazyFile
	index  lazyFile
	refAt  []int64 // nil: the refs are in the series
}

func (d *dayData) close() {
	d.chunks.close()
	d.index.close()
}

// refsAt reads a series' refs from the index.
func (d *dayData) refsAt(id int) ([]chunkRef, error) {
	start, end := d.refAt[id], d.refAt[id+1]
	if end < start || (end-start)%refSize != 0 {
		return nil, fmt.Errorf("%s: %w", d.day, errIndex)
	}
	buf := make([]byte, end-start)
	if err := d.index.readAt(buf, start); err != nil {
		return nil, err
	}
	out := make([]chunkRef, len(buf)/refSize)
	for i := range out {
		out[i] = getRef(buf[i*refSize:])
	}
	return out, nil
}

// points reads the samples within [from, to] of the chunks refs point at.
func (d *dayData) points(refs []chunkRef, from, to int64, out []Point) ([]Point, error) {
	for _, ref := range refs {
		if ref.maxT < from || ref.minT > to {
			continue
		}
		start := len(out)
		var err error
		if out, err = d.read(ref, out); err != nil {
			return out[:start], err
		}
		out = clip(out, start, from, to)
	}
	return out, nil
}

// pointsOf reads a series' samples within [from, to], by its number; refs
// are its chunks where the day has no index.
func (d *dayData) pointsOf(id int, refs []chunkRef, from, to int64, out []Point) ([]Point, error) {
	if d.refAt != nil {
		var err error
		if refs, err = d.refsAt(id); err != nil {
			return out, err
		}
	}
	return d.points(refs, from, to, out)
}

// read decodes a chunk. Nothing of one whose magic or checksum does not
// match can be read, now or later: it is left out, or one bad spot of the
// disk would fail every query of its time, and keep its day from being
// deleted from.
func (d *dayData) read(ref chunkRef, out []Point) ([]Point, error) {
	buf := make([]byte, recordHeader+int(ref.length))
	if err := d.chunks.readAt(buf, ref.off-recordHeader); err != nil {
		return out, err
	}
	data := buf[recordHeader:]
	if binary.LittleEndian.Uint16(buf) != recordMagic || crc32.ChecksumIEEE(data) != binary.LittleEndian.Uint32(buf[28:]) {
		return out, nil
	}
	return decode(data, int(ref.count), out)
}

var errIndex = errors.New("tsdb: corrupt index")

// block is a day's series and where their samples are.
type block struct {
	day    string
	dir    string
	series []blockSeries
	data   *dayData
}

func newBlock(dir, day string, series []blockSeries, refAt []int64) *block {
	return &block{day: day, dir: dir, series: series, data: &dayData{
		day:    day,
		chunks: lazyFile{path: filepath.Join(dir, chunksFile)},
		index:  lazyFile{path: filepath.Join(dir, indexFile)},
		refAt:  refAt,
	}}
}

// refs are a series' chunks.
func (b *block) refs(id int) ([]chunkRef, error) {
	if b.data.refAt == nil {
		return b.series[id].chunks, nil
	}
	return b.data.refsAt(id)
}

// points returns a series' samples within [from, to].
func (b *block) points(id int, from, to int64, out []Point) ([]Point, error) {
	return b.data.pointsOf(id, b.series[id].chunks, from, to, out)
}

func (b *block) close() { b.data.close() }

// fragmented tells whether a day's chunks are much smaller than they could
// be: more than one a series, and on average under a quarter full. Up to
// 256 of its series tell.
func (b *block) fragmented() (bool, error) {
	step := max(1, len(b.series)/256)
	var series, chunks, samples int
	for id := 0; id < len(b.series); id += step {
		refs, err := b.refs(id)
		if err != nil {
			return false, err
		}
		series++
		chunks += len(refs)
		for _, r := range refs {
			samples += int(r.count)
		}
	}
	return chunks > series && samples < chunks*maxChunkSamples/4, nil
}

func writeRecord(w io.Writer, id uint32, minT, maxT int64, count int, data []byte) error {
	var h [recordHeader]byte
	binary.LittleEndian.PutUint16(h[0:], recordMagic)
	binary.LittleEndian.PutUint32(h[2:], id)
	binary.LittleEndian.PutUint64(h[6:], uint64(minT))
	binary.LittleEndian.PutUint64(h[14:], uint64(maxT))
	binary.LittleEndian.PutUint16(h[22:], uint16(count))
	binary.LittleEndian.PutUint32(h[24:], uint32(len(data)))
	binary.LittleEndian.PutUint32(h[28:], crc32.ChecksumIEEE(data))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// readSeries reads a day's series file, and returns how much of it is
// whole: a line that a crash left half written, or a power cut as zeros,
// ends it, with all that follows. The same names and values, which most
// series share, are kept once.
func readSeries(path string) ([]blockSeries, int64, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	strs := map[string]string{}
	intern := func(s string) string {
		if v, ok := strs[s]; ok {
			return v
		}
		strs[s] = s
		return s
	}
	var out []blockSeries
	var whole int64
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := r.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, 0, err
		}
		parts := strings.SplitN(line, "\t", 3)
		if err == io.EOF || len(parts) != 3 {
			break
		}
		id, err := strconv.Atoi(parts[0])
		if err != nil || id != len(out) {
			break
		}
		ls, err := unmarshalLabels([]byte(parts[2]))
		if err != nil {
			break
		}
		for i := range ls {
			ls[i] = Label{intern(ls[i].Name), intern(ls[i].Value)}
		}
		out = append(out, blockSeries{labels: ls, typ: intern(parts[1])})
		whole += int64(len(line))
	}
	return out, whole, nil
}

// pickedSeries is a series of a day, with its number there.
type pickedSeries struct {
	id int
	blockSeries
}

// pickSeries reads only the series of a closed day that sel picks, without
// taking apart the lines of others: written is what theirs have in them. It
// does not say so when a day is damaged, or has no index that fits: such a
// day has to be read whole.
func pickSeries(dir, day string, sel Selector, written [][]byte) (*dayData, []pickedSeries, error) {
	f, err := os.Open(filepath.Join(dir, seriesFile))
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var out []pickedSeries
	n := 0
	r := bufio.NewReaderSize(f, 64<<10)
	var long []byte
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			long = append(long, line...)
			continue
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if len(long) > 0 {
			long = append(long, line...)
			line = long
			long = long[:0]
		}
		id, rest, ok := bytes.Cut(line, []byte{'\t'})
		if got, err := strconv.Atoi(string(id)); !ok || err != nil || got != n {
			return nil, nil, errSeries
		}
		n++
		if !hasAll(rest, written) {
			continue
		}
		typ, labels, ok := bytes.Cut(rest, []byte{'\t'})
		if !ok {
			return nil, nil, errSeries
		}
		ls, err := unmarshalLabels(labels)
		if err != nil {
			return nil, nil, errSeries
		}
		if sel.match(ls) {
			out = append(out, pickedSeries{n - 1, blockSeries{labels: ls, typ: string(typ)}})
		}
	}
	refAt, err := readIndex(dir, n)
	if err != nil {
		return nil, nil, err
	}
	return newBlock(dir, day, nil, refAt).data, out, nil
}

var errSeries = errors.New("tsdb: damaged series file")

func hasAll(b []byte, all [][]byte) bool {
	for _, x := range all {
		if !bytes.Contains(b, x) {
			return false
		}
	}
	return true
}

// noSeries is the series of a chunk whose own is not known.
const noSeries = math.MaxUint32

// scanChunks finds the chunks in a day's chunks file and returns how much
// of it is whole: what a crash cut short, or a power cut left as zeros,
// ends it. A damaged chunk with good ones after it is left out. orphans
// are where the chunks of series the series file does not have begin.
func scanChunks(path string, series []blockSeries) (whole int64, orphans []int64, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<16)
	var off int64
	var h [recordHeader]byte
	var data bytes.Buffer
	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return whole, orphans, cutShort(err)
		}
		if binary.LittleEndian.Uint16(h[0:]) != recordMagic {
			return whole, orphans, nil
		}
		id := binary.LittleEndian.Uint32(h[2:])
		length := binary.LittleEndian.Uint32(h[24:])
		data.Reset()
		if _, err := io.CopyN(&data, r, int64(length)); err != nil {
			return whole, orphans, cutShort(err)
		}
		if crc32.ChecksumIEEE(data.Bytes()) == binary.LittleEndian.Uint32(h[28:]) {
			switch {
			case int(id) < len(series):
				series[id].chunks = append(series[id].chunks, chunkRef{
					off:    off + recordHeader,
					length: length,
					minT:   int64(binary.LittleEndian.Uint64(h[6:])),
					maxT:   int64(binary.LittleEndian.Uint64(h[14:])),
					count:  binary.LittleEndian.Uint16(h[22:]),
				})
			case id != noSeries:
				orphans = append(orphans, off)
			}
			whole = off + recordHeader + int64(length)
		}
		off += recordHeader + int64(length)
	}
}

// cutShort is the error of a read, but for a file that ended.
func cutShort(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return nil
	}
	return err
}

// openChunk is a chunk not yet full, as the open file keeps it.
type openChunk struct {
	id     int
	points []Point
}

// readOpen reads the chunks the last flush left open. A record that does
// not check out ends the reading.
func readOpen(path string) []openChunk {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []openChunk
	for len(b) >= recordHeader && binary.LittleEndian.Uint16(b) == recordMagic {
		length := int(binary.LittleEndian.Uint32(b[24:]))
		if len(b) < recordHeader+length {
			break
		}
		data := b[recordHeader : recordHeader+length]
		if crc32.ChecksumIEEE(data) != binary.LittleEndian.Uint32(b[28:]) {
			break
		}
		pts, err := decode(data, int(binary.LittleEndian.Uint16(b[22:])), nil)
		if err != nil {
			break
		}
		out = append(out, openChunk{id: int(binary.LittleEndian.Uint32(b[2:])), points: pts})
		b = b[recordHeader+length:]
	}
	return out
}

// writeIndex writes where a closed day's chunks are, from the refs its
// series hold, and returns where each series' refs start.
func writeIndex(dir string, series []blockSeries) ([]int64, error) {
	n := len(series)
	refAt := make([]int64, n+1)
	pos := int64(indexHeader + 8*(n+1))
	for i, s := range series {
		refAt[i] = pos
		pos += int64(len(s.chunks)) * refSize
	}
	refAt[n] = pos
	offs := make([]byte, 8*(n+1))
	for i, v := range refAt {
		binary.LittleEndian.PutUint64(offs[8*i:], uint64(v))
	}
	var h [indexHeader]byte
	copy(h[:], indexMagic)
	binary.LittleEndian.PutUint32(h[4:], uint32(n))
	binary.LittleEndian.PutUint32(h[8:], crc32.ChecksumIEEE(offs))
	// Written aside and renamed: two queries may write it at once.
	tmp, err := os.CreateTemp(dir, ".index-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	w := &syncedWriter{f: tmp, w: bufio.NewWriterSize(tmp, 1<<16)}
	w.w.Write(h[:])
	w.w.Write(offs)
	var rb [refSize]byte
	for _, s := range series {
		for _, r := range s.chunks {
			putRef(rb[:], r)
			w.w.Write(rb[:])
		}
	}
	if err := w.close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, indexFile)); err != nil {
		return nil, err
	}
	return refAt, nil
}

// readIndex reads where each of a day's n series' refs are, if the day has
// an index made for those series.
func readIndex(dir string, n int) ([]int64, error) {
	f, err := os.Open(filepath.Join(dir, indexFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(f)
	var h [indexHeader]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || string(h[:4]) != indexMagic || int(binary.LittleEndian.Uint32(h[4:])) != n {
		return nil, errIndex
	}
	offs := make([]byte, 8*(n+1))
	if _, err := io.ReadFull(r, offs); err != nil || crc32.ChecksumIEEE(offs) != binary.LittleEndian.Uint32(h[8:]) {
		return nil, errIndex
	}
	refAt := make([]int64, n+1)
	prev := int64(indexHeader + 8*(n+1))
	for i := range refAt {
		v := int64(binary.LittleEndian.Uint64(offs[8*i:]))
		if v < prev || (v-prev)%refSize != 0 {
			return nil, errIndex
		}
		refAt[i], prev = v, v
	}
	if refAt[n] != st.Size() {
		return nil, errIndex
	}
	return refAt, nil
}

// loadBlock reads a closed day. A day without a fitting index, such as one
// a crash or a deletion left, gets one made from its chunks; where that
// cannot be written, the refs stay in memory.
func loadBlock(dir, day string) (*block, error) {
	series, _, err := readSeries(filepath.Join(dir, seriesFile))
	if err != nil {
		return nil, err
	}
	if refAt, err := readIndex(dir, len(series)); err == nil {
		return newBlock(dir, day, series, refAt), nil
	}
	if _, _, err := scanChunks(filepath.Join(dir, chunksFile), series); err != nil {
		return nil, err
	}
	refAt, err := writeIndex(dir, series)
	if err != nil {
		return newBlock(dir, day, series, nil), nil
	}
	for i := range series {
		series[i].chunks = nil
	}
	return newBlock(dir, day, series, refAt), nil
}

func fileSize(path string) int64 {
	if st, err := os.Stat(path); err == nil {
		return st.Size()
	}
	return 0
}

// daySize is what a day takes on disk.
func daySize(dir string) int64 {
	return fileSize(filepath.Join(dir, seriesFile)) + fileSize(filepath.Join(dir, chunksFile)) +
		fileSize(filepath.Join(dir, openFile)) + fileSize(filepath.Join(dir, indexFile))
}

// clip keeps out[:start] and the points of out[start:] within [from, to].
func clip(out []Point, start int, from, to int64) []Point {
	keep := out[:start]
	for _, p := range out[start:] {
		if p.T >= from && p.T <= to {
			keep = append(keep, p)
		}
	}
	return keep
}

// rewriteDay writes a day's samples outside [from, to] into a new
// directory and swaps it in. It returns false when nothing is left. The
// new day has no index yet; it gets one when it is next read.
func rewriteDay(dir string, b *block, from, to int64) (bool, error) {
	tmp := dir + ".tmp"
	kept, err := writeDay(tmp, b, from, to)
	b.close()
	if err != nil {
		return false, err
	}
	if kept == 0 {
		return false, os.RemoveAll(dir)
	}
	return true, swapDay(dir, tmp)
}

// writeDay writes a day's samples outside [from, to] into the directory
// tmp, in full chunks, and returns how many series it kept; with none, it
// leaves no directory.
func writeDay(tmp string, b *block, from, to int64) (int, error) {
	os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return 0, err
	}
	// The new day is written as it is made: a day can be large.
	sf, err := newSyncedWriter(filepath.Join(tmp, seriesFile))
	if err != nil {
		os.RemoveAll(tmp)
		return 0, err
	}
	cf, err := newSyncedWriter(filepath.Join(tmp, chunksFile))
	if err != nil {
		sf.abort()
		os.RemoveAll(tmp)
		return 0, err
	}
	fail := func(err error) (int, error) {
		sf.abort()
		cf.abort()
		os.RemoveAll(tmp)
		return 0, err
	}
	kept := 0
	var pts, left []Point
	for id, s := range b.series {
		refs, err := b.refs(id)
		if err != nil {
			return fail(err)
		}
		pts = pts[:0]
		for _, ref := range refs {
			if pts, err = b.data.read(ref, pts); err != nil {
				return fail(err)
			}
		}
		left = left[:0]
		for _, p := range pts {
			if p.T < from || p.T > to {
				left = append(left, p)
			}
		}
		if len(left) == 0 {
			continue
		}
		nid := uint32(kept)
		if _, err := fmt.Fprintf(sf.w, "%d\t%s\t%s\n", nid, s.typ, s.labels.marshal()); err != nil {
			return fail(err)
		}
		for i := 0; i < len(left); i += maxChunkSamples {
			var e encoder
			part := left[i:min(i+maxChunkSamples, len(left))]
			for _, p := range part {
				e.add(p.T, p.V)
			}
			if err := writeRecord(cf.w, nid, part[0].T, part[len(part)-1].T, len(part), e.bytes()); err != nil {
				return fail(err)
			}
		}
		kept++
	}
	if kept == 0 {
		sf.abort()
		cf.abort()
		return 0, os.RemoveAll(tmp)
	}
	for _, w := range []*syncedWriter{sf, cf} {
		if err := w.close(); err != nil {
			return fail(err)
		}
	}
	return kept, nil
}

// swapDay puts the day written into tmp in place of dir.
func swapDay(dir, tmp string) error {
	old := dir + ".old"
	os.RemoveAll(old)
	if err := os.Rename(dir, old); err != nil {
		os.RemoveAll(tmp)
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		os.Rename(old, dir)
		return err
	}
	// The new day has the name before the old one goes.
	disk.SyncDir(filepath.Dir(dir))
	return os.RemoveAll(old)
}

// syncedWriter writes a new file through a buffer and syncs it on close.
type syncedWriter struct {
	f *os.File
	w *bufio.Writer
}

func newSyncedWriter(path string) (*syncedWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &syncedWriter{f: f, w: bufio.NewWriterSize(f, 1<<16)}, nil
}

func (s *syncedWriter) close() error {
	if err := s.w.Flush(); err != nil {
		s.f.Close()
		return err
	}
	if err := s.f.Sync(); err != nil {
		s.f.Close()
		return err
	}
	return s.f.Close()
}

// abort closes the file without caring for what is in it.
func (s *syncedWriter) abort() { s.f.Close() }
