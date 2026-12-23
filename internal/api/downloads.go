package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// A file of a bucket is downloaded through the server, part by part from
// the cluster's agent, so that a bucket only its cluster reaches can be
// downloaded from too. A browser saves a file without holding all of it
// only when it asks for an address itself, which cannot carry the user's
// token: so the UI asks for a ticket first, as the user, and the browser
// then for the file, with the ticket in the address. A ticket is for one
// file, once, within a minute.

const (
	ticketFor = time.Minute
	// maxDownload is the largest file that goes through the server; a link
	// is for those above.
	maxDownload = 2 << 30
	// maxDownloads is how many files a cluster's agent gives at a time.
	maxDownloads = 2
	maxTickets   = 200
	// partTries is how many times a part is asked for.
	partTries = 3
)

var errManyDownloads = errors.New("files are being downloaded from this cluster already: try again when one is done")

type download struct {
	bucket settings.Bucket
	file   protocol.BucketFile
	user   string
	until  time.Time
}

type downloads struct {
	mu      sync.Mutex
	tickets map[string]download
	// running counts those under way, by cluster.
	running map[string]int
}

// issue keeps a download for the ticket it returns.
func (d *downloads) issue(x download, now time.Time) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	t := base64.RawURLEncoding.EncodeToString(b)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.running[x.bucket.Cluster] >= maxDownloads {
		return "", errManyDownloads
	}
	for k, old := range d.tickets {
		if now.After(old.until) {
			delete(d.tickets, k)
		}
	}
	if len(d.tickets) >= maxTickets {
		return "", errors.New("too many downloads were asked for: try again in a minute")
	}
	if d.tickets == nil {
		d.tickets, d.running = map[string]download{}, map[string]int{}
	}
	d.tickets[t] = x
	return t, nil
}

var errNoTicket = errors.New("this download was started already, or was not within a minute: ask for the file again")

// begin takes a ticket, which is good no more. done is for when the
// download ended.
func (d *downloads) begin(ticket string, now time.Time) (x download, done func(), err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	x, ok := d.tickets[ticket]
	if !ok || now.After(x.until) {
		return x, nil, errNoTicket
	}
	cluster := x.bucket.Cluster
	if d.running[cluster] >= maxDownloads {
		return x, nil, errManyDownloads
	}
	delete(d.tickets, ticket)
	d.running[cluster]++
	return x, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.running[cluster]--; d.running[cluster] <= 0 {
			delete(d.running, cluster)
		}
	}, nil
}

// bucketDownload gives a ticket for a file.
func (s *Server) bucketDownload(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &body, `{"name": "..."}`) {
		return
	}
	if err := protocol.CheckFileName(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBucketFiles, errNoBucketFiles) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), bucketWithin)
	defer cancel()
	res, err := s.askBucket(ctx, b.Bucket, protocol.BucketRequest{Op: protocol.BucketStat, Name: body.Name})
	var f protocol.BucketFile
	if err == nil {
		err = json.Unmarshal([]byte(res.Output), &f)
		f.Name = body.Name
	}
	if err == nil && f.Bytes > maxDownload {
		writeError(w, http.StatusConflict, fmt.Sprintf("the file is larger than the %d GiB that go through the server: make a link to it instead", maxDownload>>30))
		return
	}
	// Whether the file can be read, and not only seen, is found out now,
	// when there is someone to tell.
	if err == nil && f.Bytes > 0 {
		_, err = s.filePart(ctx, b.Bucket, f, 0, 1)
	}
	ticket := ""
	if err == nil {
		ticket, err = s.downloads.issue(download{bucket: b.Bucket, file: f, user: userOf(r).Name, until: s.now().Add(ticketFor)}, s.now())
	}
	s.noteSecurity(r, "download-file", b.Name, fmt.Sprintf("%s, %d bytes", body.Name, f.Bytes), err)
	switch {
	case errors.Is(err, errManyDownloads):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case err != nil:
		writeError(w, http.StatusBadGateway, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"url": "api/v1/downloads/" + ticket, "bytes": f.Bytes})
	}
}

// filePart asks the agent for a part of a file, again when it did not
// come: what is written so far cannot be taken back.
func (s *Server) filePart(ctx context.Context, b settings.Bucket, f protocol.BucketFile, off, n int64) ([]byte, error) {
	var err error
	for try := range partTries {
		if try > 0 {
			select {
			case <-time.After(time.Duration(try) * time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		var res protocol.Result
		res, err = s.askBucket(ctx, b, protocol.BucketRequest{Op: protocol.BucketRead, Name: f.Name, Offset: off, Length: n, ETag: f.ETag})
		if err != nil {
			// The agent said no: it will again.
			if res.CommandID != "" || ctx.Err() != nil {
				return nil, err
			}
			continue
		}
		var p protocol.BucketPart
		if err = json.Unmarshal([]byte(res.Output), &p); err != nil {
			return nil, fmt.Errorf("the agent's answer cannot be read: %w", err)
		}
		if int64(len(p.Data)) != n {
			return nil, errors.New("the file ended before its end")
		}
		return p.Data, nil
	}
	return nil, err
}

// downloadFile gives the file of a ticket. It is always one to save, never
// one to show: a page of a bucket must not run here.
func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "ask for the file with GET")
		return
	}
	x, done, err := s.downloads.begin(r.PathValue("ticket"), s.now())
	switch {
	case errors.Is(err, errManyDownloads):
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	defer done()
	// It takes as long as it takes, as long as it goes on.
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Time{}); err != nil {
		s.log.Debug("a download cannot last longer than the server's timeouts", "error", err)
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	type part struct {
		data []byte
		err  error
	}
	parts := make(chan part)
	go func() {
		// One part is asked for while the one before is written.
		defer close(parts)
		for off := int64(0); off < x.file.Bytes; off += protocol.MaxBucketPart {
			var data []byte
			var err error
			if caught := guard.Do(s.log, "a download", func() {
				data, err = s.filePart(ctx, x.bucket, x.file, off, min(protocol.MaxBucketPart, x.file.Bytes-off))
			}); caught != nil {
				err = caught
			}
			select {
			case parts <- part{data, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", protocol.Attachment(x.file.Name))
	h.Set("Content-Length", strconv.FormatInt(x.file.Bytes, 10))
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Accept-Ranges", "none")
	for p := range parts {
		err := p.err
		if err == nil {
			_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			_, err = w.Write(p.data)
		}
		if err != nil {
			s.log.Warn("a download ended before its end", "user", x.user, "cluster", x.bucket.Cluster, "bucket", x.bucket.Name, "file", x.file.Name, "error", err)
			// Cut off, so that the browser does not take a part of the
			// file for all of it.
			panic(http.ErrAbortHandler)
		}
	}
	if ctx.Err() != nil {
		panic(http.ErrAbortHandler)
	}
	s.log.Info("a file was downloaded", "user", x.user, "cluster", x.bucket.Cluster, "bucket", buckets.Address(x.bucket), "file", x.file.Name, "bytes", x.file.Bytes)
}
