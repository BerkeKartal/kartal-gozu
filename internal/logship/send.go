package logship

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
)

// Sender sends batches to kartal-logs' push API.
type Sender struct {
	// URL is where kartal-logs takes lines, such as http://kartal-logs:8088
	// in the cluster, or https://logs.example.org from outside.
	URL       string
	Token     string
	HTTP      *http.Client
	UserAgent string
}

// ErrRefused is a batch kartal-logs will not take however often it is
// sent, such as one it cannot read.
var ErrRefused = errors.New("kartal-logs refused the lines")

// Send sends a batch, gzipped.
func (s *Sender) Send(ctx context.Context, b *Batch) error {
	body := logstore.PushBody{Streams: make([]logstore.PushStream, 0, len(b.Streams))}
	for _, st := range b.Streams {
		ps := logstore.PushStream{Labels: st.Labels, Entries: make([]logstore.PushEntry, len(st.Entries))}
		for i, e := range st.Entries {
			ps.Entries[i] = logstore.PushEntry{Time: logstore.PushTime(e.Time), Text: e.Text, Stderr: e.Stderr}
		}
		body.Streams = append(body.Streams, ps)
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(s.URL, "/")+"/logs/v1/push", &z)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	if b.name != "" {
		req.Header.Set(logstore.BatchHeader, b.name)
	}
	if s.UserAgent != "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	switch {
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge:
		return fmt.Errorf("%w: %s %s", ErrRefused, resp.Status, bytes.TrimSpace(msg))
	}
	return fmt.Errorf("kartal-logs answered %s: %s", resp.Status, bytes.TrimSpace(msg))
}

// NewHTTPClient is a client that trusts the system's certificates and, in
// caFile, those of a CA of one's own; insecure trusts any.
func NewHTTPClient(caFile string, insecure bool) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		tc.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tc
	return &http.Client{Transport: tr, Timeout: 90 * time.Second}, nil
}

// Shipper reads what the files gain and sends it, again and again; a
// batch kartal-logs does not take is sent again, later and later, and
// nothing more is read meanwhile.
type Shipper struct {
	Tailer *Tailer
	Sender *Sender
	// State is the file the positions are kept in.
	State string
	Log   *slog.Logger
	// MaxBatch is how many bytes of lines a batch holds: 1 MiB.
	MaxBatch int
	// Idle is how long it waits when there was nothing new: a second.
	Idle time.Duration
	// Finish is how long a batch on its way may still take when it is told
	// to stop: ten seconds.
	Finish time.Duration
	// Sent is called after each batch kartal-logs took.
	Sent func(lines int)
}

// Run ships until ctx is done.
func (s *Shipper) Run(ctx context.Context) error {
	if s.MaxBatch <= 0 {
		s.MaxBatch = 1 << 20
	}
	if s.Idle <= 0 {
		s.Idle = time.Second
	}
	if s.Finish <= 0 {
		s.Finish = 10 * time.Second
	}
	pos, err := LoadPositions(s.State)
	if err != nil {
		return err
	}
	s.Tailer.Load(pos)
	defer s.Tailer.Close()
	save := func() {
		if err := SavePositions(s.State, s.Tailer.Positions()); err != nil {
			s.Log.Warn("keeping positions", "file", s.State, "err", err)
		}
	}
	defer save()
	saved := time.Now()
	// Told to stop while kartal-logs takes a batch, it hears whether it did:
	// otherwise the same lines would be sent again by the next one.
	sending, end := guard.After(ctx, s.Finish)
	defer end()
	for ctx.Err() == nil {
		b := s.Tailer.Read(s.MaxBatch)
		if b.Lines > 0 && !s.send(ctx, sending, b) {
			return nil
		}
		s.Tailer.Commit(b)
		if time.Since(saved) > 5*time.Second {
			save()
			saved = time.Now()
		}
		if b.Bytes < s.MaxBatch/2 {
			wait(ctx, s.Idle)
		}
	}
	return nil
}

// send sends a batch until kartal-logs takes or refuses it; false when ctx
// ended first. sending ends a little after ctx.
func (s *Shipper) send(ctx, sending context.Context, b *Batch) bool {
	// Named, a batch that was taken, but whose answer was lost, is not kept
	// again.
	name := make([]byte, 16)
	rand.Read(name)
	b.name = hex.EncodeToString(name)
	backoff := time.Second
	failures := 0
	for {
		err := s.Sender.Send(sending, b)
		switch {
		case err == nil:
			if failures > 0 {
				s.Log.Info("kartal-logs takes lines again", "after", failures)
			}
			if s.Sent != nil {
				s.Sent(b.Lines)
			}
			return true
		case errors.Is(err, ErrRefused):
			s.Log.Error("dropping lines kartal-logs refused", "lines", b.Lines, "err", err)
			return true
		case ctx.Err() != nil:
			return false
		}
		failures++
		// The first failure, then every tenth: an outage is not a flood.
		if failures == 1 || failures%10 == 0 {
			s.Log.Warn("sending lines", "lines", b.Lines, "tries", failures, "err", err)
		}
		if !wait(ctx, backoff) {
			return false
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
