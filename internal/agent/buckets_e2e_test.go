package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/agent"
	"github.com/BerkeKartal/kartal-gozu/internal/api"
	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/logging"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore/s3test"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// slowly has every part of a file take a while, and may change what is
// asked for in between.
type slowly struct {
	mu     sync.Mutex
	pause  time.Duration
	before func(r *http.Request)
}

func (s *slowly) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	pause, before := s.pause, s.before
	s.mu.Unlock()
	if r.Header.Get("Range") != "" {
		time.Sleep(pause)
		if before != nil {
			before(r)
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestBucketDownload has a file come from a bucket to a browser, through a
// real agent and a server whose timeouts are shorter than it takes.
func TestBucketDownload(t *testing.T) {
	kube, kc := agent.NewFakeKube(t)
	s3 := s3test.New(t)
	data := make([]byte, 5<<20+123)
	rand.New(rand.NewSource(1)).Read(data)
	s3.Objects["team/dumps/ş a.bin"] = s3test.Object{Data: data, Mod: time.Now()}
	s3.Objects["team/empty"] = s3test.Object{Mod: time.Now()}
	s3.Objects["team/huge"] = s3test.Object{Size: 3 << 30, Mod: time.Now()}
	s3.Objects["team/secret"] = s3test.Object{Data: []byte("x"), Mod: time.Now()}
	kube.PutAnnotatedSecret("shop", "files", map[string]string{protocol.BucketLabel: "true"}, map[string]string{protocol.BucketEndpoints: s3.URL},
		map[string]string{"accessKey": s3.Access, "secretKey": s3.Secret})

	keeper := settings.NewKeeper(context.Background(), settings.Memory{}, nil)
	bm := buckets.New(keeper)
	logs := &lockedBuffer{}
	st := store.New("demo")
	h := api.New(api.Config{AgentTokens: map[string]string{agentToken: "demo"}, AdminToken: adminToken, StaleAfter: time.Minute, MaxPollWait: time.Second,
		CommandTimeout: 5 * time.Second, Settings: keeper, Databases: dbtarget.New(keeper), Buckets: bm}, st, slog.New(slog.NewTextHandler(logs, nil)))
	if err := keeper.SetModule(context.Background(), api.ModuleBuckets, true); err != nil {
		t.Fatal(err)
	}
	b, err := bm.Add(context.Background(), settings.Bucket{Cluster: "demo", Name: "files", Namespace: "shop", Secret: "files", Endpoint: s3.URL, Bucket: s3.Bucket, Prefix: "team", PathStyle: true}, "me")
	if err != nil {
		t.Fatal(err)
	}
	// Behind the request log, as kartal-server runs it.
	srv := httptest.NewUnstartedServer(logging.Requests(quiet, h))
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 1300*time.Millisecond, 1500*time.Millisecond
	srv.Start()
	defer srv.Close()

	slow := &slowly{}
	a := &agent.Agent{ServerURL: srv.URL, Token: agentToken, HTTP: &http.Client{Timeout: 10 * time.Second},
		Collector: &agent.Collector{Kube: kc, Version: "test"},
		Executor:  &agent.Executor{Kube: kc, AllowBuckets: true, AllowBucketFiles: true, BucketHTTP: &http.Client{Transport: slow}},
		Interval:  100 * time.Millisecond, PollWait: time.Second, Concurrency: 4, Log: quiet}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	ticket := func(name string) (int, string, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"name": name})
		req, _ := http.NewRequest("POST", srv.URL+"/x/api/v1/clusters/demo/buckets/"+b.ID+"/download", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			// The server's own timeouts, short as they are here.
			return 0, "", err.Error()
		}
		defer resp.Body.Close()
		var v struct{ URL, Error string }
		json.NewDecoder(resp.Body).Decode(&v)
		return resp.StatusCode, v.URL, v.Error
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if code, _, _ := ticket("empty"); code == 200 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the agent never came: %d\n%s", code, logs)
		}
	}

	// The browser asks without the user's token, and gets all of it.
	code, url, msg := ticket("dumps/ş a.bin")
	if code != 200 {
		t.Fatalf("%d %s", code, msg)
	}
	slow.mu.Lock()
	slow.pause = 700 * time.Millisecond
	slow.mu.Unlock()
	start := time.Now()
	resp, err := http.Get(srv.URL + "/x/" + url)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("after %s: %d of %d bytes, %v\n%s", time.Since(start), len(got), len(data), err, logs)
	}
	if time.Since(start) < 1500*time.Millisecond {
		t.Errorf("it took only %s: the timeouts were not tried", time.Since(start))
	}
	if hd := resp.Header; hd.Get("Content-Disposition") != "attachment; filename*=utf-8''%C5%9F%20a.bin" || hd.Get("Content-Type") != "application/octet-stream" ||
		hd.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(hd.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("headers %v", hd)
	}
	slow.mu.Lock()
	slow.pause = 0
	slow.mu.Unlock()

	// Once.
	if code, _ := call(t, "GET", srv.URL+"/x/"+url, ""); code != 404 {
		t.Errorf("the second time: %d", code)
	}
	if code, _ := call(t, "GET", srv.URL+"/api/v1/downloads/AAAA", adminToken); code != 404 {
		t.Errorf("a made-up ticket: %d", code)
	}
	_, url, _ = ticket("empty")
	if code, body := call(t, "GET", srv.URL+"/"+url, ""); code != 200 || body != "" {
		t.Errorf("an empty file: %d %q", code, body)
	}
	if code, _, msg := ticket("huge"); code != 409 || !strings.Contains(msg, "make a link") {
		t.Errorf("a file too large: %d %s", code, msg)
	}
	if code, _, msg := ticket("nope"); code != 502 || !strings.Contains(msg, "no such file") {
		t.Errorf("a missing file: %d %s", code, msg)
	}
	s3.Do(func(f *s3test.Fake) { f.Hidden = map[string]bool{"team/secret": true} })
	if code, _, msg := ticket("secret"); code != 502 || !strings.Contains(msg, "may not read") {
		t.Errorf("a file that is not for the keys: %d %s", code, msg)
	}

	// Another file under its name halfway: the download breaks, rather
	// than be made of two.
	_, url, _ = ticket("dumps/ş a.bin")
	slow.mu.Lock()
	slow.before = func(r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Range"), "bytes=2") {
			s3.Do(func(f *s3test.Fake) {
				f.Objects["team/dumps/ş a.bin"] = s3test.Object{Data: data[1:], Mod: time.Now()}
			})
		}
	}
	slow.mu.Unlock()
	resp, err = http.Get(srv.URL + "/" + url)
	if err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil || len(got) >= len(data) {
		t.Errorf("a file changed meanwhile: %d bytes, %v", len(got), err)
	}
	if !strings.Contains(logs.String(), "changed meanwhile") || strings.Contains(logs.String(), s3.Secret) {
		t.Errorf("the log:\n%s", logs)
	}

	// Who gave up leaves room for the next.
	slow.mu.Lock()
	slow.before, slow.pause = nil, 300*time.Millisecond
	slow.mu.Unlock()
	for range 4 {
		code, url, msg := ticket("dumps/ş a.bin")
		if code != 200 {
			t.Fatalf("%d %s", code, msg)
		}
		c, stop := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(c, "GET", srv.URL+"/"+url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.CopyN(io.Discard, resp.Body, 10)
		stop()
		resp.Body.Close()
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if strings.Count(logs.String(), "ended before its end") >= 1 {
				break
			} else if time.Now().After(deadline) {
				t.Fatal("it did not end")
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	if n := strings.Count(logs.String(), adminToken); n != 0 {
		t.Error("the log has a token")
	}
}
