package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/registry"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The registry waits for the sources it copies from and for its stores: the
// server must wait for it longer than that, or it says that the registry
// could not be reached, when the source is what does not answer.
func TestTheServerWaitsLongerThanTheRegistry(t *testing.T) {
	var mu sync.Mutex
	waits := map[string]time.Duration{}
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if until, ok := r.Context().Deadline(); ok {
			mu.Lock()
			waits[r.Method+" "+r.URL.Path] = time.Until(until)
			mu.Unlock()
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
	})}
	srv := httptest.NewServer(New(Config{Users: map[string]auth.User{bossTok: {Name: "boss", Role: auth.Admin}}, StaleAfter: time.Minute,
		RegistryURL: "http://registry.test", RegistrySecret: regSecret, RegistryHTTP: client}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()
	for _, c := range []struct {
		call string
		slow bool
	}{
		{"POST sources/test", true}, {"GET sources/ab12/projects", true}, {"POST sources/ab12/migrate", true},
		{"POST stores", true}, {"POST stores/test", true}, {"PUT stores/archive", true}, {"GET jobs", false},
	} {
		method, path, _ := strings.Cut(c.call, " ")
		var body io.Reader
		if method != "GET" {
			body = strings.NewReader(`{}`)
		}
		req, _ := http.NewRequest(method, srv.URL+"/api/v1/registry/"+path, body)
		req.Header.Set("Authorization", "Bearer "+bossTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		mu.Lock()
		wait, ok := waits[method+" /admin/v1/"+path]
		mu.Unlock()
		if !ok {
			t.Errorf("%s: %s, and the registry was not asked with a limit", c.call, resp.Status)
			continue
		}
		if (wait > registry.AdminPatience) != c.slow {
			t.Errorf("%s: the server waits %s, and the registry %s", c.call, wait.Round(time.Second), registry.AdminPatience)
		}
	}
}

// A registry that takes too long is said to, rather than not to be there.
func TestARegistryThatIsSlow(t *testing.T) {
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}
	srv := httptest.NewServer(New(Config{Users: map[string]auth.User{bossTok: {Name: "boss", Role: auth.Admin}}, StaleAfter: time.Minute,
		RegistryURL: "http://registry.test", RegistrySecret: regSecret, RegistryHTTP: client}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/registry/stores", nil)
	req.Header.Set("Authorization", "Bearer "+bossTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusGatewayTimeout || !strings.Contains(string(b), "did not answer in time") {
		t.Errorf("%s: %s", resp.Status, b)
	}
}
