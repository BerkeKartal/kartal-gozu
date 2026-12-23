package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/accounts"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// slowLogin takes a moment for each password, as hashing it or asking a
// directory does, and counts how many it was asked.
type slowLogin struct {
	right          string
	asked, now, at atomic.Int32
}

func (l *slowLogin) Login(_ context.Context, user, password string) (auth.User, error) {
	l.asked.Add(1)
	if n := l.now.Add(1); n > l.at.Load() {
		l.at.Store(n)
	}
	time.Sleep(20 * time.Millisecond)
	l.now.Add(-1)
	if password != l.right {
		return auth.User{}, auth.ErrInvalidCredentials
	}
	return auth.User{Name: user, Role: auth.Viewer}, nil
}

func signInAtOnce(s *Server, n int, body func(i int) string) map[int]int {
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/login", strings.NewReader(body(i))))
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return codes
}

// Guesses sent all at once are no more than those sent one by one: none is
// let through just because the others have not failed yet.
func TestThrottleCountsGuessesAtOnce(t *testing.T) {
	newServer := func() (*Server, *slowLogin) {
		l := &slowLogin{right: "dogru"}
		return New(Config{AgentTokens: map[string]string{agentTok: "demo"}, StaleAfter: time.Minute, MaxPollWait: time.Second,
			CommandTimeout: time.Second, Login: l, FilePasswords: true}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil))), l
	}
	s, l := newServer()
	codes := signInAtOnce(s, 60, func(i int) string { return `{"username":"ayse","password":"guess-` + strconv.Itoa(i) + `"}` })
	if n := l.asked.Load(); n != nameFailures || codes[http.StatusUnauthorized] != nameFailures {
		t.Errorf("%d of 60 guesses at a name were tried: %v", n, codes)
	}
	s, l = newServer()
	codes = signInAtOnce(s, 60, func(i int) string { return `{"username":"kisi-` + strconv.Itoa(i) + `","password":"guess"}` })
	if n := l.asked.Load(); n != allFailures {
		t.Errorf("%d of 60 guesses at 60 names were tried: %v", n, codes)
	}
	// With the right password they wait their turn, and all get in.
	s, l = newServer()
	codes = signInAtOnce(s, 40, func(int) string { return `{"username":"ci","password":"dogru"}` })
	if codes[http.StatusOK] != 40 {
		t.Errorf("40 sign-ins with the right password: %v", codes)
	}
	if n := l.at.Load(); n > nameFailures {
		t.Errorf("%d were checked at once", n)
	}
	if s.throttle.tryingAll != 0 || len(s.throttle.trying) != 0 {
		t.Errorf("still being tried: %d, %v", s.throttle.tryingAll, s.throttle.trying)
	}
}

// Who gives up waiting for their turn is let go.
func TestThrottleTurnEnds(t *testing.T) {
	var th throttle
	for range nameFailures {
		if _, wait := th.begin(context.Background(), "ayse", time.Now); wait != 0 {
			t.Fatal("the first ones wait")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if end, wait := th.begin(ctx, "ayse", time.Now); end != nil || wait <= 0 {
		t.Error("one more than the limit was let in")
	}
}

// Sign-ins that failed, which anyone can make, do not push what people did
// out of the audit log.
func TestAuditKeepsWhatPeopleDid(t *testing.T) {
	a := newAuditLog()
	for i := range 100 {
		a.add(AuditEntry{Action: "restart", User: "ayse", Object: strconv.Itoa(i), OK: true})
	}
	for i := range 3 * keepAudit {
		a.add(AuditEntry{Action: "sign-in", User: "guess", Object: strconv.Itoa(i)})
	}
	count := func() (did, refused int, first string) {
		for _, e := range a.newestFirst() {
			if e.refused() {
				if refused++; refused == 1 {
					first = e.Object
				}
			} else {
				did++
			}
		}
		return
	}
	if did, refused, first := count(); did != 100 || refused != keepRefused || first != strconv.Itoa(3*keepAudit-1) {
		t.Errorf("%d of what people did, %d sign-ins that failed, the newest %s", did, refused, first)
	}
	for range 2 * keepAudit {
		a.add(AuditEntry{Action: "restart", User: "ayse", OK: true})
	}
	if did, refused, _ := count(); did != keepAudit || refused != 0 || a.refused != 0 {
		t.Errorf("%d and %d are kept (counted %d)", did, refused, a.refused)
	}
}

func TestSignInAuditIsShort(t *testing.T) {
	s := New(Config{AgentTokens: map[string]string{agentTok: "demo"}, StaleAfter: time.Minute, MaxPollWait: time.Second,
		CommandTimeout: time.Second, Login: &slowLogin{right: "dogru"}, FilePasswords: true}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	signInAtOnce(s, 1, func(int) string { return `{"username":"` + strings.Repeat("ş", 5000) + `","password":"guess"}` })
	if e := s.audit.newestFirst()[0]; len([]rune(e.User)) > 101 || !strings.HasPrefix(e.User, "şşş") {
		t.Errorf("the user of the entry is %d bytes", len(e.User))
	}
}

// Names tried once long ago do not stay forever.
func TestThrottleForgetsOldNames(t *testing.T) {
	var th throttle
	then := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 2*maxThrottled; i++ {
		th.failed("name-"+strconv.Itoa(i), then)
	}
	now := then.Add(nameWindow + time.Minute)
	th.failed("ayse", now)
	if n := len(th.byName); n > maxThrottled {
		t.Errorf("%d names kept", n)
	}
	// A name still being tried stays counted.
	for i := 0; i < nameFailures-1; i++ {
		th.failed("ayse", now)
	}
	if th.wait("ayse", now) == 0 {
		t.Error("ayse may try again at once")
	}
}

// A session does not let its holder try any number of passwords, however
// the account's name is written at the sign-in.
func TestOwnPasswordIsThrottled(t *testing.T) {
	if a, b := accountKey("adminſ"), accountKey("EXAMPLE\\Admins"); a != b {
		t.Errorf("%q and %q are the same account to accounts, and not to the throttle", a, b)
	}
	const adminTok = "admin-token-0123456789"
	accts := accounts.New(settings.NewKeeper(context.Background(), settings.Memory{}, nil), nil)
	s := New(Config{StaleAfter: time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second, AdminToken: adminTok,
		Login: auth.Chain{accts}, Accounts: accts}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if rec := do(s, "POST", "/api/v1/users", adminTok, `{"name":"ali","grant":"viewer","password":"dogru-parola-1"}`); rec.Code != 201 {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	rec := do(s, "POST", "/api/v1/login", "", `{"username":"ali","password":"dogru-parola-1"}`)
	var got struct{ Token string }
	json.Unmarshal(rec.Body.Bytes(), &got)
	for i := range nameFailures {
		if rec := do(s, "POST", "/api/v1/me/password", got.Token, `{"current":"tahmin","password":"yeni-parola-22"}`); rec.Code != 403 {
			t.Fatalf("guess %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if rec := do(s, "POST", "/api/v1/me/password", got.Token, `{"current":"dogru-parola-1","password":"yeni-parola-22"}`); rec.Code != 429 {
		t.Errorf("after %d wrong ones: %d", nameFailures, rec.Code)
	}
}
