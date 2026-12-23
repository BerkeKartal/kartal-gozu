package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
)

// Login checks a user name and password: against the passwords of
// KARTAL_USERS, a directory such as Active Directory, or both (auth.Chain).
type Login interface {
	Login(ctx context.Context, user, password string) (auth.User, error)
}

// routeLogin adds signing in with a password, when a Login is set.
func (s *Server) routeLogin(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/login", s.loginMethods)
	mux.HandleFunc("POST /api/v1/login", s.login)
	mux.HandleFunc("POST /api/v1/logout", s.signedIn(s.logout))
}

// lookup finds the user a token stands for: a session, or a token of
// KARTAL_USERS. With password sign-in on, nobody gets in without either.
func (s *Server) lookup(token string) (auth.User, bool) {
	if s.sessions != nil && strings.HasPrefix(token, "kgs_") {
		return s.sessions.Lookup(token)
	}
	if s.cfg.Login != nil && s.users.Open() {
		return auth.User{}, false
	}
	return s.users.Lookup(token)
}

// loginMethods tells the sign-in page what to offer.
func (s *Server) loginMethods(w http.ResponseWriter, _ *http.Request) {
	// The form asks for a password once someone has one: a directory, a
	// password of KARTAL_USERS, or a user added in the UI.
	password := s.cfg.Login != nil &&
		(s.cfg.Directory || s.cfg.FilePasswords || (s.cfg.Accounts != nil && s.cfg.Accounts.Count() > 0))
	writeJSON(w, http.StatusOK, map[string]bool{"password": password, "directory": s.cfg.Directory})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Login == nil {
		writeError(w, http.StatusNotFound, "signing in with a password is not set up on this server")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body, `{"username": "...", "password": "..."}`) {
		return
	}
	name := accountKey(body.Username)
	end, wait := s.throttle.begin(r.Context(), name, s.now)
	if wait > 0 {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("too many failed sign-ins; try again in %d minutes", int(wait.Minutes())+1))
		return
	}
	defer end()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	in := s.sessions.SigningIn()
	defer in.Done()
	var u auth.User
	var err error
	var token string
	var expires time.Time
	for try, ok := 0, false; !ok; try++ {
		if try == 3 {
			err = errChanging
			break
		}
		if u, err = s.cfg.Login.Login(ctx, body.Username, body.Password); err != nil {
			break
		}
		// Not one that an admin's change to them just now has ended.
		token, expires, ok = in.Create(u)
	}
	now := s.now()
	signIn := AuditEntry{Time: now.UTC(), User: cut(strings.TrimSpace(body.Username), 100), Action: "sign-in", Object: "password", OK: err == nil}
	if err != nil {
		signIn.Error = err.Error()
	} else {
		signIn.Role = u.Role.String()
	}
	s.audit.add(signIn)
	s.log.Info("audit", "user", signIn.User, "action", signIn.Action, "ok", signIn.OK, "error", signIn.Error)
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		s.throttle.failed(name, now)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	case errors.Is(err, auth.ErrNoAccess), errors.Is(err, auth.ErrDisabled):
		writeError(w, http.StatusForbidden, err.Error())
		return
	case errors.Is(err, errChanging):
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	case err != nil:
		s.log.Warn("sign-in: the directory did not answer", "err", err)
		writeError(w, http.StatusBadGateway, "the directory could not check the password; try again later")
		return
	}
	s.throttle.succeeded(name)
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "name": u.Name, "role": u.Role.String(), "expires": expires.UTC()})
}

// errChanging is an account changed again each time its password was checked.
var errChanging = errors.New("your account is being changed; try again")

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if s.sessions != nil {
		s.sessions.End(bearerToken(r))
	}
	w.WriteHeader(http.StatusNoContent)
}

// throttle slows down password guessing: a name with too many wrong
// passwords is refused for a while, and the server as a whole tries only so
// many wrong passwords a minute, which also keeps a guesser from locking
// people's directory accounts.
type throttle struct {
	mu     sync.Mutex
	byName map[string][]time.Time
	all    []time.Time
	// trying counts the passwords being checked now, by name, and tryingAll
	// all of them; freed is closed when one of them is done.
	trying    map[string]int
	tryingAll int
	freed     chan struct{}
}

// turnWait is how long a sign-in waits for the ones before it.
const turnWait = 10 * time.Second

// begin has a password of name checked, unless the name must wait; end is
// called once it is known whether the password was wrong. Until then it
// counts as if it were: any number of guesses sent at once would otherwise
// all be let through before the first of them had failed. The ones that the
// limits have no room for wait their turn, so that a CI's many sign-ins at
// once, with the right password, all get in.
func (t *throttle) begin(ctx context.Context, name string, now func() time.Time) (end func(), wait time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, turnWait)
	defer cancel()
	for {
		wait, freed := t.enter(name, now())
		if wait > 0 {
			return nil, wait
		}
		if freed == nil {
			return func() { t.leave(name) }, 0
		}
		select {
		case <-freed:
		case <-ctx.Done():
			return nil, time.Second
		}
	}
}

// enter counts a password as being checked; or it gives how long the name
// must wait, or what is closed when one being checked is done.
func (t *throttle) enter(name string, now time.Time) (wait time.Duration, freed <-chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if wait := t.left(name, now); wait > 0 {
		return wait, nil
	}
	if len(t.byName[name])+t.trying[name] >= nameFailures || len(t.all)+t.tryingAll >= allFailures {
		if t.freed == nil {
			t.freed = make(chan struct{})
		}
		return 0, t.freed
	}
	if t.trying == nil {
		t.trying = map[string]int{}
	}
	t.trying[name]++
	t.tryingAll++
	return 0, nil
}

func (t *throttle) leave(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.trying[name]--; t.trying[name] <= 0 {
		delete(t.trying, name)
	}
	t.tryingAll--
	if t.freed != nil {
		close(t.freed)
		t.freed = nil
	}
}

const (
	nameFailures = 5
	nameWindow   = 15 * time.Minute
	allFailures  = 30
	allWindow    = time.Minute
)

func recent(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= window {
		i++
	}
	return ts[i:]
}

// wait is how long signing in as name must wait; zero means go ahead.
func (t *throttle) wait(name string, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.left(name, now)
}

func (t *throttle) left(name string, now time.Time) time.Duration {
	t.all = recent(t.all, now, allWindow)
	if len(t.all) >= allFailures {
		return allWindow - now.Sub(t.all[0])
	}
	fails := recent(t.byName[name], now, nameWindow)
	if len(fails) == 0 {
		delete(t.byName, name)
		return 0
	}
	t.byName[name] = fails
	if len(fails) >= nameFailures {
		return nameWindow - now.Sub(fails[0])
	}
	return 0
}

func (t *throttle) failed(name string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byName == nil {
		t.byName = map[string][]time.Time{}
	}
	// Names tried once and never again would stay: sweep them out now
	// and then.
	if len(t.byName) >= maxThrottled {
		for n, fails := range t.byName {
			if len(recent(fails, now, nameWindow)) == 0 {
				delete(t.byName, n)
			}
		}
	}
	t.byName[name] = append(t.byName[name], now)
	t.all = append(t.all, now)
}

// maxThrottled is how many names' failures are kept before the old ones
// are swept out.
const maxThrottled = 1000

func (t *throttle) succeeded(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.byName, name)
}

// accountKey is the account a sign-in is for, however its name was written,
// so that the limits count every spelling together: "EXAMPLE\Ayse" and
// "ayse@example.org" are both "ayse".
func accountKey(name string) string {
	// By upper case first: accounts are found by strings.EqualFold, for
	// which the long s of "adminſ" is an s too.
	name = strings.Map(func(r rune) rune { return unicode.ToLower(unicode.ToUpper(r)) }, strings.TrimSpace(name))
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.Index(name, "@"); i > 0 {
		name = name[:i]
	}
	return name
}
