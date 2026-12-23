package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrInvalidCredentials is a wrong name or password; which of the two
	// is not told.
	ErrInvalidCredentials = errors.New("wrong user name or password")
	// ErrNoAccess is someone the directory knows but no rule lets in.
	ErrNoAccess = errors.New("your account is in none of the groups allowed to use Kartal Gözü")
	// ErrDisabled is an account an admin turned off in the UI.
	ErrDisabled = errors.New("your account is disabled; ask an admin to turn it back on")
)

// Sessions are sign-ins made with a password: each gets a random token
// that stands for the user until it expires or the user signs out. They
// live in memory, so a restarted server asks everyone to sign in again.
type Sessions struct {
	ttl time.Duration
	now func() time.Time
	mu  sync.Mutex
	all map[string]session
	// signing are the sign-ins under way; see SigningIn.
	signing map[*SignIn]struct{}
}

type session struct {
	user    User
	created time.Time
	expires time.Time
}

// SessionInfo is a live session as admins see it: never the token, only an
// ID derived from it, enough to end that one session.
type SessionInfo struct {
	ID        string    `json:"id"`
	User      string    `json:"user"`
	Role      string    `json:"role"`
	Grants    []string  `json:"grants"`
	Directory bool      `json:"directory"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
}

// SessionID is the ID admins see for a session token.
func SessionID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// sessionPrefix marks session tokens, so they are easy to tell from the
// tokens in KARTAL_USERS.
const sessionPrefix = "kgs_"

func NewSessions(ttl time.Duration) *Sessions {
	return &Sessions{ttl: ttl, now: time.Now, all: map[string]session{}}
}

// SignIn is a sign-in under way: from before the password is checked, which
// takes a while, until there is a session. A user whose sessions are ended
// meanwhile, as their account was disabled or their role changed, must not
// get one from what was read before.
type SignIn struct {
	s     *Sessions
	ended []func(User) bool
}

// SigningIn is called before a name and password are checked; Done is
// called once the sign-in is over, whatever came of it.
func (s *Sessions) SigningIn() *SignIn {
	in := &SignIn{s: s}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signing == nil {
		s.signing = map[*SignIn]struct{}{}
	}
	s.signing[in] = struct{}{}
	return in
}

// Create starts a session for u, unless theirs were ended since the
// sign-in began or was last refused one: the password must then be checked
// again.
func (in *SignIn) Create(u User) (token string, expires time.Time, ok bool) {
	in.s.mu.Lock()
	defer in.s.mu.Unlock()
	ended := in.ended
	in.ended = nil
	for _, of := range ended {
		if of(u) {
			return "", time.Time{}, false
		}
	}
	token, expires = in.s.create(u)
	return token, expires, true
}

// Done ends the sign-in.
func (in *SignIn) Done() {
	in.s.mu.Lock()
	defer in.s.mu.Unlock()
	delete(in.s.signing, in)
}

// end signs out the sessions f picks, but the one of keep, and notes it for
// the sign-ins under way; the lock is held.
func (s *Sessions) end(f func(User) bool, keep string) int {
	for in := range s.signing {
		in.ended = append(in.ended, f)
	}
	n := 0
	for t, ses := range s.all {
		if t != keep && f(ses.user) {
			delete(s.all, t)
			n++
		}
	}
	return n
}

func named(name string) func(User) bool {
	return func(u User) bool { return strings.EqualFold(u.Name, name) }
}

// Create starts a session for u.
func (s *Sessions) Create(u User) (string, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.create(u)
}

func (s *Sessions) create(u User) (string, time.Time) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token := sessionPrefix + hex.EncodeToString(b)
	now := s.now()
	expires := now.Add(s.ttl)
	var own []string
	for t, ses := range s.all {
		switch {
		case now.After(ses.expires):
			delete(s.all, t)
		case strings.EqualFold(ses.user.Name, u.Name):
			own = append(own, t)
		}
	}
	if over := len(own) - maxUserSessions + 1; over > 0 {
		sort.Slice(own, func(i, j int) bool { return s.all[own[i]].created.Before(s.all[own[j]].created) })
		for _, t := range own[:over] {
			delete(s.all, t)
		}
	}
	s.all[token] = session{user: u, created: now, expires: expires}
	return token, expires
}

// maxUserSessions is how many sessions a user may have: a script that
// signs in for every call it makes ends its oldest ones, rather than
// filling the server's memory and the admins' list until they expire.
const maxUserSessions = 100

// List returns the live sessions, the newest first.
func (s *Sessions) List() []SessionInfo {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SessionInfo, 0, len(s.all))
	for t, ses := range s.all {
		if now.After(ses.expires) {
			continue
		}
		grants := []string{}
		for _, g := range ses.user.grants() {
			grants = append(grants, g.String())
		}
		out = append(out, SessionInfo{ID: SessionID(t), User: ses.user.Name, Role: ses.user.Role.String(), Grants: grants,
			Directory: ses.user.Directory != nil, Created: ses.created.UTC(), Expires: ses.expires.UTC()})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.After(out[j].Created)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// EndID signs out the session with an ID from List; it returns its user.
func (s *Sessions) EndID(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for t, ses := range s.all {
		if SessionID(t) == id {
			delete(s.all, t)
			return ses.user.Name, true
		}
	}
	return "", false
}

// EndWhere signs out every session whose user f picks, as when a group
// they are in changes; it returns how many there were.
func (s *Sessions) EndWhere(f func(User) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end(f, "")
}

// Lookup returns the user of a live session. A token is 256 random bits,
// so looking it up in a map gives nothing away.
func (s *Sessions) Lookup(token string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ses, ok := s.all[token]
	if !ok {
		return User{}, false
	}
	if s.now().After(ses.expires) {
		delete(s.all, token)
		return User{}, false
	}
	return ses.user, true
}

// End signs a session out; it reports whether there was one.
func (s *Sessions) End(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.all[token]
	delete(s.all, token)
	return ok
}

// EndUser signs every session of a user out, as when their account goes or
// their role changes; it returns how many there were.
func (s *Sessions) EndUser(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end(named(name), "")
}

// EndOthers signs a user's sessions out but the one of keep, as when they
// changed their own password and a session someone else holds must end.
func (s *Sessions) EndOthers(name, keep string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end(named(name), keep)
}
