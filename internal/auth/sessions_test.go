package auth

import (
	"testing"
	"time"
)

// A script that signs in for every call it makes does not fill the server's
// memory: its oldest sessions end, and nobody else's.
func TestSessionsPerUser(t *testing.T) {
	s := NewSessions(time.Hour)
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { at = at.Add(time.Second); return at }
	other, _ := s.Create(User{Name: "ayse"})
	var tokens []string
	for range maxUserSessions + 5 {
		tok, _ := s.Create(User{Name: "Script"})
		tokens = append(tokens, tok)
	}
	if n := len(s.List()); n != maxUserSessions+1 {
		t.Errorf("%d sessions are kept", n)
	}
	if _, ok := s.Lookup(other); !ok {
		t.Error("someone else's session ended")
	}
	for i, tok := range tokens {
		if _, ok := s.Lookup(tok); ok != (i >= 5) {
			t.Errorf("session %d: live %v", i, ok)
		}
	}
}
