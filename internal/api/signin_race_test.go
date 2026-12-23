package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/accounts"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// pausedLogin is a sign-in during which something happens, after the account
// was read and before the answer.
type pausedLogin struct {
	next      auth.Login
	meanwhile func()
}

func (l *pausedLogin) Login(ctx context.Context, user, password string) (auth.User, error) {
	u, err := l.next.Login(ctx, user, password)
	if f := l.meanwhile; f != nil {
		f()
	}
	return u, err
}

const accountsAdmin = "admin-token-0123456789"

func accountsServer(t *testing.T) (*Server, *pausedLogin, func(name, password string) (int, string)) {
	t.Helper()
	accts := accounts.New(settings.NewKeeper(context.Background(), settings.Memory{}, nil), []auth.User{{Name: "admin", Role: auth.Admin}})
	slow := &pausedLogin{next: accts}
	s := New(Config{
		AgentTokens: map[string]string{agentTok: "demo"},
		StaleAfter:  time.Minute, MaxPollWait: time.Second, CommandTimeout: time.Second,
		AdminToken: accountsAdmin, Login: slow, Accounts: accts,
	}, store.New("demo"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	return s, slow, func(name, password string) (int, string) {
		rec := do(s, "POST", "/api/v1/login", "", `{"username":"`+name+`","password":"`+password+`"}`)
		var got struct{ Token string }
		json.Unmarshal(rec.Body.Bytes(), &got)
		return rec.Code, got.Token
	}
}

func must(t *testing.T, s *Server, method, path, body string, want int) {
	t.Helper()
	if rec := do(s, method, path, accountsAdmin, body); rec.Code != want {
		t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
	}
}

// Someone whose account an admin changes while their password is being
// checked gets no session with what the account was before.
func TestChangedWhileSigningIn(t *testing.T) {
	const pw = "dogru-parola-1"
	for _, c := range []struct {
		name, method, path, body string
		code                     int
		role                     string
	}{
		{"disabled", "PUT", "/api/v1/users/ali", `{"disabled":true}`, 403, ""},
		{"removed", "DELETE", "/api/v1/users/ali", "", 401, ""},
		{"less", "PUT", "/api/v1/users/ali", `{"grants":["viewer@demo/team-a"]}`, 200, "viewer"},
		{"group", "PUT", "/api/v1/groups/all", `{"members":[]}`, 200, "operator"},
		{"password", "PUT", "/api/v1/users/ali", `{"password":"baska-parola-2"}`, 401, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, slow, login := accountsServer(t)
			must(t, s, "POST", "/api/v1/users", `{"name":"ali","grants":["operator@demo/team-a"],"password":"`+pw+`"}`, 201)
			must(t, s, "POST", "/api/v1/groups", `{"name":"all","grants":["admin@demo"],"members":["ali"]}`, 201)
			if c.name != "group" {
				must(t, s, "DELETE", "/api/v1/groups/all", "", 200)
			}
			slow.meanwhile = func() {
				slow.meanwhile = nil
				must(t, s, c.method, c.path, c.body, 200)
			}
			code, token := login("ali", pw)
			if code != c.code {
				t.Errorf("the sign-in answered %d, want %d", code, c.code)
			}
			if token != "" {
				var me struct{ Role string }
				json.Unmarshal(do(s, "GET", "/api/v1/me", token, "").Body.Bytes(), &me)
				if me.Role != c.role {
					t.Errorf("the session is a %s's, want %q", me.Role, c.role)
				}
			}
		})
	}
	// Changed each time: it says so, rather than going on for ever.
	s, slow, login := accountsServer(t)
	must(t, s, "POST", "/api/v1/users", `{"name":"ali","grants":["viewer"],"password":"`+pw+`"}`, 201)
	n := 0
	slow.meanwhile = func() {
		n++
		must(t, s, "PUT", "/api/v1/users/ali", `{"grants":["`+[]string{"viewer", "operator"}[n%2]+`"]}`, 200)
	}
	if code, token := login("ali", pw); code != 503 || token != "" || n != 3 {
		t.Errorf("changed at each try: %d after %d tries", code, n)
	}
	slow.meanwhile = nil
	if code, _ := login("ali", pw); code != 200 {
		t.Errorf("after it: %d", code)
	}
}

// A change that leaves what someone may do as it was does not sign them out.
func TestSignedOutOnlyByAChange(t *testing.T) {
	const pw = "dogru-parola-1"
	s, _, login := accountsServer(t)
	must(t, s, "POST", "/api/v1/users", `{"name":"ali","grants":["operator@demo/team-a","viewer@demo"],"password":"`+pw+`"}`, 201)
	must(t, s, "POST", "/api/v1/users", `{"name":"veli","grants":["viewer@demo"],"password":"`+pw+`"}`, 201)
	must(t, s, "POST", "/api/v1/groups", `{"name":"ekip","grants":["viewer@demo/team-b"],"members":["ali"]}`, 201)
	in := map[string]string{}
	for _, name := range []string{"ali", "veli"} {
		_, in[name] = login(name, pw)
	}
	alive := func(name string) bool { return do(s, "GET", "/api/v1/me", in[name], "").Code == 200 }
	for _, c := range []struct {
		what, path, body string
		out              string // who is signed out
	}{
		{"a full name", "/api/v1/users/ali", `{"fullName":"Ali Veli","email":"ali@example.org"}`, ""},
		{"the same grants in another order", "/api/v1/users/ali", `{"grants":["viewer@demo","operator@demo/team-a"],"groups":["ekip"],"disabled":false}`, ""},
		{"a group's description", "/api/v1/groups/ekip", `{"description":"Ekip"}`, ""},
		{"a new member", "/api/v1/groups/ekip", `{"members":["ali","veli"]}`, "veli"},
		{"a member less", "/api/v1/groups/ekip", `{"members":["veli"]}`, "ali"},
		{"a group's grants", "/api/v1/groups/ekip", `{"grants":["operator@demo/team-b"]}`, "veli"},
		{"grants", "/api/v1/users/ali", `{"grants":["viewer@demo"]}`, "ali"},
		{"a group", "/api/v1/users/ali", `{"groups":["ekip"]}`, "ali"},
		{"a password", "/api/v1/users/veli", `{"password":"baska-parola-2"}`, "veli"},
		{"disabled", "/api/v1/users/ali", `{"disabled":true}`, "ali"},
	} {
		must(t, s, "PUT", c.path, c.body, 200)
		for name := range in {
			if want := name != c.out; alive(name) != want {
				t.Errorf("%s: %s signed in: %v, want %v", c.what, name, !want, want)
			}
		}
		if c.out != "" && c.what != "a password" && c.what != "disabled" {
			if _, in[c.out] = login(c.out, pw); !alive(c.out) {
				t.Fatalf("%s: %s could not sign in again", c.what, c.out)
			}
		}
		if c.what == "a password" {
			delete(in, "veli")
		}
	}
}
