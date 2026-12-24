package pg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/pg/pgtest"
)

// The example of RFC 7677.
func TestScramExample(t *testing.T) {
	s, err := newScram("pencil", "rOprNGfwEbeRWgbNEkqO")
	if err != nil {
		t.Fatal(err)
	}
	s.bare = "n=user,r=rOprNGfwEbeRWgbNEkqO"
	got, err := s.final("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
	if err != nil {
		t.Fatal(err)
	}
	if want := "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="; got != want {
		t.Errorf("final = %s\nwant    %s", got, want)
	}
	if err := s.verify("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="); err != nil {
		t.Error(err)
	}
	if err := s.verify("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95H4="); err == nil {
		t.Error("a wrong signature was taken")
	}
}

func TestScramRefuses(t *testing.T) {
	for _, challenge := range []string{
		"", "r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", // not our nonce
		"r=mine,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", // nothing added to it
		"r=mineX,s=,i=4096", "r=mineX,s=!,i=4096", "r=mineX,s=W22Z,i=0", "r=mineX,s=W22Z,i=2000000000",
	} {
		s, _ := newScram("p", "mine")
		if _, err := s.final(challenge); err == nil {
			t.Errorf("%q was taken", challenge)
		}
	}
}

func start(t *testing.T, s *pgtest.Server) Config {
	t.Helper()
	if s.Answer == nil {
		s.Answer = func(string, []string, bool) pgtest.Reply { return pgtest.Reply{Tag: "OK"} }
	}
	host, port, stop, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return Config{Host: host, Port: port, User: s.User, Password: s.Password, Database: "shop"}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func selfSigned(t *testing.T) *tls.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestSignIn(t *testing.T) {
	for _, auth := range []string{"scram", "md5", "trust", "password"} {
		for _, encrypted := range []bool{false, true} {
			s := &pgtest.Server{User: "kartal", Password: "pa ss", Auth: auth}
			if encrypted {
				s.TLS = selfSigned(t)
			}
			cfg := start(t, s)
			c, err := Connect(ctx(t), cfg)
			// A password in the clear goes over an encrypted connection only.
			if auth == "password" && !encrypted {
				if err == nil || !strings.Contains(err.Error(), "not encrypted") {
					t.Errorf("a password in the clear: %v", err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s (encrypted %t): %v", auth, encrypted, err)
				continue
			}
			if c.Encrypted() != encrypted || c.Param("server_version") != "16.4" {
				t.Errorf("%s: encrypted %t, version %q", auth, c.Encrypted(), c.Param("server_version"))
			}
			c.Close()
			if auth == "trust" {
				continue
			}
			cfg.Password = "wrong"
			if _, err := Connect(ctx(t), cfg); !IsCode(err, "28P01") {
				t.Errorf("%s with a wrong password: %v", auth, err)
			}
		}
	}
}

func TestSignInToTheWrongServer(t *testing.T) {
	cfg := start(t, &pgtest.Server{User: "u", Password: "p", WrongSignature: true})
	if _, err := Connect(ctx(t), cfg); err == nil || !strings.Contains(err.Error(), "prove") {
		t.Errorf("a server that does not know the password: %v", err)
	}
	cfg = start(t, &pgtest.Server{User: "u", Password: "p", SkipSignature: true})
	if _, err := Connect(ctx(t), cfg); err == nil || !strings.Contains(err.Error(), "prov") {
		t.Errorf("a server that proves nothing: %v", err)
	}
	cfg = start(t, &pgtest.Server{User: "u", Password: "p"})
	cfg.TLS = "require"
	if _, err := Connect(ctx(t), cfg); err == nil || !strings.Contains(err.Error(), "must be encrypted") {
		t.Errorf("require without encryption: %v", err)
	}
}

func TestNotPostgres(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	for _, mode := range []string{"prefer", "disable"} {
		if _, err := Connect(ctx(t), Config{Host: "127.0.0.1", Port: a.Port, User: "u", TLS: mode}); err == nil {
			t.Error(mode, "took a web server for a database")
		}
	}
}

func TestQuery(t *testing.T) {
	long := strings.Repeat("ş", 100)
	s := &pgtest.Server{User: "u", Password: "p", Answer: func(sql string, args []string, simple bool) pgtest.Reply {
		switch sql {
		case "select $1, $2":
			return pgtest.Reply{Columns: []string{"a", "b"}, Rows: [][]any{{args[0], nil}, {args[1], ""}}, Tag: "SELECT 2"}
		case "many":
			r := pgtest.Reply{Columns: []string{"n"}, Tag: "SELECT 50"}
			for range 50 {
				r.Rows = append(r.Rows, []any{"x"})
			}
			return r
		case "long":
			return pgtest.Reply{Columns: []string{"n"}, Rows: [][]any{{long}}, Tag: "SELECT 1"}
		case "bad":
			return pgtest.Reply{Error: "permission denied for table t", Code: "42501"}
		}
		return pgtest.Reply{Tag: "OK"}
	}}
	c, err := Connect(ctx(t), start(t, s))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := c.Query(ctx(t), Limits{}, "select $1, $2", "it's", "two")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Rows) != 2 || *r.Rows[0][0] != "it's" || r.Rows[0][1] != nil || *r.Rows[1][1] != "" || r.Truncated || r.Tag != "SELECT 2" {
		t.Errorf("%+v", r)
	}
	// As many rows as asked for are not cut; one more is.
	if r, err = c.Query(ctx(t), Limits{Rows: 50}, "many"); err != nil || len(r.Rows) != 50 || r.Truncated {
		t.Errorf("50 of 50: %d rows, truncated %t, %v", len(r.Rows), r.Truncated, err)
	}
	if r, err = c.Query(ctx(t), Limits{Rows: 49}, "many"); err != nil || len(r.Rows) != 49 || !r.Truncated {
		t.Errorf("49 of 50: %d rows, truncated %t, %v", len(r.Rows), r.Truncated, err)
	}
	if r, err = c.Query(ctx(t), Limits{Bytes: 5}, "many"); err != nil || len(r.Rows) > 7 || !r.Truncated {
		t.Errorf("5 bytes of 50: %d rows, truncated %t, %v", len(r.Rows), r.Truncated, err)
	}
	// Cut between letters, not within one.
	if r, err = c.Query(ctx(t), Limits{Cell: 21}, "long"); err != nil || *r.Rows[0][0] != strings.Repeat("ş", 10) || !r.Truncated {
		t.Errorf("a long value: %+v, %v", r, err)
	}
	// The connection goes on after a statement that failed.
	if _, err = c.Query(ctx(t), Limits{}, "bad"); !IsCode(err, "42501") {
		t.Errorf("bad: %v", err)
	}
	if err := c.Exec(ctx(t), "begin; set"); err != nil {
		t.Error(err)
	}
	if _, err = c.Query(ctx(t), Limits{}, "select 1\x00; drop"); err == nil {
		t.Error("a zero byte was sent")
	}
}

func TestBrokenAnswers(t *testing.T) {
	msg := func(kind byte, body string) string { return string(message(nil, kind, []byte(body))) }
	for name, raw := range map[string]string{
		"length below 4": "D\x00\x00\x00\x01",
		"huge length":    "D\x7f\xff\xff\xff",
		"cut columns":    msg('T', "\x00\x02a\x00"),
		"cut row":        msg('T', "\x00\x01a\x00"+strings.Repeat("\x00", 18)) + msg('D', "\x00\x01\x00\x00\x00\x09ab"),
		"other columns":  msg('T', "\x00\x01a\x00"+strings.Repeat("\x00", 18)) + msg('D', "\x00\x00"),
		"copy":           msg('H', "\x00\x00\x00"),
		"unknown":        msg('?', ""),
		"nothing":        "",
	} {
		s := &pgtest.Server{User: "u", Password: "p", Answer: func(string, []string, bool) pgtest.Reply {
			return pgtest.Reply{Raw: []byte(raw)}
		}}
		c, err := Connect(ctx(t), start(t, s))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Query(ctx(t), Limits{}, "select"); err == nil {
			t.Errorf("%s: taken", name)
		}
		// What is left of the answer must not be read as the next one's.
		if _, err := c.Query(ctx(t), Limits{}, "select"); err == nil {
			t.Errorf("%s: the connection was used again", name)
		}
		c.Close()
	}
}

func TestTimeout(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	s := &pgtest.Server{User: "u", Password: "p", Answer: func(string, []string, bool) pgtest.Reply {
		<-hold
		return pgtest.Reply{}
	}}
	c, err := Connect(ctx(t), start(t, s))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Query(short, Limits{}, "select"); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Errorf("a database that does not answer: %v", err)
	}
	if _, err := c.Query(ctx(t), Limits{}, "select"); err == nil {
		t.Error("the connection was used again")
	}
}

// A server that ends the connection (it is stopped, or an admin ended the
// session) says why before it does.
func TestWhyTheServerLeft(t *testing.T) {
	why := "SFATAL\x00C57P01\x00Mterminating connection due to administrator command\x00\x00"
	s := &pgtest.Server{User: "u", Password: "p", Answer: func(string, []string, bool) pgtest.Reply {
		return pgtest.Reply{Raw: message(nil, 'E', []byte(why))}
	}}
	c, err := Connect(ctx(t), start(t, s))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Query(ctx(t), Limits{}, "select"); !IsCode(err, "57P01") {
		t.Errorf("the server's own words were lost: %v", err)
	}
	if _, err := c.Query(ctx(t), Limits{}, "select"); err == nil {
		t.Error("the connection was used again")
	}
}
