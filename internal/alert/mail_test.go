package alert

import (
	"bufio"
	"context"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"
)

// relay is a mail server that takes only plain addresses, knows some of
// them, and may hang up as soon as it has a message.
type relay struct {
	unknown string
	hangsUp bool

	mu   sync.Mutex
	from string
	to   []string
	got  []string
}

func (s *relay) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return ln.Addr().String()
}

func (s *relay) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(text string) { c.Write([]byte(text + "\r\n")) }
	address := func(line string) (string, bool) {
		_, a, _ := strings.Cut(strings.TrimSpace(line), ":<")
		a, _, _ = strings.Cut(a, "> ")
		a = strings.TrimSuffix(a, ">")
		return a, !strings.ContainsAny(a, " <>")
	}
	say("220 relay")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch cmd, _, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(line)), " "); cmd {
		case "EHLO", "HELO":
			say("250 relay")
		case "MAIL", "RCPT":
			a, ok := address(line)
			switch {
			case !ok:
				say("501 5.1.7 bad address syntax")
				continue
			case cmd == "RCPT" && a == s.unknown:
				say("550 5.1.1 no such user here")
				continue
			}
			s.mu.Lock()
			if cmd == "MAIL" {
				s.from, s.to = a, nil
			} else {
				s.to = append(s.to, a)
			}
			s.mu.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go on")
			var msg strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				msg.WriteString(l)
			}
			s.mu.Lock()
			s.got = append(s.got, msg.String())
			s.mu.Unlock()
			say("250 queued")
			if s.hangsUp {
				return
			}
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 what?")
		}
	}
}

func (s *relay) messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

var trouble = Notification{Cluster: "prod", Firing: []Alert{{Kind: "NodeNotReady", Object: "n1", Detail: "NotReady"}}}

// The settings take "Name <address>", as mail programs write it; the relay
// is told the address only.
func TestMailNamesBesideAddresses(t *testing.T) {
	s := &relay{}
	e := Email{Addr: s.start(t), From: "Kartal Gözü <kartal@example.org>", To: []string{"Ayşe <ayse@example.org>", "ops@example.org"}}
	if err := e.Send(context.Background(), trouble); err != nil {
		t.Fatal(err)
	}
	if s.from != "kartal@example.org" || strings.Join(s.to, " ") != "ayse@example.org ops@example.org" {
		t.Errorf("from %q to %q", s.from, s.to)
	}
	m, err := mail.ReadMessage(strings.NewReader(s.messages()[0]))
	if err != nil {
		t.Fatal(err)
	}
	if from, err := m.Header.AddressList("From"); err != nil || from[0].Name != "Kartal Gözü" || from[0].Address != "kartal@example.org" {
		t.Errorf("From: %v %v", from, err)
	}
	if to, err := m.Header.AddressList("To"); err != nil || len(to) != 2 || to[0].Name != "Ayşe" {
		t.Errorf("To: %v %v", to, err)
	}
	head, _, _ := strings.Cut(s.messages()[0], "\r\n\r\n")
	for _, r := range head {
		if r > 126 {
			t.Fatalf("a header that is not ASCII:\n%s", head)
		}
	}
}

// Someone who left does not keep the others from hearing of a problem; who
// was not reached is told, and nobody gets it twice.
func TestMailOneRecipientIsUnknown(t *testing.T) {
	s := &relay{unknown: "gone@example.org"}
	e := Email{Addr: s.start(t), From: "kartal@example.org", To: []string{"gone@example.org", "ops@example.org"}}
	m := NewManager(0, nil, e)
	m.Retry = []time.Duration{time.Millisecond, time.Millisecond}
	m.deliver(e, trouble)
	if n := len(s.messages()); n != 1 || strings.Join(s.to, " ") != "ops@example.org" {
		t.Errorf("%d messages, to %q", n, s.to)
	}
	if d := m.State().Deliveries; len(d) != 1 || !strings.Contains(d[0].Error, "gone@example.org") || !strings.Contains(d[0].Error, "no such user") {
		t.Errorf("the delivery: %+v", d)
	}
	// With nobody to take it, it is not sent.
	e.To = e.To[:1]
	if err := e.Send(context.Background(), trouble); err == nil || len(s.messages()) != 1 {
		t.Errorf("to nobody: %v, %d messages", err, len(s.messages()))
	}
}

// A message the relay took is sent, however the relay says goodbye.
func TestMailRelayHangsUp(t *testing.T) {
	s := &relay{hangsUp: true}
	e := Email{Addr: s.start(t), From: "kartal@example.org", To: []string{"ops@example.org"}}
	m := NewManager(0, nil, e)
	m.Retry = []time.Duration{time.Millisecond, time.Millisecond}
	m.deliver(e, trouble)
	if n := len(s.messages()); n != 1 {
		t.Errorf("sent %d times", n)
	}
	if d := m.State().Deliveries; len(d) != 1 || d[0].Error != "" {
		t.Errorf("the delivery: %+v", d)
	}
}

// Fifty recipients do not fit in one line that every server takes.
func TestMailToManyPeople(t *testing.T) {
	s := &relay{}
	e := Email{Addr: s.start(t), From: "kartal@example.org"}
	for i := range 50 {
		e.To = append(e.To, strings.Repeat("x", i+1)+"@department.example.org")
	}
	if err := e.Send(context.Background(), trouble); err != nil {
		t.Fatal(err)
	}
	msg := s.messages()[0]
	for _, l := range strings.Split(msg, "\r\n") {
		if len(l) > 998 {
			t.Fatalf("a line of %d bytes", len(l))
		}
	}
	m, err := mail.ReadMessage(strings.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	if to, err := m.Header.AddressList("To"); err != nil || len(to) != 50 {
		t.Errorf("%d recipients in the header, %v", len(to), err)
	}
}
