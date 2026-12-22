// Package pgtest is a small server that speaks PostgreSQL's protocol, for
// the tests of what talks to one and for the demo: it signs people in as
// told and answers statements from a function.
package pgtest

import (
	"bufio"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
)

// Reply is what a statement returns: rows, or an error with its SQLSTATE.
type Reply struct {
	Columns []string
	Rows    [][]any // string, or nil for NULL
	Tag     string
	Error   string
	Code    string
	// Raw is sent as it is, instead of an answer.
	Raw []byte
}

// Server is the server.
type Server struct {
	User, Password string
	// Auth is "trust", "password", "md5" or "scram" (when empty).
	Auth string
	// TLS, when set, lets connections be encrypted.
	TLS *tls.Config
	// WrongSignature makes the server fail to prove that it knows the
	// password; SkipSignature lets the client in without trying to.
	WrongSignature, SkipSignature bool
	// Answer answers one statement; simple says it came without
	// parameters, as several at once may.
	Answer func(sql string, args []string, simple bool) Reply

	mu  sync.Mutex
	log []string
}

// Log is every statement run, in order.
func (s *Server) Log() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.log...)
}

// Serve answers connections until the listener is closed.
func (s *Server) Serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.Handle(c)
	}
}

// Start listens on a port of this machine, and returns its number.
func (s *Server) Start() (host string, port int, stop func(), err error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", 0, nil, err
	}
	go s.Serve(l)
	a := l.Addr().(*net.TCPAddr)
	return "127.0.0.1", a.Port, func() { l.Close() }, nil
}

type session struct {
	*Server
	c      net.Conn
	r      *bufio.Reader
	failed bool // a statement failed: what follows is skipped until Sync
}

// Handle speaks with one client until it leaves.
func (s *Server) Handle(c net.Conn) {
	defer func() { c.Close() }()
	x := &session{Server: s, c: c, r: bufio.NewReader(c)}
	for {
		var head [4]byte
		if _, err := io.ReadFull(x.r, head[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(head[:])
		if n < 8 || n > 10000 {
			return
		}
		body := make([]byte, n-4)
		if _, err := io.ReadFull(x.r, body); err != nil {
			return
		}
		if binary.BigEndian.Uint32(body) == 80877103 {
			if s.TLS == nil {
				c.Write([]byte{'N'})
				continue
			}
			c.Write([]byte{'S'})
			t := tls.Server(c, s.TLS)
			c, x.c, x.r = t, t, bufio.NewReader(t)
			continue
		}
		user := ""
		fields := strings.Split(string(body[4:]), "\x00")
		for i := 0; i+1 < len(fields); i += 2 {
			if fields[i] == "user" {
				user = fields[i+1]
			}
		}
		if !x.signIn(user) {
			x.fail("28P01", `password authentication failed for user "`+user+`"`)
			return
		}
		break
	}
	x.send('R', []byte{0, 0, 0, 0})
	x.send('S', []byte("server_version\x0016.4\x00"))
	x.send('K', make([]byte, 8))
	x.ready()
	x.run()
}

func (x *session) send(kind byte, body []byte) {
	msg := binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(body)+4))
	x.c.Write(append(msg, body...))
}

func (x *session) ready() { x.send('Z', []byte{'I'}) }

func (x *session) fail(code, message string) {
	x.failed = true
	x.send('E', []byte("SERROR\x00C"+code+"\x00M"+message+"\x00\x00"))
}

func (x *session) read() (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(x.r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n < 4 || n > 16<<20 {
		return 0, nil, errors.New("bad length")
	}
	body := make([]byte, n-4)
	_, err := io.ReadFull(x.r, body)
	return head[0], body, err
}

func (x *session) password() (string, bool) {
	kind, body, err := x.read()
	return strings.TrimSuffix(string(body), "\x00"), err == nil && kind == 'p'
}

func (x *session) signIn(user string) bool {
	switch x.Auth {
	case "trust":
		return true
	case "password":
		x.send('R', []byte{0, 0, 0, 3})
		p, ok := x.password()
		return ok && user == x.User && p == x.Password
	case "md5":
		salt := []byte{1, 2, 3, 4}
		x.send('R', append([]byte{0, 0, 0, 5}, salt...))
		p, ok := x.password()
		in := md5.Sum([]byte(x.Password + x.User))
		out := md5.Sum(append([]byte(hex.EncodeToString(in[:])), salt...))
		return ok && user == x.User && p == "md5"+hex.EncodeToString(out[:])
	}
	return x.scram(user)
}

func sum(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (x *session) scram(user string) bool {
	x.send('R', []byte("\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"))
	first, ok := x.password()
	_, bare, found := strings.Cut(first, "n,,")
	if !ok || !strings.HasPrefix(first, "SCRAM-SHA-256\x00") || !found {
		return false
	}
	salt, more := make([]byte, 16), make([]byte, 9)
	rand.Read(salt)
	rand.Read(more)
	const rounds = 4096
	_, clientNonce, _ := strings.Cut(bare, "r=")
	nonce := clientNonce + base64.StdEncoding.EncodeToString(more)
	challenge := "r=" + nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"
	x.send('R', append([]byte{0, 0, 0, 11}, challenge...))
	final, ok := x.password()
	without, proof64, found := strings.Cut(final, ",p=")
	if !ok || !found || without != "c=biws,r="+nonce {
		return false
	}
	u := sum([]byte(x.Password), string(salt)+"\x00\x00\x00\x01")
	salted := append([]byte(nil), u...)
	for i := 1; i < rounds; i++ {
		u = sum([]byte(x.Password), string(u))
		for j := range salted {
			salted[j] ^= u[j]
		}
	}
	auth := bare + "," + challenge + "," + without
	proof, err := base64.StdEncoding.DecodeString(proof64)
	stored := sha256.Sum256(sum(salted, "Client Key"))
	want := sum(stored[:], auth)
	if err != nil || len(proof) != len(want) || user != x.User {
		return false
	}
	for i := range proof {
		proof[i] ^= want[i]
	}
	if sha256.Sum256(proof) != stored {
		return false
	}
	if x.SkipSignature {
		return true
	}
	signature := sum(sum(salted, "Server Key"), auth)
	if x.WrongSignature {
		signature[0] ^= 1
	}
	x.send('R', append([]byte{0, 0, 0, 12}, "v="+base64.StdEncoding.EncodeToString(signature)...))
	return true
}

func (x *session) note(sql string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.log = append(x.log, sql)
}

func (x *session) run() {
	var sql string
	var args []string
	var reply Reply
	for {
		kind, body, err := x.read()
		if err != nil || kind == 'X' {
			return
		}
		if x.failed && kind != 'S' {
			continue
		}
		switch kind {
		case 'Q':
			sql = strings.TrimSuffix(string(body), "\x00")
			x.note(sql)
			if r := x.Answer(sql, nil, true); r.Error != "" {
				x.fail(r.Code, r.Error)
				x.failed = false
			} else {
				x.send('C', []byte(r.Tag+"\x00"))
			}
			x.ready()
		case 'P':
			sql = strings.SplitN(string(body[1:]), "\x00", 2)[0]
			x.send('1', nil)
		case 'B':
			args = nil
			b := body[4:]
			n := int(binary.BigEndian.Uint16(b))
			b = b[2:]
			for range n {
				l := int(binary.BigEndian.Uint32(b))
				args = append(args, string(b[4:4+l]))
				b = b[4+l:]
			}
			x.send('2', nil)
		case 'D':
			x.note(sql)
			reply = x.Answer(sql, args, false)
			switch {
			case reply.Raw != nil:
				x.c.Write(reply.Raw)
				return
			case reply.Error != "":
				x.fail(reply.Code, reply.Error)
			case reply.Columns == nil:
				x.send('n', nil)
			default:
				t := binary.BigEndian.AppendUint16(nil, uint16(len(reply.Columns)))
				for _, c := range reply.Columns {
					t = append(append(append(t, c...), 0), make([]byte, 18)...)
				}
				x.send('T', t)
			}
		case 'E':
			most := int(binary.BigEndian.Uint32(body[1:]))
			cut := false
			for i, row := range reply.Rows {
				if most > 0 && i == most {
					cut = true
					break
				}
				d := binary.BigEndian.AppendUint16(nil, uint16(len(row)))
				for _, v := range row {
					if v == nil {
						d = binary.BigEndian.AppendUint32(d, 0xffffffff)
						continue
					}
					s := v.(string)
					d = append(binary.BigEndian.AppendUint32(d, uint32(len(s))), s...)
				}
				x.send('D', d)
			}
			if cut {
				x.send('s', nil)
			} else {
				x.send('C', []byte(reply.Tag+"\x00"))
			}
		case 'S':
			x.failed = false
			x.ready()
		default:
			return
		}
	}
}
