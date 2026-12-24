// Package pg is a deliberately small PostgreSQL client built on the standard
// library. It knows what looking at a server needs: signing in (SCRAM, MD5),
// one statement at a time with text parameters, and answers bounded in rows
// and size. Everything is read as text.
package pg

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Config says where a server is, and who signs in.
type Config struct {
	// Host and Port are where the server listens.
	Host     string
	Port     int
	User     string
	Password string
	Database string
	// TLS is "disable", "prefer" (when empty: encrypted if the server can)
	// or "require". As with libpq's modes of these names, the server's
	// certificate is not checked: inside a cluster it is seldom one that
	// could be.
	TLS string
	// AppName is how the server's own lists name the connection.
	AppName string
	// Dial replaces the network, for tests and the demo.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Error is what the server answered when it refused something.
type Error struct {
	Severity string
	// Code is the SQLSTATE, such as 42501 for a missing privilege.
	Code    string
	Message string
	Detail  string
	Hint    string
}

func (e *Error) Error() string {
	s := e.Message
	if e.Detail != "" {
		s += " (" + e.Detail + ")"
	}
	if e.Code != "" {
		s += " [" + e.Code + "]"
	}
	return s
}

// IsCode tells whether err is the server's, with one of these SQLSTATEs.
func IsCode(err error, codes ...string) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	for _, c := range codes {
		if e.Code == c {
			return true
		}
	}
	return false
}

// Result is what a statement returned.
type Result struct {
	Columns []string
	// Rows are the values as text; nil is NULL.
	Rows [][]*string
	// Truncated says there were more rows, or longer values, than asked for.
	Truncated bool
	// Tag is the statement's own word on what it did, such as "SELECT 5".
	Tag string
}

// Limits bound an answer: rows, the bytes of one value, and the bytes of
// all of them. Zero is the default of each.
type Limits struct {
	Rows, Cell, Bytes int
}

const (
	defaultRows  = 1000
	defaultCell  = 8 << 10
	defaultBytes = 2 << 20
	// maxMessage bounds one message of the server, held whole in memory.
	maxMessage = 8 << 20
	// maxIterations bounds the work a server can ask of a sign-in.
	maxIterations = 1_000_000

	protocolVersion = 3 << 16
	sslRequest      = 80877103
)

// Conn is one connection. It is not for use by several goroutines at once.
type Conn struct {
	c net.Conn
	// raw is the connection below c, whose deadline ends an exchange: c
	// itself is replaced when encryption starts.
	raw    net.Conn
	r      *bufio.Reader
	secure bool
	broken error
	params map[string]string
}

// Connect signs in to a server.
func Connect(ctx context.Context, cfg Config) (*Conn, error) {
	for what, v := range map[string]string{"user": cfg.User, "database": cfg.Database, "password": cfg.Password} {
		if strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("the %s has a zero byte in it", what)
		}
	}
	if cfg.User == "" {
		return nil, errors.New("a user to sign in as is needed")
	}
	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	nc, err := dial(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, err
	}
	c := &Conn{c: nc, raw: nc, params: map[string]string{}}
	err = c.under(ctx, func() error { return c.start(ctx, cfg) })
	if err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}

// under runs an exchange that ends with ctx: a connection whose exchange
// was cut short is not used again.
func (c *Conn) under(ctx context.Context, f func() error) error {
	if c.broken != nil {
		return c.broken
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.raw.SetDeadline(time.Unix(1, 0)) })
	err := f()
	if !stop() {
		c.broken = context.Cause(ctx)
		if err == nil {
			return nil
		}
		return fmt.Errorf("the database did not answer in time: %w", context.Cause(ctx))
	}
	return err
}

func (c *Conn) start(ctx context.Context, cfg Config) error {
	switch cfg.TLS {
	case "disable":
	case "", "prefer", "require":
		if err := c.startTLS(ctx, cfg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown TLS mode %q", cfg.TLS)
	}
	c.r = bufio.NewReaderSize(c.c, 16<<10)

	body := binary.BigEndian.AppendUint32(nil, protocolVersion)
	add := func(k, v string) {
		if v != "" {
			body = append(append(append(append(body, k...), 0), v...), 0)
		}
	}
	add("user", cfg.User)
	add("database", cfg.Database)
	add("client_encoding", "UTF8")
	add("application_name", cfg.AppName)
	body = append(body, 0)
	if _, err := c.c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...)); err != nil {
		return err
	}
	return c.signIn(cfg)
}

// startTLS asks the server to encrypt. Its answer is read from the
// connection itself, one byte: whatever came with it in the clear would
// otherwise be taken for what the encrypted connection says.
func (c *Conn) startTLS(ctx context.Context, cfg Config) error {
	msg := binary.BigEndian.AppendUint32(nil, 8)
	msg = binary.BigEndian.AppendUint32(msg, sslRequest)
	if _, err := c.c.Write(msg); err != nil {
		return err
	}
	var answer [1]byte
	if _, err := io.ReadFull(c.c, answer[:]); err != nil {
		return fmt.Errorf("the server closed the connection: is it PostgreSQL? (%w)", err)
	}
	switch answer[0] {
	case 'S':
		// Not checked, as said at Config.TLS.
		tc := tls.Client(c.c, &tls.Config{ServerName: cfg.Host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("the encrypted connection could not start: %w", err)
		}
		c.c, c.secure = tc, true
		return nil
	case 'N':
		if cfg.TLS == "require" {
			return errors.New("the server does not encrypt its connections, and this one must be encrypted")
		}
		return nil
	}
	return errors.New("what answers there is not a PostgreSQL server")
}

func (c *Conn) signIn(cfg Config) error {
	var sc *scram
	for {
		kind, body, err := c.read()
		if err != nil {
			return err
		}
		switch kind {
		case 'E':
			return readError(body)
		case 'R':
			if len(body) < 4 {
				return errBroken
			}
			method, rest := binary.BigEndian.Uint32(body), body[4:]
			switch method {
			case 0:
				if sc != nil && !sc.verified {
					return errors.New("the server let us in without proving it knows the password")
				}
			case 3:
				if !c.secure {
					return errors.New("the server asks for the password in the clear over a connection that is not encrypted: not sent")
				}
				if err := c.send('p', append([]byte(cfg.Password), 0)); err != nil {
					return err
				}
			case 5:
				if len(rest) < 4 {
					return errBroken
				}
				if err := c.send('p', append([]byte(md5Password(cfg.User, cfg.Password, rest[:4])), 0)); err != nil {
					return err
				}
			case 10:
				if !strings.Contains("\x00"+string(rest), "\x00SCRAM-SHA-256\x00") {
					return errors.New("the server offers no way to sign in that is known here (SCRAM-SHA-256)")
				}
				if sc, err = newScram(cfg.Password, ""); err != nil {
					return err
				}
				first := []byte(sc.first())
				msg := append([]byte("SCRAM-SHA-256"), 0)
				msg = binary.BigEndian.AppendUint32(msg, uint32(len(first)))
				if err := c.send('p', append(msg, first...)); err != nil {
					return err
				}
			case 11:
				if sc == nil {
					return errBroken
				}
				final, err := sc.final(string(rest))
				if err != nil {
					return err
				}
				if err := c.send('p', []byte(final)); err != nil {
					return err
				}
			case 12:
				if sc == nil {
					return errBroken
				}
				if err := sc.verify(string(rest)); err != nil {
					return err
				}
			default:
				return fmt.Errorf("the server asks for a way to sign in that is not known here (%d)", method)
			}
		case 'S':
			if parts := strings.SplitN(string(body), "\x00", 3); len(parts) == 3 {
				c.params[parts[0]] = parts[1]
			}
		case 'Z':
			return nil
		case 'K', 'N', 'v':
		default:
			return errBroken
		}
	}
}

// md5Password is the answer to an MD5 sign-in.
func md5Password(user, password string, salt []byte) string {
	inner := md5.Sum([]byte(password + user))
	outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...))
	return "md5" + hex.EncodeToString(outer[:])
}

// Param is a setting the server tells of itself, such as server_version.
func (c *Conn) Param(name string) string { return c.params[name] }

// Encrypted tells whether the connection is.
func (c *Conn) Encrypted() bool { return c.secure }

// Close says goodbye and closes the connection.
func (c *Conn) Close() {
	if c.broken == nil {
		c.c.SetDeadline(time.Now().Add(time.Second))
		c.send('X', nil)
	}
	c.c.Close()
	c.broken = net.ErrClosed
}

var errBroken = errors.New("the server's answer cannot be understood: is it PostgreSQL?")

func (c *Conn) send(kind byte, body []byte) error {
	_, err := c.c.Write(message(nil, kind, body))
	return err
}

func message(to []byte, kind byte, body []byte) []byte {
	to = append(to, kind)
	to = binary.BigEndian.AppendUint32(to, uint32(len(body)+4))
	return append(to, body...)
}

func (c *Conn) read() (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("the server closed the connection")
		}
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	if n < 4 {
		return 0, nil, errBroken
	}
	if n-4 > maxMessage {
		return 0, nil, fmt.Errorf("one row is larger than %d MiB: ask for less of it", maxMessage>>20)
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return 0, nil, err
	}
	return head[0], body, nil
}

func readError(body []byte) error {
	e := &Error{}
	for len(body) > 1 && body[0] != 0 {
		i := bytes.IndexByte(body[1:], 0)
		if i < 0 {
			break
		}
		v := strings.ToValidUTF8(string(body[1:1+i]), "�")
		switch body[0] {
		case 'S':
			e.Severity = v
		case 'C':
			e.Code = v
		case 'M':
			e.Message = v
		case 'D':
			e.Detail = v
		case 'H':
			e.Hint = v
		}
		body = body[2+i:]
	}
	if e.Message == "" {
		e.Message = "the server refused without saying why"
	}
	return e
}

// Exec runs statements without parameters, several at once if need be, and
// drops what they return: BEGIN, SET LOCAL, ROLLBACK. Nothing that people
// typed may be part of them.
func (c *Conn) Exec(ctx context.Context, sql string) error {
	return c.under(ctx, func() error {
		if err := c.send('Q', append([]byte(sql), 0)); err != nil {
			return c.fail(err)
		}
		return c.finish(func(kind byte, body []byte) error { return nil })
	})
}

// Query runs exactly one statement, with text parameters ($1, $2 ...). A
// second statement in it is refused by the server, so what people typed
// cannot end the transaction it runs in and go on after.
func (c *Conn) Query(ctx context.Context, lim Limits, sql string, args ...string) (*Result, error) {
	if strings.ContainsRune(sql, 0) {
		return nil, errors.New("the statement has a zero byte in it")
	}
	if lim.Rows <= 0 {
		lim.Rows = defaultRows
	}
	if lim.Cell <= 0 {
		lim.Cell = defaultCell
	}
	if lim.Bytes <= 0 {
		lim.Bytes = defaultBytes
	}
	res := &Result{}
	err := c.under(ctx, func() error {
		// Parse, Bind, Describe, Execute and Sync, all sent at once.
		parse := append(append([]byte{0}, sql...), 0)
		parse = append(parse, 0, 0)
		bind := []byte{0, 0, 0, 0}
		bind = binary.BigEndian.AppendUint16(bind, uint16(len(args)))
		for _, a := range args {
			bind = binary.BigEndian.AppendUint32(bind, uint32(len(a)))
			bind = append(bind, a...)
		}
		bind = append(bind, 0, 0)
		execute := binary.BigEndian.AppendUint32([]byte{0}, uint32(lim.Rows+1))
		msg := message(nil, 'P', parse)
		msg = message(msg, 'B', bind)
		msg = message(msg, 'D', []byte{'P', 0})
		msg = message(msg, 'E', execute)
		msg = message(msg, 'S', nil)
		if _, err := c.c.Write(msg); err != nil {
			return c.fail(err)
		}
		size := 0
		return c.finish(func(kind byte, body []byte) error {
			switch kind {
			case 'T':
				cols, err := columns(body)
				if err != nil {
					return err
				}
				res.Columns = cols
			case 'D':
				if len(res.Rows) >= lim.Rows || size > lim.Bytes {
					res.Truncated = true
					return nil
				}
				row, n, cut, err := values(body, lim.Cell)
				if err != nil {
					return err
				}
				if len(row) != len(res.Columns) {
					return errBroken
				}
				size += n
				res.Rows, res.Truncated = append(res.Rows, row), res.Truncated || cut
			case 'C':
				res.Tag = strings.TrimRight(string(body), "\x00")
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// fail marks the connection as not to be used again.
func (c *Conn) fail(err error) error {
	c.broken = err
	return err
}

// finish reads the answers to what was sent until the server is ready for
// more, and returns the first error it told of.
func (c *Conn) finish(each func(kind byte, body []byte) error) error {
	var refused error
	for {
		kind, body, err := c.read()
		if err != nil {
			// A server that ends the connection says why first.
			if c.fail(err); refused != nil {
				return refused
			}
			return err
		}
		switch kind {
		case 'Z':
			return refused
		case 'E':
			if refused == nil {
				refused = readError(body)
			}
		case 'G', 'H', 'W':
			// COPY, whose data would follow, in or out.
			return c.fail(errors.New("COPY cannot be run here"))
		case 'S', 'N', 'A', 'K', '1', '2', 'n', 's', 'I':
		case 'T', 'D', 'C':
			if refused != nil {
				continue
			}
			if err := each(kind, body); err != nil {
				return c.fail(err)
			}
		default:
			return c.fail(errBroken)
		}
	}
}

func columns(body []byte) ([]string, error) {
	if len(body) < 2 {
		return nil, errBroken
	}
	n := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	out := make([]string, 0, n)
	for range n {
		i := bytes.IndexByte(body, 0)
		if i < 0 || len(body) < i+19 {
			return nil, errBroken
		}
		out = append(out, strings.ToValidUTF8(string(body[:i]), "�"))
		body = body[i+19:]
	}
	return out, nil
}

// values reads a row, each value cut to cell bytes, and tells how many
// bytes it kept and whether it cut any.
func values(body []byte, cell int) (row []*string, size int, cut bool, err error) {
	if len(body) < 2 {
		return nil, 0, false, errBroken
	}
	n := int(binary.BigEndian.Uint16(body))
	body = body[2:]
	row = make([]*string, n)
	for i := range n {
		if len(body) < 4 {
			return nil, 0, false, errBroken
		}
		l := int32(binary.BigEndian.Uint32(body))
		body = body[4:]
		if l < 0 {
			continue
		}
		if int(l) > len(body) {
			return nil, 0, false, errBroken
		}
		v := body[:l]
		body = body[l:]
		if len(v) > cell {
			v, cut = v[:cell], true
		}
		s := strings.ToValidUTF8(string(v), "")
		size += len(s)
		row[i] = &s
	}
	return row, size, cut, nil
}
