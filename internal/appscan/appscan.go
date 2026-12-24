// Package appscan scans a web app from the outside, as a browser and as the
// users whose tokens it is given would see it: what it lays open (files
// such as .env or .git, error details, secrets in its pages and answers),
// how it protects its pages (headers, cookies, certificates, CORS), and
// whether what needs signing in does. Active checks, asked for apart, send
// made-up input: a harmless marker, a quote, an address of the reserved
// .invalid domain, and changed tokens.
//
// It asks with GET and HEAD alone, at a bounded pace and number, within
// the app's address, and never for what looks like signing out or
// deleting. What it reports holds no token it was given, and secrets only
// masked.
package appscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

const (
	// DefaultRequests and DefaultPerSecond bound a scan unless told
	// otherwise; MaxRequests and MaxPerSecond bound what can be told.
	DefaultRequests  = 400
	DefaultPerSecond = 5
	MaxRequests      = 3000
	MaxPerSecond     = 20
	// MaxIdentities is how many users a scan asks as at most.
	MaxIdentities = 5
	// maxBody is how much of an answer is read; secrets are looked for in
	// the first maxSearched bytes of it. A script is read, and searched,
	// up to maxScript: a bundle in one piece holds the app's own code, its
	// addresses and what was built into it, after its libraries, megabytes
	// in. A crawl of 300 pages and two scripts this large took 40 MiB at
	// its peak, as with 2 MiB; with 8 MiB, 60, of the 128 MiB an agent may
	// be given.
	maxBody     = 2 << 20
	maxSearched = 1 << 20
	maxScript   = 5 << 20
	// maxPages bounds the addresses the crawl looks at: each path a target
	// names (up to 100), as each of its users (up to 5), and room for what
	// they link to.
	maxPages = 1000
	// maxFindings bounds a report: the least severe are left out.
	maxFindings = 500
	// requestTimeout bounds one request; scanTimeout a whole scan.
	requestTimeout = 20 * time.Second
	scanTimeout    = 12 * time.Minute
)

var (
	errBudget     = errors.New("the scan's requests ran out")
	errOutOfScope = errors.New("the address is not the app's, or is one not asked for")
	errLimited    = errors.New("it answers 429, too many requests")
)

// Options says what to scan, and how.
type Options struct {
	// Base is the app's root: its scheme, host, port, and the path it is
	// under. Nothing outside it is asked for.
	Base string
	// Internal says the app is reached inside the cluster, as a Service or
	// a Pod: plain HTTP, its certificate and private addresses are then
	// the business of what stands before it, an ingress.
	Internal bool
	// Paths are where to start besides Base; Exclude are paths never asked
	// for, with what they start.
	Paths   []string
	Exclude []string
	// Identities are the users to ask as, besides anyone.
	Identities []protocol.AppIdentity
	// Active adds the checks that send made-up input.
	Active bool
	// MaxRequests and PerSecond bound the requests (defaults when 0).
	MaxRequests int
	PerSecond   int
	// Key keys the fingerprints of the secrets found.
	Key []byte
	// Dial, when set, makes the connections (tests, the demo); Proxy says
	// the environment's proxy is used, as for addresses outside the
	// cluster.
	Dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	Proxy bool
	// Now and Sleep can be replaced in tests.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
}

// Check tells what is wrong with the options, if anything, before a scan.
func (o Options) Check() error {
	u, err := url.Parse(o.Base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid address %q: it must be http:// or https:// and a host", o.Base)
	}
	if o.MaxRequests < 0 || o.MaxRequests > MaxRequests {
		return fmt.Errorf("a scan may make up to %d requests", MaxRequests)
	}
	if o.PerSecond < 0 || o.PerSecond > MaxPerSecond {
		return fmt.Errorf("a scan may make up to %d requests a second", MaxPerSecond)
	}
	if len(o.Identities) > MaxIdentities {
		return fmt.Errorf("a scan may ask as up to %d users", MaxIdentities)
	}
	names := map[string]bool{}
	for _, id := range o.Identities {
		if err := CheckIdentity(id); err != nil {
			return err
		}
		if names[id.Name] {
			return fmt.Errorf("two users are named %q", id.Name)
		}
		names[id.Name] = true
	}
	for _, p := range append(slices.Clone(o.Paths), o.Exclude...) {
		if err := CheckPath(p); err != nil {
			return err
		}
	}
	return nil
}

// forbiddenHeads are the headers a token may not be sent in: they would
// change what the request is, not who makes it.
var forbiddenHeads = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Upgrade": true,
	"Te": true, "Trailer": true, "Expect": true, "Origin": true, "Range": true, "Keep-Alive": true,
	"Proxy-Authorization": true, "Proxy-Connection": true, "Content-Type": true,
}

// CheckIdentity tells what is wrong with a user to ask as, if anything.
func CheckIdentity(id protocol.AppIdentity) error {
	if id.Name == "" || len(id.Name) > 40 || strings.IndexFunc(id.Name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("-_.@", r)
	}) >= 0 {
		return fmt.Errorf("invalid user name %q: up to 40 letters, digits, - _ . @", id.Name)
	}
	h := http.CanonicalHeaderKey(id.Header)
	if h == "" || len(h) > 100 || forbiddenHeads[h] || strings.HasPrefix(h, "Sec-") || strings.IndexFunc(h, func(r rune) bool {
		return r > unicode.MaxASCII || !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_')
	}) >= 0 {
		return fmt.Errorf("user %s: %q cannot carry a token", id.Name, id.Header)
	}
	if id.Value == "" || len(id.Value) > 8192 || strings.ContainsAny(id.Value, "\r\n\x00") {
		return fmt.Errorf("user %s: the token must be on one line, up to 8 KiB", id.Name)
	}
	return nil
}

// CheckPath tells what is wrong with a path to start at or leave out.
func CheckPath(p string) error {
	if !strings.HasPrefix(p, "/") || len(p) > 500 || strings.IndexFunc(p, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return fmt.Errorf("invalid path %q: it must start with / and hold no spaces", p)
	}
	return nil
}

// page is an answer the scan got.
type page struct {
	url    *url.URL
	who    int // the identity asked as; -1 for anyone
	status int
	header http.Header
	body   []byte
	// media is the Content-Type without its parameters, lower case.
	media string
	// sum tells answers apart: a hash of the body; size is its length,
	// and shape what it is made of, when it is JSON (shapeOf).
	sum   string
	size  int
	shape string
	tls   bool
	// kept says the page is as kept after the crawl (keep): the start of
	// its body alone. notFound says it was the app's answer where there
	// is nothing.
	kept, notFound bool
}

func (p *page) ok() bool { return p.status >= 200 && p.status < 300 }

// text says the answer is text that people or programs read: a page, a
// script, data.
func (p *page) text() bool {
	m := p.media
	return strings.HasPrefix(m, "text/") || strings.Contains(m, "json") || strings.Contains(m, "xml") ||
		strings.Contains(m, "javascript") || strings.Contains(m, "yaml") || m == "" && utf8ish(p.body)
}

func (p *page) html() bool { return p.media == "text/html" || p.media == "application/xhtml+xml" }

// data says the answer is data an API gives, not a page or a script.
func (p *page) data() bool {
	m := p.media
	return strings.Contains(m, "json") && !strings.Contains(m, "javascript") || strings.HasSuffix(m, "/xml") && !p.html() ||
		strings.HasSuffix(m, "+xml") && !p.html() || m == "text/csv"
}

func (p *page) script() bool { return strings.Contains(p.media, "javascript") }

// searched is what of the body is looked in: all of a script (read up to
// maxScript), the first maxSearched bytes of anything else.
func (p *page) searched() string {
	if p.script() {
		return string(p.body)
	}
	return string(p.body[:min(len(p.body), maxSearched)])
}

// utf8ish says a body without a type reads as text.
func utf8ish(b []byte) bool {
	b = b[:min(len(b), 512)]
	return len(b) > 0 && !bytes.ContainsRune(b, 0) && bytes.IndexFunc(b, func(r rune) bool { return r == unicode.ReplacementChar }) < 0
}

// scanner is one scan.
type scanner struct {
	opt    Options
	ctx    context.Context
	base   *url.URL
	client *http.Client
	start  time.Time
	used   int
	max    int
	every  time.Duration
	last   time.Time
	rnd    string
	// ignore are the tokens given, and their parts: the app may well
	// answer with them, and no report may hold them.
	ignore []string

	found map[string]*protocol.AppFinding
	order []string
	// counted are the addresses already counted for a finding.
	counted map[string]bool
	skipped []string
	pages   int

	// soft is the app's answer to an address that does not exist, as
	// anyone: an app that answers every address alike (a single-page app
	// does) shows nothing at one.
	soft *page
	home *page
	// fetched are the addresses looked at, by path and query; byWho the
	// answers to each identity, to compare with anyone's.
	fetched map[string]bool
	byWho   []*page
	// queue holds what the crawl is yet to look at; queued what it was
	// given, by key, and by key and identity.
	queue  []queued
	queued map[string]bool
	// params are the addresses seen with a query, and forms that send one,
	// for the active checks.
	params []*url.URL
	// maps are the source maps scripts name.
	maps []*url.URL
	// protected are answers only signed-in users get (signInChecks).
	protected []signedIn
	// unscoped lets a check ask for an address outside the scope: the app
	// over plain HTTP (hostChecks), or an address in it with a token added
	// (tokenTampering), whose letters may spell a word the scope refuses.
	unscoped bool
	// crawlUntil is how many requests the crawl may have made when it
	// stops: the rest are kept for the checks after it.
	crawlUntil int
	// waited is how long the scan has waited for an app that says it is
	// asked too fast; limited are the requests it answered so all the same.
	waited  time.Duration
	limited int
}

type queued struct {
	u   *url.URL
	who int
}

// Scan scans the app of the options and reports what it found. It fails
// only when the app cannot be reached at all.
func Scan(ctx context.Context, opt Options) (protocol.AppScanReport, error) {
	if err := opt.Check(); err != nil {
		return protocol.AppScanReport{}, err
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Sleep == nil {
		opt.Sleep = sleep
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	base, _ := url.Parse(opt.Base)
	base.Fragment, base.RawQuery = "", ""
	if !strings.HasSuffix(base.Path, "/") {
		base.Path += "/"
	}
	base.RawPath = ""
	s := &scanner{
		opt: opt, ctx: ctx, base: base, start: opt.Now(),
		max: cmp0(opt.MaxRequests, DefaultRequests), every: time.Second / time.Duration(cmp0(opt.PerSecond, DefaultPerSecond)),
		found: map[string]*protocol.AppFinding{}, counted: map[string]bool{}, fetched: map[string]bool{}, queued: map[string]bool{},
		rnd: random(),
	}
	s.client = s.newClient()
	for _, id := range opt.Identities {
		s.ignore = append(s.ignore, tokenParts(id.Value)...)
	}

	home, err := s.get(base, -1, nil)
	if err != nil {
		if errors.Is(err, errBudget) || ctx.Err() != nil {
			return protocol.AppScanReport{}, err
		}
		return protocol.AppScanReport{}, fmt.Errorf("the app does not answer at %s: %w", s.shown(base), err)
	}
	s.home = home
	s.look(home)
	s.hostChecks(home)
	s.soft, _ = s.get(s.at("kartal-gozu-"+s.rnd+"/no-such-page"), -1, nil)
	if s.soft != nil {
		s.look(s.soft)
	}
	s.tokenChecks()
	s.probe()
	reserve := 10
	if len(opt.Identities) > 0 {
		reserve += min(maxCompared, s.max/3)
	}
	if opt.Active {
		reserve += maxActive
	}
	s.crawlUntil = max(s.used+10, s.max-reserve)
	s.crawl()
	s.signInChecks()
	s.corsChecks()
	s.sourceMaps()
	if opt.Active {
		s.active()
	}
	return s.report(), nil
}

func cmp0(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func random() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// tokenParts are a token and what of it an app may repeat: without its
// scheme ("Bearer "), and a cookie's values; each also as an address holds
// it.
func tokenParts(v string) []string {
	out := []string{v}
	if _, rest, ok := strings.Cut(v, " "); ok && len(rest) >= 8 {
		out = append(out, rest)
	}
	for _, c := range strings.Split(v, ";") {
		if _, val, ok := strings.Cut(strings.TrimSpace(c), "="); ok && len(val) >= 8 {
			out = append(out, val)
		}
	}
	for _, p := range slices.Clone(out) {
		for _, e := range []string{url.QueryEscape(p), url.PathEscape(p)} {
			if !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	return out
}

func (s *scanner) newClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	dial := d.DialContext
	if s.opt.Dial != nil {
		dial = s.opt.Dial
	}
	t := &http.Transport{
		DialContext: dial,
		// Its certificate is checked apart (tls.go): an app with a wrong
		// one is still scanned.
		TLSClientConfig:       insecureTLS(),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: requestTimeout,
		MaxIdleConnsPerHost:   2,
		DisableCompression:    false,
		ForceAttemptHTTP2:     true,
	}
	if s.opt.Proxy {
		t.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport: t,
		Timeout:   requestTimeout,
		// Redirects are looked at, not followed: one may lead out of the
		// app, or to signing out.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// at is an address under the app's root.
func (s *scanner) at(rel string) *url.URL {
	u, err := s.base.Parse(strings.TrimPrefix(rel, "/"))
	if err != nil {
		return s.base
	}
	return u
}

// key is how an address is told from others: its path and query.
func key(u *url.URL) string { return u.EscapedPath() + "?" + u.RawQuery }

// shown is an address as a report shows it: its path, and its query,
// without the tokens given.
func (s *scanner) shown(u *url.URL) string {
	p := u.EscapedPath()
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return s.clean(p, 300)
}

// clean makes text fit for a report: the tokens given replaced, controls
// dropped, at most n bytes.
func (s *scanner) clean(t string, n int) string {
	for _, ig := range s.ignore {
		if len(ig) >= 6 {
			t = strings.ReplaceAll(t, ig, "[token]")
		}
	}
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, t)
	if len(t) > n {
		cut := n
		for cut > 0 && !utf8Start(t[cut]) {
			cut--
		}
		t = t[:cut] + "…"
	}
	return t
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// inScope says an address may be asked for: under the app's root, not
// left out, and not what looks like signing out or deleting.
func (s *scanner) inScope(u *url.URL) bool {
	if u.Scheme != s.base.Scheme || !strings.EqualFold(u.Host, s.base.Host) || u.User != nil {
		return false
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, s.base.EscapedPath()) && p+"/" != s.base.EscapedPath() {
		return false
	}
	dec, err := url.PathUnescape(p)
	if err != nil || strings.Contains(dec+"/", "/../") || strings.Contains(dec+"/", "/./") || strings.ContainsAny(dec, "\\\x00") {
		return false // where dot segments lead is the app's own idea
	}
	// A path left out is left out written in any case, as servers on
	// Windows read them, and with its slashes doubled, as most servers
	// take them as one.
	low, lowRaw := strings.ToLower(oneSlash(dec)), strings.ToLower(oneSlash(p))
	under := strings.ToLower(strings.TrimSuffix(s.base.Path, "/"))
	for _, ex := range s.opt.Exclude {
		ex = strings.ToLower(oneSlash(ex))
		if strings.HasPrefix(low, ex) || strings.HasPrefix(lowRaw, ex) || under != "" && strings.HasPrefix(low, under+ex) {
			return false
		}
	}
	q, _ := url.QueryUnescape(u.RawQuery)
	return !risky(dec + "?" + q)
}

// oneSlash is a path with each run of slashes made one.
func oneSlash(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

// riskyWords are the words of addresses not asked for, even with GET: an
// app may sign out, delete or change things on one. riskyPairs are those
// written as two words ("sign-out", "logOut").
var (
	riskyWords = map[string]bool{
		"logout": true, "logoff": true, "signout": true, "signoff": true, "delete": true, "remove": true,
		"destroy": true, "drop": true, "truncate": true, "shutdown": true, "reboot": true, "restart": true,
		"kill": true, "purge": true, "unsubscribe": true, "deactivate": true, "disable": true, "revoke": true,
		"cancel": true, "reset": true, "wipe": true, "erase": true, "terminate": true, "uninstall": true,
		"approve": true, "reject": true, "del": true, "rm": true, "exit": true, "quit": true,
		// What an app may do on a GET, for a signed-in user, that changes
		// things: run a job, send a mail, pay, publish, lock an account.
		"stop": true, "abort": true, "clear": true, "flush": true, "trash": true, "rollback": true, "revert": true,
		"suspend": true, "lock": true, "unlock": true, "ban": true, "unban": true, "block": true, "unblock": true,
		"kick": true, "expire": true, "invalidate": true, "unlink": true, "detach": true, "deploy": true,
		"execute": true, "exec": true, "run": true, "trigger": true, "send": true, "pay": true, "checkout": true,
		"transfer": true, "withdraw": true, "confirm": true, "unregister": true, "deregister": true, "close": true,
		"archive": true, "publish": true, "unpublish": true, "enable": true, "activate": true, "toggle": true,
		"accept": true, "decline": true, "deny": true, "grant": true, "promote": true, "demote": true,
		"update": true, "save": true, "import": true, "sync": true, "migrate": true, "leave": true, "unfollow": true,
		// Making a memory dump stops the app for a while.
		"heapdump": true,
		// The same in Turkish, its letters as foldTurkish writes them:
		// delete, remove, sign out, close, cancel, approve, reject, send,
		// stop, start, run, reset, clear, update, save, publish, block,
		// lock, archive, transfer, pay.
		"sil": true, "silme": true, "kaldir": true, "cikis": true, "cikisyap": true, "kapat": true, "oturumkapat": true,
		"oturumukapat": true, "iptal": true, "iptalet": true, "onayla": true, "reddet": true, "gonder": true, "durdur": true,
		"baslat": true, "calistir": true, "sifirla": true, "temizle": true, "guncelle": true, "kaydet": true, "yayinla": true,
		"engelle": true, "kilitle": true, "arsivle": true, "aktar": true, "ode": true, "odemeyap": true,
	}
	// riskyWithin are those told also where they are run together with
	// another word, before or after it (deleteuser, forcelogout), and
	// riskyFirst those told before one alone (sendmail, resetpassword).
	riskyWithin = []string{
		"delete", "remove", "destroy", "logout", "logoff", "signout", "signoff", "truncate", "shutdown", "unsubscribe",
		"uninstall", "deactivate", "terminate", "purge", "revoke", "reboot", "heapdump",
	}
	// In Turkish the deed comes last: siparisiptal, kullanicikaldir.
	riskyLast  = []string{"kaldir", "iptal", "onayla", "reddet", "gonder", "sifirla", "temizle", "guncelle"}
	riskyFirst = []string{
		"disable", "enable", "cancel", "suspend", "restart", "approve", "reject", "withdraw", "confirm", "publish", "unpublish",
		"archive", "activate", "transfer", "execute", "trigger", "update", "reset", "send",
	}
	// inflections are what follows such a word where it names a state, a
	// list or someone, not a deed: deleted, cancellations, publishers.
	inflections = map[string]bool{
		"s": true, "d": true, "r": true, "rs": true, "ed": true, "er": true, "ers": true, "al": true, "als": true, "ing": true,
		"led": true, "ling": true, "lation": true, "lations": true, "red": true, "ring": true, "ting": true, "ion": true,
		"ions": true, "ation": true, "ations": true, "ment": true, "ments": true,
	}
	riskyPairs = [][2]string{{"log", "out"}, {"sign", "out"}, {"log", "off"}, {"sign", "off"}, {"shut", "down"}}
)

func risky(s string) bool {
	w := words(s)
	for i, t := range w {
		if riskyWord(foldTurkish.Replace(t)) {
			return true
		}
		if i+1 < len(w) && slices.Contains(riskyPairs, [2]string{t, w[i+1]}) {
			return true
		}
	}
	return false
}

func riskyWord(w string) bool {
	if riskyWords[w] {
		return true
	}
	before := func(v string) bool {
		rest, ok := strings.CutPrefix(w, v)
		return ok && !inflections[rest]
	}
	return slices.ContainsFunc(riskyWithin, func(v string) bool { return strings.HasSuffix(w, v) || before(v) }) ||
		slices.ContainsFunc(riskyLast, func(v string) bool { return strings.HasSuffix(w, v) }) || slices.ContainsFunc(riskyFirst, before)
}

// foldTurkish writes the letters of Turkish that ASCII lacks as addresses
// often do.
var foldTurkish = strings.NewReplacer("ı", "i", "ş", "s", "ç", "c", "ğ", "g", "ü", "u", "ö", "o", "\u0307", "")

// words splits text into its words, lower case: at what is not a letter
// or a digit, and where camelCase starts one (userDelete: user, delete).
func words(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
			continue
		case unicode.IsUpper(r) && i > 0 && unicode.IsLower(rs[i-1]):
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return out
}

// get asks for an address, as an identity (-1 for anyone), with headers
// besides. Every request counts against the scan's bound, and waits its
// turn.
func (s *scanner) get(u *url.URL, who int, extra http.Header) (*page, error) {
	return s.do(http.MethodGet, u, who, extra)
}

// An app, or what stands before it, may let itself be asked only so often,
// and answer 429 to the rest: that is no answer of the address's own. The
// scan waits as long as it says, asks again, and goes on slower: slowest is
// the longest between two requests, maxWait all the waiting of a scan.
const (
	slowest = 2 * time.Second
	maxWait = 3 * time.Minute
)

func (s *scanner) do(method string, u *url.URL, who int, extra http.Header) (*page, error) {
	p, err := s.ask(method, u, who, extra)
	for try := 0; err == nil && p.status == http.StatusTooManyRequests; try++ {
		wait := retryAfter(p.header, s.opt.Now())
		if try == 2 || s.waited+wait > maxWait {
			s.limited++
			return nil, errLimited
		}
		s.waited += wait
		s.every = max(s.every, min(2*s.every, slowest))
		if err := s.opt.Sleep(s.ctx, wait); err != nil {
			return nil, err
		}
		p, err = s.ask(method, u, who, extra)
	}
	return p, err
}

// retryAfter is how long an answer asks to be left alone, in seconds or
// until a time: at least a second, at most half a minute.
func retryAfter(h http.Header, now time.Time) time.Duration {
	wait := 5 * time.Second
	v := strings.TrimSpace(h.Get("Retry-After"))
	if n, err := strconv.Atoi(v); err == nil {
		wait = time.Duration(min(max(n, 0), 60)) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		wait = t.Sub(now)
	}
	return min(max(wait, time.Second), 30*time.Second)
}

func (s *scanner) ask(method string, u *url.URL, who int, extra http.Header) (*page, error) {
	if s.used >= s.max {
		return nil, errBudget
	}
	if !s.unscoped && !s.inScope(u) {
		return nil, errOutOfScope
	}
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if wait := s.last.Add(s.every).Sub(s.opt.Now()); wait > 0 && !s.last.IsZero() {
		if err := s.opt.Sleep(s.ctx, wait); err != nil {
			return nil, err
		}
	}
	s.used++
	s.last = s.opt.Now()
	req, err := http.NewRequestWithContext(s.ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kartal-gozu-appscan")
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	for k, vs := range extra {
		req.Header[http.CanonicalHeaderKey(k)] = vs
	}
	if who >= 0 {
		id := s.opt.Identities[who]
		h := http.CanonicalHeaderKey(id.Header)
		if h == "Cookie" && req.Header.Get("Cookie") != "" {
			req.Header.Set(h, req.Header.Get("Cookie")+"; "+id.Value)
		} else {
			req.Header.Set(h, id.Value)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address may hold a changed token
		}
		return nil, err
	}
	defer resp.Body.Close()
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	media = strings.ToLower(media)
	var body []byte
	if method != http.MethodHead {
		limit := int64(maxBody)
		if strings.Contains(media, "javascript") {
			limit = maxScript
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, limit))
		if err != nil && len(body) == 0 {
			return nil, err
		}
	}
	sum := sha256.Sum256(body)
	p := &page{url: u, who: who, status: resp.StatusCode, header: resp.Header, body: body, media: media,
		sum: hex.EncodeToString(sum[:8]), size: len(body), tls: resp.TLS != nil}
	if p.data() {
		p.shape = shapeOf(body)
	}
	return p, nil
}

// keptBody is how much of the body of a page kept after the crawl is
// kept: enough for a sign-in form, where a whole page, script or list per
// address would fill the agent's memory.
const keptBody = 16 << 10

// keep is a page as kept for the checks after the crawl.
func (s *scanner) keep(p *page) *page {
	k := *p
	k.notFound = s.soft404(p)
	k.kept = true
	n := keptBody
	if p.script() || strings.Contains(p.media, "css") || strings.HasPrefix(p.media, "image/") {
		n = 0
	}
	k.body = bytes.Clone(p.body[:min(len(p.body), n)])
	return &k
}

// shapeOf is what a JSON answer is made of: the names at its top, or, for
// a list, those of its first item; "" when it is not JSON.
func shapeOf(b []byte) string {
	b = bytes.TrimSpace(b)
	list := ""
	if len(b) > 0 && b[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(b, &items) != nil {
			return ""
		}
		if len(items) == 0 {
			return "[]"
		}
		b, list = items[0], "[]"
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return list
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return list + "{" + strings.Join(names[:min(len(names), 50)], ",") + "}"
}

// same says two answers are alike: the same body, or, for data, of the
// same shape and nearly the same size (a time or an ID in it may differ).
// An API may answer a refused token with 200 too, as GraphQL does:
// {"errors":…} for {"data":…}, which may well be as long.
func same(a, b *page) bool {
	if a == nil || b == nil || a.status != b.status {
		return false
	}
	if a.sum == b.sum {
		return true
	}
	if !a.data() || !b.data() || a.size < 64 || a.shape != b.shape {
		return false
	}
	d := a.size - b.size
	if d < 0 {
		d = -d
	}
	return d <= max(16, a.size/50)
}

// soft404 says an answer is the one the app gives where there is nothing.
func (s *scanner) soft404(p *page) bool {
	if s.soft == nil || p == nil {
		return false
	}
	if p.kept {
		return p.notFound
	}
	if p.sum == s.soft.sum && p.status == s.soft.status {
		return true
	}
	// A page that says the address it was asked at ("Cannot GET /x")
	// differs from the other by that alone.
	if p.status == s.soft.status && p.media == s.soft.media && s.soft.size > 0 {
		d := p.size - s.soft.size
		if d < 0 {
			d = -d
		}
		return d <= 300 && bytes.Equal(withoutAddress(p), withoutAddress(s.soft))
	}
	return false
}

// withoutAddress is an answer's body without the address it was asked at,
// as it may be written in it.
func withoutAddress(p *page) []byte {
	b := p.body
	for _, v := range []string{p.url.RequestURI(), p.url.EscapedPath(), p.url.Path, html.EscapeString(p.url.Path), strings.TrimPrefix(p.url.Path, "/")} {
		if len(v) > 1 {
			b = bytes.ReplaceAll(b, []byte(v), nil)
		}
	}
	return b
}

// add keeps a finding; one already kept at another address counts it
// there. by says what makes findings one: the check alone for what is
// wrong with all of the app, the check and the address for most.
func (s *scanner) add(f protocol.AppFinding, by string) {
	f.Path = s.clean(f.Path, 300)
	f.Detail = s.clean(f.Detail, 400)
	f.Excerpt = s.clean(f.Excerpt, 300)
	f.Key = s.clean(f.Key, 200)
	if f.Title == "" {
		f.Title = Titles[f.Check]
	}
	k := f.Check + "\x00" + by
	if old, ok := s.found[k]; ok {
		if f.Identity == "" {
			old.Identity = "" // anyone sees it, not only that user
		}
		if f.Path != "" && !s.counted[k+"\x00"+f.Path] {
			s.counted[k+"\x00"+f.Path] = true
			old.Count = max(old.Count, 1) + 1
		}
		if secrets.Rank(f.Severity) > secrets.Rank(old.Severity) {
			old.Severity = f.Severity
		}
		return
	}
	s.counted[k+"\x00"+f.Path] = true
	s.found[k] = &f
	s.order = append(s.order, k)
}

func (s *scanner) skip(why string) {
	if !slices.Contains(s.skipped, why) {
		s.skipped = append(s.skipped, why)
	}
}

// identityName is the name of an identity, or "" for anyone.
func (s *scanner) identityName(who int) string {
	if who < 0 {
		return ""
	}
	return s.opt.Identities[who].Name
}

func (s *scanner) report() protocol.AppScanReport {
	r := protocol.AppScanReport{Target: s.shownBase(), Findings: []protocol.AppFinding{}, Requests: s.used, Pages: s.pages,
		Skipped: s.skipped, Millis: s.opt.Now().Sub(s.start).Milliseconds()}
	for _, k := range s.order {
		r.Findings = append(r.Findings, *s.found[k])
	}
	slices.SortStableFunc(r.Findings, func(a, b protocol.AppFinding) int {
		if d := secrets.Rank(b.Severity) - secrets.Rank(a.Severity); d != 0 {
			return d
		}
		if c := strings.Compare(a.Check, b.Check); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	if len(r.Findings) > maxFindings {
		r.Findings, r.Truncated = r.Findings[:maxFindings], true
	}
	if s.used >= s.max {
		r.Skipped = append(r.Skipped, "the scan made the "+strconv.Itoa(s.max)+" requests it may: what was left was not looked at; allow more, or name the paths to look at")
	}
	if s.limited > 0 {
		r.Skipped = append(r.Skipped, fmt.Sprintf("the app answered %d requests with 429, too many requests, asked again too: what they asked for was not looked at; allow fewer requests a second",
			s.limited))
	}
	if errors.Is(s.ctx.Err(), context.DeadlineExceeded) {
		r.Skipped = append(r.Skipped, fmt.Sprintf("the scan ran out of time after %s: what was left was not looked at; allow more requests a second, or name fewer paths",
			s.opt.Now().Sub(s.start).Round(time.Second)))
	}
	return r
}

func (s *scanner) shownBase() string {
	u := *s.base
	return u.String()
}
