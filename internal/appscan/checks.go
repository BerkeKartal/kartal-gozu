package appscan

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// Titles says what each check finds, in a few words; Severities how bad
// it is, for those whose severity does not depend on what was found.
var Titles = map[string]string{
	"app-no-https":                "Served over plain HTTP",
	"app-http-not-redirected":     "Plain HTTP not sent on to HTTPS",
	"app-no-hsts":                 "No Strict-Transport-Security header",
	"app-hsts-short":              "Strict-Transport-Security for less than 180 days",
	"app-cert-expired":            "Certificate expired",
	"app-cert-expiring":           "Certificate expires soon",
	"app-cert-untrusted":          "Certificate not trusted",
	"app-cert-name":               "Certificate for another name",
	"app-old-tls":                 "Accepts TLS 1.0 or 1.1",
	"app-no-csp":                  "No Content-Security-Policy",
	"app-csp-unsafe":              "Content-Security-Policy allows inline scripts",
	"app-no-nosniff":              "No X-Content-Type-Options: nosniff",
	"app-clickjacking":            "Other sites may frame its pages",
	"app-cookie-httponly":         "Session cookie readable by scripts",
	"app-cookie-secure":           "Session cookie also sent over plain HTTP",
	"app-cookie-samesite":         "Session cookie without SameSite",
	"app-cors-credentials":        "Any site may read its answers as the signed-in user",
	"app-cors-reflects":           "Answers any site's cross-origin requests",
	"app-version":                 "Software version told",
	"app-error-details":           "Error details shown",
	"app-dir-listing":             "Directory listing",
	"app-source-map":              "Source maps published",
	"app-secret":                  "Secret in an answer",
	"app-personal-data":           "Personal data shown to anyone",
	"app-password-over-http":      "Password form over plain HTTP",
	"app-api-description":         "API description published",
	"app-env-file":                ".env file published",
	"app-git":                     "Git repository published",
	"app-config-file":             "Configuration file published",
	"app-backup":                  "Backup or database dump published",
	"app-credentials-file":        "Credentials file published",
	"app-actuator":                "Spring Boot Actuator open",
	"app-actuator-env":            "Actuator shows the environment and settings",
	"app-heapdump":                "Memory dump can be downloaded",
	"app-http-trace":              "Recent requests shown, with their headers",
	"app-debug-page":              "Debug or status page open",
	"app-error-log":               "Error log open",
	"app-graphql-introspection":   "GraphQL schema open to anyone",
	"app-metrics-open":            "Metrics open to anyone",
	"app-admin-console":           "Admin console or database open",
	"app-ds-store":                ".DS_Store published",
	"app-no-auth":                 "Answers without signing in what needs it",
	"app-jwt-none":                "Token not signed (alg none)",
	"app-jwt-no-expiry":           "Token never expires",
	"app-jwt-long":                "Token valid for more than a day",
	"app-jwt-secret-claim":        "Secret inside the token",
	"app-jwt-signature-unchecked": "Token with a changed signature accepted",
	"app-jwt-alg-none-accepted":   "Unsigned token accepted",
	"app-jwt-expired-accepted":    "Expired token accepted",
	"app-token-in-query":          "Token accepted in the address",
	"app-reflected-input":         "Input shown back unencoded",
	"app-sql-error":               "SQL error on a quote",
	"app-open-redirect":           "Redirects to any site",
}

var Severities = map[string]string{
	"app-no-https": secrets.Medium, "app-http-not-redirected": secrets.Low, "app-no-hsts": secrets.Low,
	"app-hsts-short": secrets.Low, "app-cert-expired": secrets.High, "app-cert-expiring": secrets.Medium,
	"app-cert-untrusted": secrets.Medium, "app-cert-name": secrets.Medium, "app-old-tls": secrets.Medium,
	"app-no-csp": secrets.Low, "app-csp-unsafe": secrets.Low, "app-no-nosniff": secrets.Low, "app-clickjacking": secrets.Low,
	"app-cookie-httponly": secrets.Medium, "app-cookie-secure": secrets.Medium, "app-cookie-samesite": secrets.Low,
	"app-cors-credentials": secrets.High, "app-cors-reflects": secrets.Low, "app-version": secrets.Low,
	"app-error-details": secrets.Medium, "app-dir-listing": secrets.Medium, "app-source-map": secrets.Low,
	"app-password-over-http": secrets.Medium, "app-api-description": secrets.Low, "app-env-file": secrets.High,
	"app-git": secrets.High, "app-config-file": secrets.High, "app-backup": secrets.High,
	"app-credentials-file": secrets.Critical, "app-actuator": secrets.Medium, "app-actuator-env": secrets.High,
	"app-heapdump": secrets.Critical, "app-http-trace": secrets.High, "app-debug-page": secrets.Medium,
	"app-error-log": secrets.High, "app-graphql-introspection": secrets.Low, "app-metrics-open": secrets.Low,
	"app-admin-console": secrets.High, "app-ds-store": secrets.Low, "app-no-auth": secrets.Medium,
	"app-jwt-none": secrets.High, "app-jwt-no-expiry": secrets.Medium, "app-jwt-long": secrets.Low,
	"app-jwt-secret-claim": secrets.High, "app-jwt-signature-unchecked": secrets.Critical,
	"app-jwt-alg-none-accepted": secrets.Critical, "app-jwt-expired-accepted": secrets.High, "app-token-in-query": secrets.Low,
	"app-reflected-input": secrets.Medium, "app-sql-error": secrets.High, "app-open-redirect": secrets.Medium,
}

// finding is a finding of a check at a path, as bad as the check says.
func finding(check, path string) protocol.AppFinding {
	return protocol.AppFinding{Check: check, Severity: Severities[check], Title: Titles[check], Path: path}
}

// look runs the checks that need no more than an answer: its headers, its
// cookies, and what its body lays open.
func (s *scanner) look(p *page) {
	if p == nil {
		return
	}
	s.headers(p)
	s.cookies(p)
	s.versions(p)
	if !p.text() || len(p.body) == 0 {
		return
	}
	body := p.searched()
	ctx := secrets.Data
	if p.html() || p.script() || strings.Contains(p.media, "css") {
		ctx = secrets.Code
	}
	if !p.script() {
		// A script is code: the text of an error in it is what it shows
		// when one happens, not one that happened.
		s.errorDetails(p, body)
	}
	if p.html() {
		if listing.MatchString(body) {
			s.add(finding("app-dir-listing", s.shown(p.url)), s.shown(p.url))
		}
		if !s.opt.Internal && p.url.Scheme == "http" && passwordField.MatchString(body) {
			s.add(finding("app-password-over-http", s.shown(p.url)), "")
		}
	}
	s.secretsIn(p, body, ctx)
}

var (
	listing = regexp.MustCompile(`(?i)<title>\s*(?:Index of /|Directory listing for /|Directory Listing For \[?/)|\[To Parent Directory\]`)
	// passwordField finds a field that takes a password.
	passwordField = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password\b`)
)

// headers looks at the headers that protect pages: in the browser, from
// other sites, over the network.
func (s *scanner) headers(p *page) {
	if !p.ok() || s.soft404(p) {
		return
	}
	at := s.shown(p.url)
	h := p.header
	if p.html() {
		csp := strings.ToLower(strings.Join(h.Values("Content-Security-Policy"), ";"))
		if csp == "" && !metaCSP.Match(p.body[:min(len(p.body), 64<<10)]) {
			s.add(finding("app-no-csp", at), "")
		} else if csp != "" && inlineAllowed(csp) {
			f := finding("app-csp-unsafe", at)
			f.Detail = "script-src allows 'unsafe-inline' without a nonce or a hash"
			s.add(f, "")
		}
		if frameable(csp, strings.ToLower(strings.TrimSpace(h.Get("X-Frame-Options")))) {
			s.add(finding("app-clickjacking", at), "")
		}
	}
	if (p.html() || p.data() || p.script()) && !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		s.add(finding("app-no-nosniff", at), "")
	}
	if p.tls && !s.opt.Internal && p.html() {
		hsts := h.Get("Strict-Transport-Security")
		if hsts == "" {
			s.add(finding("app-no-hsts", at), "")
		} else if age := maxAge(hsts); age < 15552000 {
			f := finding("app-hsts-short", at)
			f.Detail = "max-age=" + strconv.Itoa(age)
			s.add(f, "")
		}
	}
}

var metaCSP = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?content-security-policy`)

// frameable says other sites may show a page in a frame: its policy's
// frame-ancestors, which browsers heed before X-Frame-Options, allows any
// site (*, or any address of a scheme), or neither of them says who may.
// Of several policies browsers heed each, so one that names who may is
// enough.
func frameable(csp, xfo string) bool {
	named := false
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(d)
		if len(f) == 0 || f[0] != "frame-ancestors" {
			continue
		}
		if !slices.ContainsFunc(f[1:], func(src string) bool { return src == "*" || src == "https:" || src == "http:" }) {
			return false
		}
		named = true
	}
	return named || xfo != "deny" && xfo != "sameorigin"
}

// inlineAllowed says a policy lets inline scripts run: 'unsafe-inline' in
// script-src (or default-src, when there is no script-src), and no nonce
// or hash, which make browsers ignore it.
func inlineAllowed(csp string) bool {
	src := ""
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(d)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "script-src":
			src = d
		case "default-src":
			if src == "" {
				src = d
			}
		}
	}
	return strings.Contains(src, "'unsafe-inline'") && !strings.Contains(src, "'nonce-") &&
		!strings.Contains(src, "'sha256-") && !strings.Contains(src, "'sha384-") && !strings.Contains(src, "'sha512-") &&
		!strings.Contains(src, "'strict-dynamic'")
}

func maxAge(hsts string) int {
	for _, part := range strings.Split(hsts, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		if strings.EqualFold(name, "max-age") {
			n, err := strconv.Atoi(strings.Trim(value, `" `))
			if err == nil {
				return n
			}
		}
	}
	return 0
}

// sessionCookie says a cookie's name is that of a session's or a sign-in's.
func sessionCookie(name string) bool {
	n := strings.ToLower(name)
	if strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false // scripts must read these
	}
	// "sid" is one alone or at the end (connect.sid), not in the state of a
	// sidebar; "auth" is one, not in the author of something.
	if sidWord.MatchString(n) {
		return true
	}
	n = strings.ReplaceAll(strings.ReplaceAll(n, "authori", "auth"), "author", "")
	for _, w := range []string{"sess", "auth", "token", "jwt", "login", "remember", "identity", "jsessionid", "phpsessid", "connect.sid", ".aspnetcore.cookies"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

var sidWord = regexp.MustCompile(`sid$|(?:^|[^a-z])sid[^a-z]`)

// cookies looks at how the session's cookies are set.
func (s *scanner) cookies(p *page) {
	for _, c := range (&http.Response{Header: p.header}).Cookies() {
		// One already expired is not set but cleared ("deleted", in 1970).
		if !sessionCookie(c.Name) || c.MaxAge < 0 || c.Value == "" || c.MaxAge == 0 && !c.Expires.IsZero() && !c.Expires.After(s.opt.Now()) {
			continue
		}
		at := s.shown(p.url)
		if !c.HttpOnly {
			f := finding("app-cookie-httponly", at)
			f.Key = c.Name
			s.add(f, c.Name)
		}
		if s.base.Scheme == "https" && !c.Secure {
			f := finding("app-cookie-secure", at)
			f.Key = c.Name
			s.add(f, c.Name)
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			f := finding("app-cookie-samesite", at)
			f.Key = c.Name
			s.add(f, c.Name)
		}
	}
}

var versionDigits = regexp.MustCompile(`\d+\.\d+`)

// versions looks for headers that tell what software, and which version,
// the app runs on: what to look up weaknesses of.
func (s *scanner) versions(p *page) {
	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Runtime-Version"} {
		// The software alone ("Express", "ASP.NET") tells no version.
		v := strings.TrimSpace(p.header.Get(name))
		if v == "" || !versionDigits.MatchString(v) {
			continue
		}
		f := finding("app-version", s.shown(p.url))
		f.Key = name
		f.Detail = name + ": " + v
		s.add(f, name+": "+v)
	}
}

// errorSignature is what an error page or a stack trace looks like: it
// tells how the app is built and where it fails. The expression is run
// only where the body, in lower case, holds one of hints: over a large
// answer, expressions such as these take a quarter of a second.
type errorSignature struct {
	name  string
	hints []string
	re    *regexp.Regexp
	// sql says it is a database's error, which the active checks look for.
	sql bool
}

func (sig errorSignature) in(body, low string) bool {
	return slices.ContainsFunc(sig.hints, func(h string) bool { return strings.Contains(low, h) }) && sig.re.MatchString(body)
}

var errorSignatures = []errorSignature{
	{"Python traceback", []string{"traceback (most recent call last):"}, regexp.MustCompile(`Traceback \(most recent call last\):`), false},
	{"Java stack trace", []string{".java:"}, regexp.MustCompile(`\bat [A-Za-z0-9_$.]+\([A-Za-z0-9_$]+\.java:\d+\)`), false},
	{".NET stack trace", []string{":line ", "exception: "}, regexp.MustCompile(`(?m)^\s*at [A-Za-z0-9_.]+\.[A-Za-z0-9_<>]+\(.*\) in .+:line \d+|System\.[A-Za-z.]*Exception: `), false},
	{"ASP.NET Core developer exception page", []string{"an unhandled exception occurred while processing the request"}, regexp.MustCompile(`An unhandled exception occurred while processing the request`), false},
	{"ASP.NET error page", []string{"an unhandled exception occurred", "server error in '/' application"}, regexp.MustCompile(`<b> Description: </b>An unhandled exception occurred|Server Error in '/' Application`), false},
	{"Go panic", []string{" [running]:"}, regexp.MustCompile(`goroutine \d+ \[running\]:`), false},
	{"Node.js stack trace", []string{"js:"}, regexp.MustCompile(`\n\s+at [^\n]{1,200}\((?:/|[A-Za-z]:\\)[^\n]{1,200}\.[cm]?js:\d+:\d+\)`), false},
	{"Django debug page", []string{"debug = true"}, regexp.MustCompile(`You're seeing this error because you have <code>DEBUG = True</code>`), false},
	{"Rails exception page", []string{"action controller: exception caught"}, regexp.MustCompile(`<title>Action Controller: Exception caught</title>`), false},
	{"Laravel error page", []string{`illuminate\`, "whoops! there was an error."}, regexp.MustCompile(`Illuminate\\[A-Za-z\\]+Exception|Whoops! There was an error\.`), false},
	{"PHP error", []string{"on line <b>"}, regexp.MustCompile(`<b>(?:Fatal error|Warning|Parse error|Notice)</b>:.{1,300} on line <b>\d+</b>`), false},
	{"Spring error page", []string{"whitelabel error page"}, regexp.MustCompile(`Whitelabel Error Page`), false},
	{"SQL error", []string{"sql syntax", "sqlstate[", "ora-", "pg::", "psqlexception", "sqlclient.sqlexception", "unclosed quotation mark",
		"java.sql.sql", "sqlite_error", "sqlite3.operationalerror", "syntax error at or near", "pq: syntax error", "incorrect syntax near"},
		regexp.MustCompile(`(?i)you have an error in your sql syntax|SQLSTATE\[|\bORA-\d{5}\b|PG::[A-Za-z]+Error|org\.postgresql\.util\.PSQLException|(?:System\.Data|Microsoft\.Data)\.SqlClient\.SqlException|Unclosed quotation mark after the character string|java\.sql\.SQL[A-Za-z]*Exception|SQLITE_ERROR|sqlite3\.OperationalError|syntax error at or near "|pq: syntax error|Incorrect syntax near`), true},
}

func (s *scanner) errorDetails(p *page, body string) {
	low := strings.ToLower(body)
	for _, sig := range errorSignatures {
		if sig.in(body, low) {
			f := finding("app-error-details", s.shown(p.url))
			f.Detail = sig.name
			f.Identity = s.identityName(p.who)
			s.add(f, sig.name)
		}
	}
}

// sqlError says a body holds a database's error.
func sqlError(body []byte) bool {
	b := string(body[:min(len(body), maxSearched)])
	low := strings.ToLower(b)
	for _, sig := range errorSignatures {
		if sig.sql && sig.in(b, low) {
			return true
		}
	}
	return false

}

// personal are the rules of package secrets that find personal data: the
// users an app shows their own to are not told of it, anyone shown it is.
var personal = map[string]bool{
	"national-id": true, "card-number": true, "iban": true, "email-addresses": true, "phone-numbers": true,
}

// secretsIn looks for secrets in an answer, read as ctx says, and, in what
// anyone is answered, for personal data.
func (s *scanner) secretsIn(p *page, body string, ctx secrets.Context) {
	for _, m := range secrets.Find(body, secrets.Options{Context: ctx, Ignore: s.ignore, Key: s.opt.Key, Max: 30}) {
		check := "app-secret"
		switch {
		case personal[m.Rule] && p.who >= 0:
			continue
		case personal[m.Rule]:
			check = "app-personal-data"
		case m.Rule == "private-addresses" && s.opt.Internal:
			continue
		}
		f := protocol.AppFinding{Check: check, Severity: m.Severity, Title: m.Title, Path: s.shown(p.url),
			Identity: s.identityName(p.who), Key: m.Key, Masked: m.Masked, Fingerprint: m.Fingerprint, Line: m.Line, Excerpt: m.Excerpt}
		by := m.Rule + "\x00" + m.Fingerprint
		if m.Fingerprint == "" {
			by = m.Rule + "\x00" + f.Path
		}
		s.add(f, by)
	}
}

// corsOrigin is the site the CORS check claims to be: of the reserved
// .invalid domain, so that no one can be it.
const corsOrigin = "https://kartal-gozu-check.invalid"

// corsChecks asks the app's root, and a few of the answers only signed-in
// users get, as from another site: an app that lets it read them with the
// user's credentials lets any site its users visit read their data.
func (s *scanner) corsChecks() {
	targets := []*page{s.home}
	for _, p := range s.byWho {
		if len(targets) >= 4 {
			break
		}
		if p.ok() && p.data() {
			targets = append(targets, p)
		}
	}
	for _, t := range targets {
		p, err := s.get(t.url, t.who, http.Header{"Origin": {corsOrigin}})
		if err != nil {
			return
		}
		allowed := p.header.Get("Access-Control-Allow-Origin")
		creds := strings.EqualFold(p.header.Get("Access-Control-Allow-Credentials"), "true")
		switch {
		case allowed == corsOrigin && creds:
			f := finding("app-cors-credentials", s.shown(t.url))
			f.Detail = "Access-Control-Allow-Origin repeats any Origin, with Access-Control-Allow-Credentials: true"
			s.add(f, "")
		case allowed == corsOrigin:
			f := finding("app-cors-reflects", s.shown(t.url))
			f.Detail = "Access-Control-Allow-Origin repeats any Origin"
			s.add(f, "")
		}
	}
}

// sourceMaps looks whether the source maps scripts name are published:
// they give the app's code as written, comments and all.
func (s *scanner) sourceMaps() {
	for _, u := range s.maps {
		p, err := s.get(u, -1, nil)
		if err != nil {
			return
		}
		if p.ok() && !s.soft404(p) && strings.Contains(string(p.body[:min(len(p.body), 4096)]), `"sources"`) {
			s.add(finding("app-source-map", s.shown(u)), "")
			// It holds the app's code: secrets in it count as in code, and
			// the errors its code tells of did not happen.
			s.secretsIn(p, string(p.body[:min(len(p.body), maxSearched)]), secrets.Code)
		}
	}
}
