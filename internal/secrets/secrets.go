// Package secrets finds what should not be in plain sight in a text: keys,
// tokens and passwords, password hashes, and personal data (national
// identity numbers, IBANs, card numbers, lists of e-mail addresses and
// phone numbers), and the private addresses of a network.
//
// A value found is never kept whole. A Match carries a masked form, enough
// for people to recognise it, and a fingerprint, the start of its SHA-256
// (keyed, with Options.Key), so that a report can tell that two places hold
// the same value without repeating it.
package secrets

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The severities, the most severe first; the same words as the image
// scanner's.
const (
	Critical = "CRITICAL"
	High     = "HIGH"
	Medium   = "MEDIUM"
	Low      = "LOW"
)

// Context is the kind of text searched. It decides how a value set to a
// name such as "password" is taken, and whether personal data is looked for.
type Context int

const (
	// Code is HTML, JavaScript, CSS and the like, where "password" names a
	// form field as often as a value: only values shaped like secrets count,
	// and personal data is not looked for.
	Code Context = iota
	// Data is what an API answers, JSON or XML: values are taken as strictly
	// as in Code, and personal data is looked for.
	Data
	// Config is a configuration file (.env, properties, YAML, an environment
	// laid open): every value set to such a name counts, user names too.
	Config
)

// Match is something found.
type Match struct {
	// Rule says what it is ("private-key", "password"), and Title in words.
	Rule     string `json:"rule"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	// Key is the name the value was set to ("DB_PASSWORD"), when it was.
	Key string `json:"key,omitempty"`
	// Masked shows the start of the value and its length; for what is
	// counted (e-mail addresses), a few examples, masked as well.
	Masked string `json:"masked"`
	// Fingerprint is the start of the value's SHA-256 in hex: the same value
	// found twice has the same fingerprint.
	Fingerprint string `json:"fingerprint"`
	// Line is the line it was first found on, from 1.
	Line int `json:"line"`
	// Excerpt is that line, cut to about 160 characters around the value,
	// with the value masked.
	Excerpt string `json:"excerpt,omitempty"`
	// Count is how many times it was found: for counted rules, how many
	// different values.
	Count int `json:"count"`

	start, end int
	value      string
	// noExcerpt says no excerpt is made (counted values that are masked);
	// inExcerpt is how the value is shown in one, when not as Masked.
	noExcerpt bool
	inExcerpt string
}

// span is where a value was found, and how it is shown.
type span struct {
	start, end int
	masked     string
}

// Options tune a search.
type Options struct {
	Context Context
	// Ignore are values expected where they are found, such as the token a
	// scanner sends, which answers to it may well repeat.
	Ignore []string
	// Name tells the values that are names of things whole, such as those
	// of the cluster's Secrets: a setting about a secret set to one names
	// it, it holds no secret (KARTAL_SETTINGS_SECRET=kartal-server-settings).
	// A password is never taken for a name.
	Name func(value string) bool
	// Max is how many matches at most are returned (100 when zero).
	Max int
	// Key, when set, keys the fingerprints (HMAC-SHA-256). A fingerprint
	// without a key lets anyone who reads it try passwords against it, a
	// short one in moments; with a key, only those who hold it can. The same
	// key gives the same fingerprints.
	Key []byte
}

// now is the clock that tells whether a token has expired; tests set it.
var now = time.Now

// pattern is a regular expression, and where in a text it can match.
//
// Go runs a pattern over a long text slowly, so a pattern is run only on
// the parts of a text it can match in: around its hints, strings that every
// match holds, or on the parts near finds. A text without any is not
// searched at all. A match starts at most before bytes ahead of one of its
// hints and ends at most after bytes past where the hint starts (counting
// four bytes for a character of a negated class, three for a letter of a
// (?i) one); every part runs a byte further each way, for \b to see what is
// next to a match, and parts that meet are joined. Run on the parts, a
// pattern finds what it finds run on the whole text.
type pattern struct {
	re    *regexp.Regexp
	hints []string
	// fold says the hints are looked for with ASCII letters in lower case.
	// (A (?i) pattern also takes ſ for s and the Kelvin sign for k, which
	// no one writes "password" with.)
	fold          bool
	before, after int
	near          func(text string) []region
}

// region is a part of a text, from start to end.
type region struct{ start, end int }

// whole is a pattern run on the whole text: one that starts with a string,
// which Go itself looks for quickly.
func whole(expr string) pattern { return pattern{re: regexp.MustCompile(expr)} }

// hinted is a pattern run around its hints.
func hinted(expr string, before, after int, hints ...string) pattern {
	return pattern{re: regexp.MustCompile(expr), hints: hints, before: before, after: after}
}

// folded is a pattern run around its hints, looked for in any case.
func folded(expr string, before, after int, hints ...string) pattern {
	p := hinted(expr, before, after, hints...)
	p.fold = true
	return p
}

// nearBy is a pattern run on the parts of a text that near finds.
func nearBy(expr string, near func(text string) []region) pattern {
	return pattern{re: regexp.MustCompile(expr), near: near}
}

// find is FindAllStringSubmatchIndex, run on the parts of the text the
// pattern can match in.
func (p *pattern) find(f *finder) [][]int {
	if f.whole || (p.hints == nil && p.near == nil) {
		return p.re.FindAllStringSubmatchIndex(f.text, -1)
	}
	var parts []region
	if p.near != nil {
		parts = p.near(f.text)
	} else {
		src := f.text
		if p.fold {
			src = f.lower()
		}
		for _, h := range p.hints {
			for i := 0; ; {
				j := strings.Index(src[i:], h)
				if j < 0 {
					break
				}
				at := i + j
				parts = append(parts, region{max(at-p.before-1, 0), min(at+p.after+1, len(src))})
				i = at + 1
			}
		}
	}
	var all [][]int
	for _, r := range merged(parts) {
		for _, loc := range p.re.FindAllStringSubmatchIndex(f.text[r.start:r.end], -1) {
			for i := range loc {
				if loc[i] >= 0 {
					loc[i] += r.start
				}
			}
			all = append(all, loc)
		}
	}
	return all
}

// merged sorts parts and joins those that overlap or meet.
func merged(parts []region) []region {
	sort.Slice(parts, func(i, j int) bool { return parts[i].start < parts[j].start })
	var out []region
	for _, r := range parts {
		if n := len(out); n > 0 && r.start <= out[n-1].end {
			out[n-1].end = max(out[n-1].end, r.end)
			continue
		}
		out = append(out, r)
	}
	return out
}

// rule is a pattern for one kind of secret.
type rule struct {
	id, title, severity string
	pattern
	// value is the submatch that is the value; key, if not 0, the one that
	// names it.
	value, key int
	// check, if set, drops what does not pass it, and may change the
	// severity or the title (it gets the match to change).
	check func(m *Match) bool
	// personal rules are looked for in Data and Config only.
	personal bool
}

// The values of these rules are made by others than the people who set
// them (prefixes say whose they are), so they are found whatever names them.
var rules = []rule{
	{id: "private-key", title: "Private key", severity: Critical, check: privateKey,
		pattern: whole(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)},
	{id: "aws-access-key", title: "AWS access key", severity: High, value: 1,
		pattern: hinted(`\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16})\b`, 0, 4+16,
			"AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "AIPA"),
		check: func(m *Match) bool { return !strings.Contains(m.value, "EXAMPLE") }},
	{id: "github-token", title: "GitHub token", severity: High, value: 1,
		pattern: hinted(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`, 0, 11+255,
			"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")},
	{id: "gitlab-token", title: "GitLab token", severity: High, value: 1,
		pattern: hinted(`\b(gl(?:pat|dt|rt|ptt|ft|soat|cbt|imt|oas)-[A-Za-z0-9_\-]{20,255})\b`, 0, 7+255,
			"glpat-", "gldt-", "glrt-", "glptt-", "glft-", "glsoat-", "glcbt-", "glimt-", "gloas-")},
	{id: "slack-token", title: "Slack token", severity: High, value: 1,
		pattern: hinted(`\b(xox[abposr]-[A-Za-z0-9-]{10,255})\b`, 0, 5+255, "xox")},
	{id: "slack-webhook", title: "Slack webhook", severity: High, value: 1,
		pattern: hinted(`(https://hooks\.slack\.com/services/T[A-Za-z0-9_]{6,64}/B[A-Za-z0-9_]{6,64}/[A-Za-z0-9_]{16,128})`,
			0, 33+1+64+2+64+1+128, "https://hooks.slack.com/services/")},
	{id: "teams-webhook", title: "Microsoft Teams webhook", severity: High, value: 1,
		pattern: hinted(`(https://[a-z0-9-]{1,63}\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/._\-]{20,1000})`,
			8+63, 30+1000, ".webhook.office.com/webhookb2/")},
	{id: "power-automate-url", title: "Power Automate trigger address", severity: High, value: 1,
		pattern: hinted(`(https://[a-z0-9.\-]{1,253}\.(?:logic\.azure\.com|environment\.api\.powerplatform\.com)(?::443)?/[^\s"'<>\\]{0,1000}?[?&]sig=[A-Za-z0-9_\-%]{16,1000})`,
			8+253, 34+4+1+4*1000+1+4+1000, ".logic.azure.com", ".environment.api.powerplatform.com")},
	{id: "stripe-key", title: "Stripe secret key", severity: Critical, value: 1,
		pattern: hinted(`\b((?:sk|rk)_live_[0-9a-zA-Z]{24,247})\b`, 0, 8+247, "sk_live_", "rk_live_")},
	{id: "sendgrid-key", title: "SendGrid API key", severity: High, value: 1,
		pattern: hinted(`\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b`, 0, 3+22+1+43, "SG.")},
	{id: "npm-token", title: "npm token", severity: High, value: 1,
		pattern: hinted(`\b(npm_[A-Za-z0-9]{36})\b`, 0, 4+36, "npm_")},
	{id: "azure-storage-key", title: "Azure storage or Cosmos DB account key", severity: Critical, value: 1,
		pattern: whole(`AccountKey=([A-Za-z0-9+/]{86}==)`)},
	{id: "google-api-key", title: "Google API key", severity: Medium, value: 1,
		pattern: hinted(`\b(AIza[0-9A-Za-z_\-]{35})\b`, 0, 4+35, "AIza")},
	{id: "jwt", title: "JSON Web Token", severity: Medium, value: 1, check: jwt,
		pattern: nearBy(`\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)`, tokens)},
	// The user may be left out: redis://:password@host.
	{id: "url-password", title: "Password in an address", severity: High, value: 2, key: 1,
		// The host may be filled in later (@${DB_HOST}, @{{ host }}), or
		// be left out (@/app?host=/cloudsql/...).
		pattern: hinted(`\b([a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^\s:@/"'<>\\]{0,64}):([^\s@/"'<>\\]{1,128})@(?:[A-Za-z0-9.\-\[\]:_/]|\$[{(A-Za-z_]|\{\{|%[({])`,
			21, 3+4*64+1+4*128+1+2, "://"),
		check: func(m *Match) bool { return !placeholder(m.value) }},
	{id: "jdbc-password", title: "Password in a JDBC address", severity: High, value: 2, key: 1,
		pattern: folded(`(?i)(jdbc:[a-z0-9]{1,32}:[^\s"'<>]{0,1000}?[;&?](?:password|pwd))=([^;&\s"'<>]{1,128})`,
			0, 5+3*32+1+4*1000+1+10+1+4*128, "jdbc:"),
		check: func(m *Match) bool { return !placeholder(m.value) }},
	// A private key in base64, as a kubeconfig's client-key-data and a
	// variable that carries a PEM file have it: the start is that of every
	// PEM block, and the check tells what is in it.
	{id: "private-key-base64", title: "Private key in base64", severity: Critical, value: 1, check: privateKeyBase64,
		pattern: nearBy(`\b(`+pemBase64+`[A-Za-z0-9+/]{40,}={0,2})`, base64PEMs)},
	// "auths": {"registry.example.org": {"auth": "..."}} of a Docker
	// config.json: a user and a password in base64.
	{id: "registry-login", title: "Registry login of a Docker configuration", severity: High, value: 1, check: registryLogin,
		pattern: hinted(`\\?"auth\\?"\s{0,10}:\s{0,10}\\?"([A-Za-z0-9+/]{6,1000}={0,2})\\?"`, 1, 7+10+1+10+2+1000+2+2, `"auth`)},
	{id: "password-hash", title: "Password hash", severity: High, value: 1,
		pattern: whole(`(\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53})`)},

	// Microsoft's: Azure and .NET. (Azure storage account keys are above.)
	{id: "azure-shared-access-key", title: "Azure shared access key", severity: Critical, value: 1,
		pattern: folded(`(?i)SharedAccessKey\s{0,3}=\s{0,3}([A-Za-z0-9+/]{40,88}={0,2})`, 0, 15+3+1+3+88+2, "sharedaccesskey")},
	// Endpoint=https://...;AccessKey=...: SignalR, Web PubSub and
	// Communication Services. (The \b leaves SharedAccessKey to the rule
	// above, and AWS_SECRET_ACCESSKEY to the rules of names.)
	{id: "azure-access-key", title: "Azure access key", severity: Critical, value: 1,
		pattern: folded(`(?i)\bAccessKey\s{0,3}=\s{0,3}([A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==)`, 0, 9*3+3+1+3+88, "accesskey")},
	// In an address (?sv=...&sig=) or a connection string
	// (SharedAccessSignature=sv=...&sig=).
	{id: "azure-sas-token", title: "Azure shared access signature", severity: High, value: 1,
		pattern: hinted(`[?&=]sv=\d{4}-\d{2}-\d{2}[^\s"'<>#;]{0,1000}?[?&]sig=([A-Za-z0-9%+/=]{16,300})`, 1, 3+10+4*1000+5+300, "sv=")},
	{id: "azure-client-secret", title: "Microsoft Entra ID client secret", severity: High, value: 1,
		// Three characters, the version of the format (a digit), Q~, and the
		// rest: 40 in all today, 37 in the ones made first.
		pattern: hinted(`(?:^|[^A-Za-z0-9_~.\-])([A-Za-z0-9_~.\-]{3}[0-9]Q~[A-Za-z0-9_~.\-]{31,34})(?:$|[^A-Za-z0-9_~.\-])`, 4+4, 2+34+4, "Q~")},
	{id: "nuget-api-key", title: "NuGet API key", severity: High, value: 1,
		pattern: hinted(`\b(oy2[a-z0-9]{43})\b`, 0, 3+43, "oy2")},
	{id: "aspnet-machine-key", title: "ASP.NET machine key", severity: Critical, value: 2, key: 1,
		pattern: folded(`(?i)\b(validationKey|decryptionKey)\s{0,3}=\s{0,3}["']([0-9A-F]{32,256})["']`, 0, 13+3+1+3+1+256+1,
			"validationkey", "decryptionkey")},
	{id: "aspnet-data-protection-key", title: "ASP.NET Core data protection key", severity: Critical, value: 1,
		pattern: folded(`(?i)<masterKey\b[^<>]{0,300}>\s{0,100}(?:<!--[^<>]{0,300}-->\s{0,100})?<value>([A-Za-z0-9+/=]{40,1000})</value>`,
			0, 10+4*300+1+100+4+4*300+3+100+7+1000+8, "<masterkey")},

	// Personal data.
	{id: "national-id", title: "Turkish identity number", severity: High, personal: true, value: 1,
		pattern: nearBy(`\b([1-9][0-9]{10})\b`, elevenDigits),
		check:   func(m *Match) bool { return turkishID(m.value) }},
	{id: "card-number", title: "Payment card number", severity: High, personal: true, value: 1, check: cardNumber,
		pattern: nearBy(`\b(\d(?:[ -]?\d){12,18})\b`, func(text string) []region { return digitRuns(text, 13) })},
	{id: "iban", title: "IBAN", severity: Medium, personal: true, value: 1,
		pattern: nearBy(`\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b`, ibanStarts),
		check:   func(m *Match) bool { return iban(m.value) }},
}

// tokens finds where JSON Web Tokens can be: eyJ, letters, a dot, eyJ,
// letters, a dot and letters, as the pattern takes them.
func tokens(text string) []region {
	var rs []region
	run := func(i int) int {
		for i < len(text) && (isWordByte(text[i]) || text[i] == '-') {
			i++
		}
		return i
	}
	for i := 0; ; {
		j := strings.Index(text[i:], "eyJ")
		if j < 0 {
			return rs
		}
		at := i + j
		if at > 0 && isWordByte(text[at-1]) {
			i = at + 1
			continue // no \b before it
		}
		// Another eyJ before the end of this run, after a dash, would end
		// its first part there too: it can only be part of the same token,
		// or of none. Going on from the end keeps the search linear.
		end := run(at + 3)
		i = end
		if end-at-3 < 8 || !strings.HasPrefix(text[end:], ".eyJ") {
			continue
		}
		e2 := run(end + 4)
		if e2-end-4 < 8 || e2 >= len(text) || text[e2] != '.' {
			continue
		}
		rs = append(rs, region{max(at-1, 0), min(run(e2+1)+1, len(text))})
	}
}

// pemBase64 is how "-----BEGIN " starts in base64.
const pemBase64 = "LS0tLS1CRUdJTiB"

// base64PEMs finds PEM blocks in base64, whole.
func base64PEMs(text string) []region {
	var rs []region
	for i := 0; ; {
		j := strings.Index(text[i:], pemBase64)
		if j < 0 {
			return rs
		}
		at := i + j
		end := at + len(pemBase64)
		for end < len(text) && (isDigit(text[end]) || isUpper(text[end]) || ('a' <= text[end] && text[end] <= 'z') || text[end] == '+' || text[end] == '/') {
			end++
		}
		i = end
		rs = append(rs, region{max(at-1, 0), min(end+2, len(text))})
	}
}

// elevenDigits finds words of eleven digits.
func elevenDigits(text string) []region {
	var rs []region
	for i := 0; i < len(text); {
		if !isWordByte(text[i]) {
			i++
			continue
		}
		s, digits := i, true
		for i < len(text) && isWordByte(text[i]) {
			digits = digits && isDigit(text[i])
			i++
		}
		if digits && i-s == 11 {
			rs = append(rs, region{max(s-1, 0), min(i+1, len(text))})
		}
	}
	return rs
}

// digitRuns finds runs of at least least digits, which single spaces or
// dashes may part, as card numbers are written.
func digitRuns(text string, least int) []region {
	var rs []region
	for i := 0; i < len(text); {
		if !isDigit(text[i]) {
			i++
			continue
		}
		s, n := i, 0
		for {
			for i < len(text) && isDigit(text[i]) {
				i++
				n++
			}
			if i+1 < len(text) && (text[i] == ' ' || text[i] == '-') && isDigit(text[i+1]) {
				i++
				continue
			}
			break
		}
		if n >= least {
			rs = append(rs, region{max(s-1, 0), min(i+1, len(text))})
		}
	}
	return rs
}

// ibanStarts finds two capital letters and two digits that start a word,
// as IBANs start.
func ibanStarts(text string) []region {
	var rs []region
	for i := 0; i+4 <= len(text); i++ {
		if isUpper(text[i]) && isUpper(text[i+1]) && isDigit(text[i+2]) && isDigit(text[i+3]) &&
			(i == 0 || !isWordByte(text[i-1])) {
			rs = append(rs, region{max(i-1, 0), min(i+4+7*5+5+1, len(text))})
		}
	}
	return rs
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }
func isUpper(c byte) bool { return 'A' <= c && c <= 'Z' }

// isWordByte tells the characters \b takes for those of words.
func isWordByte(c byte) bool {
	return isDigit(c) || isUpper(c) || ('a' <= c && c <= 'z') || c == '_'
}

// Counted rules matter when there are many values: one e-mail address on a
// page is the support desk's, a hundred are a list of people.
type counted struct {
	id, title, severity string
	pattern
	// atLeast is how many different values make a match.
	atLeast  int
	personal bool
	// show says the values may be shown as they are; otherwise masked.
	show  bool
	check func(text string, start, end int) bool
}

var countedRules = []counted{
	{id: "email-addresses", title: "E-mail addresses", severity: Medium, atLeast: 10, personal: true,
		pattern: hinted(`\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,8}\.[A-Za-z]{2,24}\b`,
			64, 1+63+8*64+1+24, "@")},
	{id: "phone-numbers", title: "Mobile phone numbers", severity: Medium, atLeast: 10, personal: true,
		pattern: hinted(`(?:\+90|\b0)[ ]?5\d{2}[ ]?\d{3}[ ]?\d{2}[ ]?\d{2}\b`, 0, 3+1+3+1+3+1+2+1+2, "+90", "05", "0 5")},
	{id: "private-addresses", title: "Private network addresses", severity: Low, atLeast: 1, show: true,
		pattern: hinted(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`,
			0, 8+3+1+3, "10.", "172.", "192.168."),
		check: privateAddress},
}

// Find searches a text.
func Find(text string, opt Options) []Match {
	return search(text, opt, false)
}

// search searches a text; whole runs every pattern on the whole of it, as
// tests do to see that running them on parts finds the same.
func search(text string, opt Options, whole bool) []Match {
	if opt.Max <= 0 {
		opt.Max = 100
	}
	f := finder{text: text, opt: opt, seen: map[string]int{}, whole: whole}
	for _, r := range rules {
		if r.personal && opt.Context == Code {
			continue
		}
		for _, loc := range r.find(&f) {
			m := Match{Rule: r.id, Title: r.title, Severity: r.severity, start: loc[0], end: loc[1]}
			if r.value > 0 {
				m.start, m.end = loc[2*r.value], loc[2*r.value+1]
			}
			m.value = text[m.start:m.end]
			if r.key > 0 && loc[2*r.key] >= 0 {
				m.Key = text[loc[2*r.key]:loc[2*r.key+1]]
			}
			if r.check != nil && !r.check(&m) {
				continue
			}
			f.add(m, true)
		}
	}
	f.fixSpecific()
	f.connectionStrings()
	f.fixSpecific()
	f.assignments()
	f.counted()
	return f.result()
}

type finder struct {
	text string
	opt  Options
	all  []Match
	// seen maps rule and fingerprint to the match in all.
	seen map[string]int
	// spans are all the values found, those counted twice too: excerpts
	// mask every one they show, not only their own.
	spans []span
	// specific are the spans the specific rules found, by where they start,
	// and reach how far the first i+1 of them reach.
	specific []span
	reach    []int
	lines    []int
	// whole runs patterns on the whole text (see search); lowered is the
	// text with ASCII letters in lower case, once a pattern needs it.
	whole   bool
	lowered *string
	// parentRead is how many bytes parentKey has read back for names of
	// objects. It reads a few kilobytes for a value at most, and not much
	// more than the text in all: a text of keys alone is not read over and
	// over.
	parentRead int
}

// parentLeft is how many bytes parentKey may still read back.
func (f *finder) parentLeft() int { return max(len(f.text)+1<<16-f.parentRead, 0) }

// lower is the text with ASCII letters in lower case: offsets in it are
// those in the text.
func (f *finder) lower() string {
	if f.lowered == nil {
		b := []byte(f.text)
		for i, c := range b {
			if 'A' <= c && c <= 'Z' {
				b[i] = c + 'a' - 'A'
			}
		}
		s := string(b)
		f.lowered = &s
	}
	return *f.lowered
}

// fixSpecific keeps the spans found so far, all by specific rules, for
// overlaps to be looked up quickly.
func (f *finder) fixSpecific() {
	f.specific = append([]span(nil), f.spans...)
	sort.Slice(f.specific, func(i, j int) bool { return f.specific[i].start < f.specific[j].start })
	f.reach = make([]int, len(f.specific))
	for i, s := range f.specific {
		f.reach[i] = s.end
		if i > 0 {
			f.reach[i] = max(s.end, f.reach[i-1])
		}
	}
}

// overlapsSpecific tells whether a specific rule found part of a value.
func (f *finder) overlapsSpecific(start, end int) bool {
	i := sort.Search(len(f.specific), func(i int) bool { return f.specific[i].start >= end })
	return i > 0 && f.reach[i-1] > start
}

// add keeps a match, unless it is ignored, or names a value that a more
// telling rule found already (specific says it comes from such a rule).
func (f *finder) add(m Match, specific bool) {
	for _, ig := range f.opt.Ignore {
		if ig != "" && (m.value == ig || (len(m.value) >= 8 && strings.Contains(ig, m.value)) ||
			(len(ig) >= 8 && strings.Contains(m.value, ig))) {
			return
		}
	}
	// Only a setting about a secret names one (TLS_SECRET=shop-tls); a
	// password the same as a Secret's name is a weak one
	// (POSTGRES_PASSWORD=postgres beside the Secret postgres).
	if f.opt.Name != nil && m.Rule == "secret" && f.opt.Name(m.value) {
		return
	}
	if m.Masked == "" {
		m.Masked = Mask(m.value)
	}
	f.spans = append(f.spans, span{m.start, m.end, m.Masked})
	// Part of it is a value found already: the rest is masked in excerpts
	// all the same.
	if !specific && f.overlapsSpecific(m.start, m.end) {
		return
	}
	m.Fingerprint = FingerprintWith(f.opt.Key, m.value)
	k := m.Rule + "\x00" + m.Fingerprint
	if i, ok := f.seen[k]; ok {
		f.all[i].Count++
		return
	}
	m.Count = 1
	m.Line = f.line(m.start)
	f.seen[k] = len(f.all)
	f.all = append(f.all, m)
}

func (f *finder) result() []Match {
	sort.SliceStable(f.all, func(i, j int) bool {
		if ri, rj := Rank(f.all[i].Severity), Rank(f.all[j].Severity); ri != rj {
			return ri > rj
		}
		return f.all[i].start < f.all[j].start
	})
	if len(f.all) > f.opt.Max {
		f.all = f.all[:f.opt.Max]
	}
	// Excerpts are made once every value is known, so that none shows
	// another whole.
	sort.SliceStable(f.spans, func(i, j int) bool { return f.spans[i].start < f.spans[j].start })
	for i := range f.all {
		m := &f.all[i]
		if m.noExcerpt {
			continue
		}
		in := m.inExcerpt
		if in == "" {
			in = m.Masked
		}
		m.Excerpt = f.excerpt(m.start, m.end, in)
	}
	return f.all
}

// line is the number of the line an offset is on, from 1.
func (f *finder) line(off int) int {
	if f.lines == nil {
		f.lines = []int{0}
		for i := 0; i < len(f.text); i++ {
			if f.text[i] == '\n' {
				f.lines = append(f.lines, i+1)
			}
		}
	}
	return sort.SearchInts(f.lines, off+1)
}

// excerptWidth is about how much of a line an excerpt shows.
const excerptWidth = 160

// excerpt is the line of a value, with the value masked, cut around it.
func (f *finder) excerpt(start, end int, masked string) string {
	ls := strings.LastIndexByte(f.text[:start], '\n') + 1
	le := strings.IndexByte(f.text[end:], '\n')
	if le < 0 {
		le = len(f.text)
	} else {
		le += end
	}
	// Other values on the line are masked before it is cut, so that no cut
	// leaves part of one bare.
	before, after := f.shown(ls, start), f.shown(end, le)
	masked = firstLine(masked)
	room := max(excerptWidth-len(masked), 20)
	cutBefore, cutAfter := false, false
	if len(before) > room/2 {
		before, cutBefore = before[len(before)-room/2:], true
	}
	if len(after) > room-len(before) {
		after, cutAfter = after[:max(room-len(before), 0)], true
	}
	before, after = trimToRunes(before, true), trimToRunes(after, false)
	out := strings.TrimLeft(before, " \t") + masked + strings.TrimRight(after, " \t\r")
	if cutBefore {
		out = "…" + out
	}
	if cutAfter {
		out += "…"
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, out)
}

// shown is the text from a to b with the values found in it masked. What
// is left of a value that starts before a, or overlaps the one before it,
// is left out: that value was shown masked already.
func (f *finder) shown(a, b int) string {
	var sb strings.Builder
	at := a
	for _, s := range f.spans {
		if s.start >= b {
			break
		}
		if s.end <= at {
			continue
		}
		if s.start < at {
			at = min(s.end, b)
			continue
		}
		if s.start > at {
			sb.WriteString(f.text[at:s.start])
		}
		sb.WriteString(firstLine(s.masked))
		at = min(s.end, b)
	}
	if at < b {
		sb.WriteString(f.text[at:b])
	}
	return sb.String()
}

// firstLine is a text up to its first line break: a private key spans
// lines, and only its first is shown.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// trimToRunes drops the bytes of a character cut in two, at the start or
// at the end.
func trimToRunes(s string, atStart bool) string {
	if atStart {
		for len(s) > 0 && !utf8.RuneStart(s[0]) {
			s = s[1:]
		}
		return s
	}
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		if r != utf8.RuneError || size > 1 {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}

// ---------------------------------------------------------------- connection strings

// A connection string is a list of key=value pairs, parted by semicolons
// (ADO.NET, ODBC, Npgsql, MySQL, Oracle) or by commas (StackExchange.Redis),
// in any order: Server=db;User Id=sa;Password=..., User Id=scott;Password=
// ...;Data Source=orcl, cache:6380,password=...,ssl=True. A password counts
// when its list also names where it connects or who connects: these keys,
// or a list that starts with host:port, as Redis's do.
var (
	connKeys = regexp.MustCompile(`(?i)(?:^|[;,\s])(server|data source|datasource|address|addr|network address|host|hostname|` +
		`server name|initial catalog|database|dbname|user id|userid|uid|username|user name|service name|sid|driver|dsn|` +
		`provider|abortconnect)\s*=\s*([^;,\r\n]{0,100})`)
	redisHost = regexp.MustCompile(`^\s*[A-Za-z0-9.\-]+:\d{2,5}\s*$`)
)

// connLimit is the longest stretch of text a connection string is looked
// for in: they are short, and a longer one without quotes or line breaks is
// no list of settings.
const connLimit = 4096

// connectionStrings finds the passwords of connection strings. It looks for
// the words password and pwd, and reads the stretch of text around each,
// between quotes, line breaks or angle brackets, once for all the words in
// it.
func (f *finder) connectionStrings() {
	src := f.lower()
	var (
		seg, segEnd = region{}, -1
		strong      bool
		where, who  string
		sep         byte
	)
	for _, at := range wordsAt(src, "password", "pwd") {
		word := "pwd"
		if strings.HasPrefix(src[at:], "password") {
			word = "password"
		}
		if at >= segEnd {
			seg = f.stretch(at)
			segEnd = seg.end
			strong, where, who, sep = false, "", "", ';'
			if seg.end-seg.start <= connLimit {
				strong, where, who, sep = f.connList(seg)
			}
		}
		if !strong || !connBefore(f.text, seg.start, at) {
			continue
		}
		v := at + len(word)
		for v < seg.end && (f.text[v] == ' ' || f.text[v] == '\t') {
			v++
		}
		if v >= seg.end || f.text[v] != '=' || (v+1 < len(f.text) && f.text[v+1] == '=') {
			continue
		}
		v++
		for v < seg.end && (f.text[v] == ' ' || f.text[v] == '\t') {
			v++
		}
		start, end := v, v
		if v < seg.end && f.text[v] == '\'' {
			// Password='a;b': quoted, it may hold the separator.
			start = v + 1
			end = strings.IndexByte(f.text[start:seg.end], '\'')
			if end < 0 {
				continue
			}
			end += start
		} else {
			for end < seg.end && f.text[end] != sep {
				end++
			}
			for end > start && (f.text[end-1] == ' ' || f.text[end-1] == '\t') {
				end--
			}
		}
		value := f.text[start:end]
		if utf8.RuneCountInString(value) > 128 || placeholder(value) || f.overlapsSpecific(start, end) {
			continue
		}
		key := strings.TrimSpace(strings.Join(nonEmpty(where, who), ", "))
		f.add(Match{Rule: "connection-string-password", Title: "Password in a connection string", Severity: High,
			Key: key, start: start, end: end, value: value}, true)
	}
}

// wordsAt finds where any of words (in lower case) are in a text, in order.
func wordsAt(src string, words ...string) []int {
	var at []int
	for _, w := range words {
		for i := 0; ; {
			j := strings.Index(src[i:], w)
			if j < 0 {
				break
			}
			at = append(at, i+j)
			i += j + len(w)
		}
	}
	sort.Ints(at)
	// "password" holds no "pwd", and "pwd" no "password": none is twice.
	return at
}

// stretch is the text around at, up to quotes, line breaks and angle
// brackets, which no connection string holds, or connLimit and a byte
// further each way.
func (f *finder) stretch(at int) region {
	stop := func(c byte) bool {
		return c == '"' || c == '\'' || c == '`' || c == '\n' || c == '\r' || c == '<' || c == '>'
	}
	s := at
	for s > 0 && at-s <= connLimit && !stop(f.text[s-1]) {
		s--
	}
	e := at
	for e < len(f.text) && e-at <= connLimit {
		// A single quote right after = opens a value (Password='a;b'),
		// which may hold the separator: the stretch goes on past it.
		if f.text[e] == '\'' && opensValue(f.text, s, e) {
			lim := min(len(f.text), at+connLimit+1)
			if i := strings.IndexByte(f.text[e+1:max(lim, e+1)], '\''); i >= 0 {
				e += i + 2
				continue
			}
		}
		if stop(f.text[e]) {
			break
		}
		e++
	}
	return region{s, e}
}

// opensValue tells whether the quote at q comes right after an = (spaces
// aside), after start.
func opensValue(text string, start, q int) bool {
	i := q
	for i > start && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	return i > start && text[i-1] == '='
}

// connList reads a stretch of text as a connection string: whether it
// names where it connects or who connects (strong), which server and which
// user it names, and what parts its pairs.
func (f *finder) connList(seg region) (strong bool, where, who string, sep byte) {
	text := f.text[seg.start:seg.end]
	sep = ';'
	if !strings.Contains(text, ";") && strings.Contains(text, ",") {
		sep = ','
	}
	for _, loc := range connKeys.FindAllStringSubmatchIndex(text, -1) {
		strong = true
		k := strings.ToLower(text[loc[2]:loc[3]])
		v := strings.TrimSpace(text[loc[4]:loc[5]])
		pair := text[loc[2]:loc[3]] + "=" + v
		switch k {
		case "server", "data source", "datasource", "address", "addr", "network address", "host", "hostname", "server name":
			if where == "" && v != "" {
				where = pair
			}
		case "user id", "userid", "uid", "username", "user name":
			if who == "" && v != "" {
				who = pair
			}
		}
	}
	if first, _, _ := strings.Cut(text, string(sep)); sep == ',' && redisHost.MatchString(first) {
		strong = true
		where = strings.TrimSpace(first)
	}
	return strong, where, who, sep
}

// connBefore tells whether a key at at starts a pair of the list that
// starts at start: the list starts there, or a separator comes before it.
func connBefore(text string, start, at int) bool {
	i := at
	for i > start && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	return i == start || text[i-1] == ';' || text[i-1] == ','
}

func nonEmpty(s ...string) []string {
	var out []string
	for _, x := range s {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ---------------------------------------------------------------- values set to names

// A value set to a name: NAME=value or name: value, one per line (.env,
// properties, YAML, a list's "- NAME=value" and a Dockerfile's ENV too);
// -Dname=value and --name=value among other words (a JAVA_OPTS, a command
// line), and NAME=value among them (docker run -e NAME=value); "name":
// "value" and name="value" anywhere (JSON, JavaScript, XML attributes);
// <name>value</name> (XML).
var (
	lineAssign   = regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)*(?:(?:export|set|SET|ENV|ARG)[ \t]+)?(["']?)([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,100})[ \t]*([=:])[ \t]*([^\r\n]+)\r?$`)
	optionAssign = regexp.MustCompile(`(?:^|[\s"'])(?:-D|--?)([A-Za-z_][A-Za-z0-9_.\-]{0,100})=([^\s"'\x60]{1,300})`)
	wordAssign   = regexp.MustCompile(`(?:^|[\s"';&|(]|-e|--env=)([A-Z][A-Z0-9_]{1,100})=([^\s"'\x60]{1,300})`)
	xmlAssign    = regexp.MustCompile(`<([A-Za-z_][A-Za-z0-9_.:\-]{0,60})>([^<\r\n]{1,256})</([A-Za-z_][A-Za-z0-9_.:\-]{0,60})>`)
	// <name><![CDATA[value]]></name>: a value with any signs in it.
	xmlCDATA = regexp.MustCompile(`<([A-Za-z_][A-Za-z0-9_.:\-]{0,60})>\s{0,100}<!\[CDATA\[([^\r\n]{1,256}?)\]\]>\s{0,100}</([A-Za-z_][A-Za-z0-9_.:\-]{0,60})>`)
)

// longest is how long a value may be that is no more than a value set to
// such a name; a longer one counts when nothing but a key or a token is
// written so (longSecret).
const longest = 300

// assigned is a value found set to a name. The value is as it is meant,
// without what its quotes needed: start and end are where it is written.
type assigned struct {
	key, value string
	start, end int
	// kind is what the name stands for, when the name alone does not tell.
	kind string
}

func (f *finder) assignments() {
	var all []assigned
	if f.opt.Context == Config {
		for _, loc := range lineAssign.FindAllStringSubmatchIndex(f.text, -1) {
			if a, ok := f.lineValue(loc); ok {
				all = append(all, a)
			}
		}
		for _, loc := range optionAssign.FindAllStringSubmatchIndex(f.text, -1) {
			all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: f.text[loc[4]:loc[5]], start: loc[4], end: loc[5]})
		}
		comment := f.comments()
		for _, loc := range wordAssign.FindAllStringSubmatchIndex(f.text, -1) {
			// What is commented out is an example more often than not.
			if v := strings.TrimRight(f.text[loc[4]:loc[5]], ";,"); v != "" && !comment(loc[2]) && classify(f.text[loc[2]:loc[3]]) != "user" {
				all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: v, start: loc[4], end: loc[4] + len(v)})
			}
		}
	}
	all = append(all, quoted(f.text, f.opt.Context != Code)...)
	all = append(all, f.namedValues()...)
	if f.opt.Context != Code {
		values := xmlAssign.FindAllStringSubmatchIndex(f.text, -1)
		if strings.Contains(f.text, "<![CDATA[") {
			values = append(values, xmlCDATA.FindAllStringSubmatchIndex(f.text, -1)...)
		}
		for _, loc := range values {
			if f.text[loc[2]:loc[3]] != f.text[loc[6]:loc[7]] {
				continue
			}
			all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: f.text[loc[4]:loc[5]], start: loc[4], end: loc[5]})
		}
	}
	strict := f.opt.Context != Config
	// The same value can be read twice (NAME="value" on a line of its own
	// is read whole and quoted): by where they start, those that overlap
	// one taken already are left.
	sort.SliceStable(all, func(i, j int) bool { return all[i].start < all[j].start })
	reach, judged := 0, -1
	for _, a := range all {
		// The value of a line was judged whole: not its first word again.
		if a.start < reach || a.start == judged {
			continue
		}
		kind := cmp.Or(a.kind, classify(a.key))
		// "Jwt": {"Key": "..."} in appsettings.json, jwt:\n  key: ... in
		// YAML: a key alone says what it is with the name of its object.
		if kind == "" && strings.EqualFold(a.key, "key") {
			if p := f.parentKey(a.start); p != "" {
				if kind = classify(p + a.key); kind != "" {
					a.key = p + ":" + a.key
				}
			}
		}
		if kind != "" {
			judged = a.start
		}
		if kind == "" || placeholder(a.value) || pathOrCount(kind, a.value) || (!strict && f.psqlVariable(a)) ||
			(len(a.value) > longest && !longSecret(a.value)) {
			continue
		}
		m := Match{Key: a.key, start: a.start, end: a.end, value: a.value}
		switch {
		case kind == "user":
			if strict || strings.ContainsAny(a.value, " \t") {
				continue
			}
			m.Rule, m.Title, m.Severity = "user-name", "User name", Low
			// A user name tells little alone and is no secret: it is shown.
			m.Masked = a.value
		case kind == "password" && passwordHash(a.value):
			m.Rule, m.Title, m.Severity = "password-hash", "Password hash", High
		case strict && !looksSecret(a.value):
			continue
		case kind == "password":
			m.Rule, m.Title, m.Severity = "password", "Password", High
		default:
			m.Rule, m.Title, m.Severity = "secret", "Secret or token", High
		}
		reach = a.end
		f.add(m, false)
	}
}

// lineValue is the value of a line that sets one (lineAssign's match loc).
func (f *finder) lineValue(loc []int) (assigned, bool) {
	quote, key, yaml := f.text[loc[2]:loc[3]], f.text[loc[4]:loc[5]], f.text[loc[6]] == ':'
	v, start := f.text[loc[8]:loc[9]], loc[8]
	if quote != "" {
		// - "DB_PASSWORD=x": the quotes are around both.
		i := strings.LastIndex(v, quote)
		if yaml || i < 1 {
			return assigned{}, false
		}
		return assigned{key: key, value: plain(v[:i], quote[0]), start: start, end: start + i}, true
	}
	if yaml {
		if blockScalar.MatchString(v) {
			// The value is on the lines below.
			v, start = f.blockValue(loc[4]-1-strings.LastIndexByte(f.text[:loc[4]], '\n'), loc[1])
			return assigned{key: key, value: v, start: start, end: start + len(v)}, v != ""
		}
		if loc := yamlMark.FindStringIndex(v); loc != nil {
			v, start = v[loc[1]:], start+loc[1] // &name value, !!str value
		}
		if yamlRef.MatchString(v) {
			return assigned{}, false
		}
	}
	v, start, end := unquote(v, start)
	return assigned{key: key, value: v, start: start, end: end}, true
}

var (
	// blockScalar is what stands for a value of YAML written on the lines
	// below it: |, |-, >2.
	blockScalar = regexp.MustCompile(`^[|>][0-9+\-]{0,2}[ \t]*(?:#.*)?$`)
	// yamlMark is what may come before a value: a name for it, or its type.
	yamlMark = regexp.MustCompile(`^(?:&[A-Za-z0-9_.\-]+|!![a-z]+)[ \t]+`)
	// yamlRef is what stands for a value kept elsewhere: *name, and the
	// tags of Ansible (!vault), Home Assistant (!secret) and
	// CloudFormation (!Ref).
	yamlRef = regexp.MustCompile(`^(?:[*&][A-Za-z0-9_.\-]+|!(?:vault|secret|include|env|ENV|env_var|file|reference|Ref|GetAtt|Sub|ImportValue)\b.*)[ \t]*$`)
)

// blockValue is the value under a key of YAML at column col, on the lines
// after from: a line of its own indented more. More than one are a file,
// not a value.
func (f *finder) blockValue(col, from int) (string, int) {
	value, at := "", 0
	for from < len(f.text) {
		start := from + 1 // past the line break
		if start > len(f.text) {
			break
		}
		end := len(f.text)
		if i := strings.IndexByte(f.text[start:], '\n'); i >= 0 {
			end = start + i
		}
		from = end
		line := strings.TrimRight(f.text[start:end], " \t\r")
		if line == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent <= col {
			break
		}
		if value != "" {
			return "", 0
		}
		value, at = line[indent:], start+indent
	}
	return value, at
}

// comments tells whether an offset is on a line that is a comment. It is
// asked for offsets in order.
func (f *finder) comments() func(off int) bool {
	last, is := 0, false
	return func(off int) bool {
		n := f.line(off)
		if n == last {
			return is
		}
		last = n
		rest := strings.TrimLeft(f.text[f.lines[n-1]:off], " \t")
		is = strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, ";") || strings.HasPrefix(rest, "--")
		return is
	}
}

// credentialFields are up to three fields of a Keycloak credential with a
// plain value ("temporary": false, "userLabel": "..."), 366 characters at
// most each.
const credentialFields = `(?:\s{0,100},\s{0,100}"[A-Za-z]{1,40}"\s{0,10}:\s{0,10}(?:true|false|null|-?\d{1,20}|"[^"\\]{0,100}")){0,3}`

// Values whose name is in a field next to them, not before them.
var (
	// <add key="SmtpPassword" value="..."/> of web.config and app.config,
	// and the like.
	xmlNamed = whole(`(?i)<(?:add|parameter|param|property|setting|variable|env)\b([^<>]{1,1000})>`)
	xmlAttr  = regexp.MustCompile(`(?i)(?:^|\s)(key|name|value)\s*=\s*(?:"([^"]{0,500})"|'([^']{0,500})')`)
	// <setting name="ApiKey" serializeAs="String"><value>...</value></setting>
	// of a .NET settings file.
	xmlSetting = whole(`(?i)<setting\b[^<>]{0,300}?\bname\s*=\s*["']([^"'<>]{1,100})["'][^<>]{0,300}>\s{0,100}<value>([^<]{1,500})</value>`)
	// {"name": "X", "value": "Y"}: environment variables in JSON, and the app
	// settings of Azure App Service, where "slotSetting" may come between.
	jsonNamed = whole(`"name"\s{0,10}:\s{0,10}"([^"\\]{1,100})"\s{0,10},\s{0,10}(?:"[A-Za-z]{1,30}"\s{0,10}:\s{0,10}(?:true|false|null|\d{1,10})\s{0,10},\s{0,10})?"value"\s{0,10}:\s{0,10}"((?:[^"\\]|\\.){0,500})"`)
	// - name: X and value: Y on the line after it: environment variables in
	// YAML.
	yamlNamed = hinted(`(?m)^[ \t]{0,40}-?[ \t]{0,10}name:[ \t]{0,10}["']?([A-Za-z_][A-Za-z0-9_.\-]{0,100})["']?[ \t]{0,10}\r?\n[ \t]{0,40}value:[ \t]{0,10}([^\r\n]{1,300})\r?$`,
		51, 5+10+1+101+1+10+2+40+6+10+4*300+1, "name:")
	// "credentials": [{"type": "password", "value": "..."}]: a user's
	// password in the open, in a Keycloak realm to import. Up to three of
	// the credential's other fields may stand between the two, as in a
	// realm sorted by key ("type", "userLabel", "value").
	credentialAfter = hinted(`"type"\s{0,10}:\s{0,10}"password"`+credentialFields+`\s{0,100},\s{0,100}"value"\s{0,10}:\s{0,10}"((?:[^"\\]|\\.){1,256})"`,
		6+21, 10+3*366+201+7+21+514, `"password"`)
	credentialBefore = hinted(`"value"\s{0,10}:\s{0,10}"((?:[^"\\]|\\.){1,256})"`+credentialFields+`\s{0,100},\s{0,100}"type"\s{0,10}:\s{0,10}"password"`,
		7+21+514+3*366+201+6+21, 10, `"password"`)
	// CREATE ROLE app LOGIN PASSWORD '...' (PostgreSQL), CREATE USER
	// 'app'@'%' IDENTIFIED BY '...' (MySQL) of a database's init script:
	// a password with no name and no = before it. A quote is doubled in
	// it, or escaped by a backslash (MySQL).
	sqlPassword = folded(`(?i)\b(?:create|alter)\s{1,10}(?:role|user|login)\b[^;]{0,200}?\b(?:password|identified(?:\s{1,10}with\s{1,10}[a-z0-9_]{1,64})?\s{1,10}by)\s{1,10}'((?:[^'\\\r\n]|''|\\[^\r\n]){1,256})'`,
		1, 6+10+5+200+110+10+514, "create", "alter")
	// \set app_password '...' of a psql script.
	psqlSet = hinted(`(?m)^[ \t]{0,40}\\set[ \t]{1,10}([A-Za-z_][A-Za-z0-9_]{0,62})[ \t]{1,10}'((?:[^'\\\r\n]|''|\\[^\r\n]){1,256})'`,
		41, 4+10+63+10+514, `\set`)
	// Settings with a space before the value, whose names do not end like a
	// secret's or are written in no other way: requirepass and masterauth
	// of redis.conf, Redis Sentinel's auth-pass, keepalived's auth_pass.
	spacedPassword = hinted(`(?m)^[ \t]{0,40}(requirepass|masterauth|auth_pass|sentinel[ \t]{1,10}auth-pass[ \t]{1,10}\S{1,100})[ \t]{1,10}([^\r\n]{1,300})\r?$`,
		41, 11+10+9+10+4*100+10+4*300+1, "requirepass", "masterauth", "auth_pass", "sentinel")
	// //registry.example.org/:_authToken=... of an .npmrc.
	npmLogin = hinted(`:(_authToken|_password|_auth)[ \t]{0,10}=[ \t]{0,10}([^\s"']{4,300})`, 0, 11+10+1+10+4*300, ":_auth", ":_password")
)

// namedValues finds the values whose names are in a field next to them.
func (f *finder) namedValues() []assigned {
	var all []assigned
	for _, loc := range jsonNamed.find(f) {
		v := f.text[loc[4]:loc[5]]
		if f.opt.Context == Code && strings.Contains(v, `\`) {
			continue
		}
		all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: plain(v, '"'), start: loc[4], end: loc[5]})
	}
	if f.opt.Context == Code {
		return all
	}
	for _, p := range []*pattern{&credentialAfter, &credentialBefore} {
		for _, loc := range p.find(f) {
			all = append(all, assigned{key: "password", value: f.text[loc[2]:loc[3]], start: loc[2], end: loc[3]})
		}
	}
	for _, loc := range sqlPassword.find(f) {
		all = append(all, assigned{key: "PASSWORD", value: f.text[loc[2]:loc[3]], start: loc[2], end: loc[3]})
	}
	for _, loc := range psqlSet.find(f) {
		all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: f.text[loc[4]:loc[5]], start: loc[4], end: loc[5]})
	}
	for _, loc := range npmLogin.find(f) {
		all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: f.text[loc[4]:loc[5]], start: loc[4], end: loc[5], kind: "secret"})
	}
	if f.opt.Context == Config {
		for _, loc := range spacedPassword.find(f) {
			v, start, end := unquote(f.text[loc[4]:loc[5]], loc[4])
			all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: v, start: start, end: end, kind: "password"})
		}
	}
	for _, loc := range xmlNamed.find(f) {
		attrs := f.text[loc[2]:loc[3]]
		var key string
		start, end := -1, -1
		for _, a := range xmlAttr.FindAllStringSubmatchIndex(attrs, -1) {
			v := 4
			if a[4] < 0 {
				v = 6
			}
			switch strings.ToLower(attrs[a[2]:a[3]]) {
			case "key", "name":
				if key == "" {
					key = attrs[a[v]:a[v+1]]
				}
			case "value":
				if start < 0 {
					start, end = loc[2]+a[v], loc[2]+a[v+1]
				}
			}
		}
		if key != "" && start >= 0 {
			all = append(all, assigned{key: key, value: f.text[start:end], start: start, end: end})
		}
	}
	for _, loc := range xmlSetting.find(f) {
		all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: f.text[loc[4]:loc[5]], start: loc[4], end: loc[5]})
	}
	for _, loc := range yamlNamed.find(f) {
		if v := f.text[loc[4]:loc[5]]; blockScalar.MatchString(v) || yamlRef.MatchString(v) {
			continue
		}
		v, start, end := unquote(f.text[loc[4]:loc[5]], loc[4])
		all = append(all, assigned{key: f.text[loc[2]:loc[3]], value: v, start: start, end: end})
	}
	return all
}

// parentKey is the name of the object a value at at is in: Jwt for "Jwt":
// {"Key": "..."} in JSON, jwt for jwt:\n  key: ... in YAML; empty when
// there is none, or it is further back than a few kilobytes.
func (f *finder) parentKey(at int) string {
	from := max(at-min(4096, f.parentLeft()), 0)
	depth, lineSeen := 0, false
	for i := at - 1; i >= from; i-- {
		f.parentRead++
		switch c := f.text[i]; c {
		case '}', ']':
			depth++
		case '[':
			if depth == 0 {
				return "" // in a list
			}
			depth--
		case '{':
			if depth > 0 {
				depth--
				continue
			}
			// "Jwt": { or Jwt: {
			j := i
			for j > from && isSpace(f.text[j-1]) {
				j--
			}
			if j == from || f.text[j-1] != ':' {
				return ""
			}
			j--
			for j > from && isSpace(f.text[j-1]) {
				j--
			}
			end := j
			if j > from && (f.text[j-1] == '"' || f.text[j-1] == '\'') {
				end = j - 1
			}
			k := end
			for k > from && end-k < 100 && keyByte(f.text[k-1]) {
				k--
			}
			return f.text[k:end]
		case '\n':
			// The value's own line: in YAML, what it is indented under.
			if !lineSeen {
				lineSeen = true
				if p := f.yamlParent(i+1, at); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

// yamlParent is the key a YAML line that starts at ls and holds at is
// indented under: the nearest line before it indented less, when that line
// is a key alone (jwt:). Only a few kilobytes are read.
func (f *finder) yamlParent(ls, at int) string {
	indent := 0
	for ls+indent < at && f.text[ls+indent] == ' ' {
		indent++
	}
	if ls+indent >= at || indent == 0 {
		return ""
	}
	// The lines before it, as far back as lo.
	lo := max(ls-min(4096, f.parentLeft()), 0)
	for end := ls - 1; end > lo; { // end: the line break after a line
		start := lo + strings.LastIndexByte(f.text[lo:end], '\n') + 1
		f.parentRead += end - start + 1
		if start == lo && lo > 0 && f.text[lo-1] != '\n' {
			return "" // the line starts further back
		}
		line := f.text[start:end]
		n := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && n < indent {
			// jwt:, - jwt:, "jwt":, jwt: # comment
			if i := strings.Index(trimmed, " #"); i >= 0 {
				trimmed = strings.TrimSpace(trimmed[:i])
			}
			name, ok := strings.CutSuffix(trimmed, ":")
			name = strings.Trim(strings.TrimPrefix(name, "- "), `"'`)
			if !ok || name == "" || strings.ContainsAny(name, " :\"'") {
				return ""
			}
			return name
		}
		end = start - 1
	}
	return ""
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// quoted finds values in quotes set to names that tell something: name:
// "value", "name": "value", name = 'value', name => "value", and
// \"name\": \"value\" of JSON inside a string. It looks for separators,
// then for a name before each and a quoted value after it, and finds what
//
//	([A-Za-z_$][A-Za-z0-9_.\-$]{0,100})(?:\\?["'])?[ \t]*(?::|=>|=)[ \t]*(?:"([^"\\\r\n]+)"|'([^'\\\r\n]+)'|\\"([^"\\\r\n]+)\\")
//
// finds, many times faster than Go runs that over a long text. A value set
// to a name that tells nothing is looked into: "cmd": "app
// --password='...'". Where escapes says so, a value may hold backslashes
// and what they escape ("ab\"cd", "ab\u0026cd"); code has them in patterns
// and in pieces of pages far more than in secrets.
func quoted(text string, escapes bool) []assigned {
	var out []assigned
	last := 0 // where the one found last ends: the next starts after it
	for i := 0; i < len(text); {
		j := strings.IndexAny(text[i:], ":=")
		if j < 0 {
			break
		}
		sep := i + j
		i = sep + 1
		// The value: spaces, a quote, 1 to 256 characters, the same quote.
		v := sep + 1
		if text[sep] == '=' && v < len(text) && text[v] == '>' {
			v++
		}
		for v < len(text) && (text[v] == ' ' || text[v] == '\t') {
			v++
		}
		if v >= len(text) {
			continue
		}
		start, end, next := quotedValue(text, v, escapes)
		if end <= start {
			continue
		}
		// The name: before the separator, spaces and a quote.
		k := sep
		for k > last && (text[k-1] == ' ' || text[k-1] == '\t') {
			k--
		}
		if k > last && (text[k-1] == '"' || text[k-1] == '\'') {
			if k--; k > last && text[k-1] == '\\' {
				k--
			}
		}
		keyEnd := k
		for k > last && keyEnd-k < 101 && keyByte(text[k-1]) {
			k--
		}
		for k < keyEnd && !keyStart(text[k]) {
			k++
		}
		if k == keyEnd {
			continue
		}
		if key := text[k:keyEnd]; classify(key) != "" || strings.EqualFold(key, "key") {
			value := text[start:end]
			if text[v] == '\\' {
				value = plain(plain(value, '"'), '"') // JSON inside a string
			} else {
				value = plain(value, text[v])
			}
			out = append(out, assigned{key: key, value: value, start: start, end: end})
			last, i = next, next
		} else {
			last, i = start, start
		}
	}
	return out
}

// quotedValue is the value whose quote is at v: where it starts and ends,
// and where the text after its quote starts. Without one, end is 0. No
// value goes over a line, and every one ends at the next quote like its
// own: read from every quote after a separator, a text is read a few times
// at most.
func quotedValue(text string, v int, escapes bool) (start, end, next int) {
	q, inner := text[v], false
	start = v + 1
	if q == '\\' && v+1 < len(text) && text[v+1] == '"' {
		q, inner, start = '"', true, v+2
	} else if q != '"' && q != '\'' {
		return 0, 0, 0
	}
	i := start
	for i < len(text) {
		switch c := text[i]; {
		case c == '\r' || c == '\n' || (inner && c == '"'):
			return 0, 0, 0
		case c == q:
			return start, i, i + 1
		case c != '\\':
			i++
		case i+1 >= len(text) || text[i+1] == '\r' || text[i+1] == '\n':
			return 0, 0, 0
		case inner && text[i+1] == '"':
			return start, i, i + 2
		case !escapes:
			return 0, 0, 0
		case inner && text[i+1] == '\\':
			// What the inner string escapes: \\\" and \\\\, \\n, \\u0026.
			rest := text[i+2:]
			if strings.HasPrefix(rest, `\"`) || strings.HasPrefix(rest, `\\`) {
				i += 4
			} else if rest != "" && strings.IndexByte("\\\"\r\n", rest[0]) < 0 {
				i += 3
			} else {
				return 0, 0, 0
			}
		default:
			i += 2
		}
	}
	return 0, 0, 0
}

// plain is a value without what its quotes needed: "ab\"cd" is ab"cd, and
// so is "ab\u0022cd"; in single quotes, two of them in a row are one. A
// value its backslashes make no sense in is left as it is.
func plain(v string, quote byte) string {
	if quote == '\'' {
		return strings.ReplaceAll(strings.ReplaceAll(v, `\'`, `'`), `''`, `'`)
	}
	if !strings.Contains(v, `\`) {
		return strings.ReplaceAll(v, `""`, `"`)
	}
	var s string
	if json.Unmarshal([]byte(`"`+v+`"`), &s) == nil {
		return s
	}
	return strings.ReplaceAll(v, `\"`, `"`)
}

// psqlVariable tells a variable of psql put in quotes, read as a value in
// quotes: CREATE ROLE app LOGIN PASSWORD :'app_password' of an init script
// that runs psql -v app_password="$APP_PASSWORD". The value is a name, set
// elsewhere; a space comes before the colon and none after it, which
// "name": "value" and name: 'value' do not have.
func (f *finder) psqlVariable(a assigned) bool {
	s := a.start
	if s < 3 || f.text[s-1] != '\'' || f.text[s-2] != ':' || (f.text[s-3] != ' ' && f.text[s-3] != '\t') {
		return false
	}
	return psqlName.MatchString(a.value)
}

var psqlName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// keyByte tells the characters of names, and keyStart those names start with.
func keyByte(c byte) bool  { return keyStart(c) || isDigit(c) || c == '.' || c == '-' }
func keyStart(c byte) bool { return isUpper(c) || ('a' <= c && c <= 'z') || c == '_' || c == '$' }

// unquote takes the quotes, a trailing comment and spaces off a value read
// from a line that starts at from. It tells the value, and where all of it
// is written: no part of a value may be left out, as what is not known to
// be part of one is shown.
func unquote(v string, from int) (value string, start, end int) {
	if len(v) < 2 || (v[0] != '"' && v[0] != '\'') {
		if i := strings.Index(v, " #"); i >= 0 {
			v = v[:i]
		}
		v = strings.TrimRight(v, " \t;,")
		return v, from, from + len(v)
	}
	q := v[0]
	n := wordEnd(v, true)
	if n == 0 {
		n = wordEnd(v, false) // 'C:\dir\': the backslash stands for itself
	}
	if n == 0 {
		if n = strings.LastIndexByte(v, q) + 1; n < 2 {
			n = len(v) // the quote is never closed
		}
	}
	word := v[:n]
	if three := strings.Repeat(string(q), 3); len(word) > 6 && strings.HasPrefix(word, three) && strings.HasSuffix(word, three) {
		return word[3 : n-3], from + 3, from + n - 3
	}
	if n >= 2 && word[n-1] == q {
		return plain(word[1:n-1], q), from + 1, from + n - 1
	}
	// Quotes around parts of it: "${A:-"$B"}", "abc"$B.
	return strings.TrimLeft(word, `"'`), from, from + n
}

// wordEnd is where a word that starts with a quote ends, read as a shell
// reads it: "ab\"cd", "ab"cd and 'ab'\"cd" are each one word. It is 0 when
// a quote is never closed.
func wordEnd(v string, escapes bool) int {
	in := byte(0)
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '\\' && (escapes || in == 0):
			i++
		case in != 0:
			if c == in {
				in = 0
			}
		case c == '"' || c == '\'':
			in = c
		case strings.IndexByte(" \t,;)}]&|<>", c) >= 0 || strings.HasPrefix(v[i:], "/>") || strings.HasPrefix(v[i:], "?>"):
			return i
		}
	}
	if in != 0 {
		return 0
	}
	return len(v)
}

// longSecret tells whether a value too long to be a password is a key or a
// token all the same: nothing but the characters those are written with,
// and no order in them.
func longSecret(v string) bool {
	return len(v) <= 8192 && longToken.MatchString(v) && !strings.Contains(v, "://") && Entropy(v) >= 4
}

var longToken = regexp.MustCompile(`^[A-Za-z0-9+/=_.~:\-]+$`)

// classify tells what a name stands for: "password", "secret", "user" or
// nothing worth looking at. Names end with what they hold: dbPassword and
// key-store-password hold passwords, passwordPolicy and password_min_length
// do not.
func classify(key string) string {
	n := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, key)
	if n == "" {
		return ""
	}
	// Tokens that pages and APIs are meant to hand out, and words that
	// merely end like a secret.
	for _, w := range []string{"csrf", "xsrf", "nextpage", "pagetoken", "continuation", "cursor", "synctoken", "idempotency",
		"bypass", "compass"} {
		if strings.Contains(n, w) {
			return ""
		}
	}
	for _, s := range []string{"password", "passwd", "passphrase", "parola", "sifre", "şifre", "pass", "pwd", "pw",
		"passwordhash", "passhash", "pwdhash"} {
		if strings.HasSuffix(n, s) {
			return "password"
		}
	}
	for _, s := range []string{"secret", "secretkey", "secretkeybase", "apikey", "apisecret", "privatekey", "accesskey",
		"signingkey", "encryptionkey", "masterkey", "authkey", "licensekey", "token", "tokens", "credential", "credentials",
		"connectionstring", "connstr",
		// .NET and Azure: Jwt:Key, machineKey's, Service Bus and storage keys.
		"jwtkey", "aeskey", "cryptokey", "hmackey", "symmetrickey", "validationkey", "decryptionkey", "sharedaccesskey",
		"accountkey", "storagekey", "subscriptionkey"} {
		if strings.HasSuffix(n, s) {
			return "secret"
		}
	}
	if n == "login" || n == "loginname" || strings.HasSuffix(n, "username") || strings.HasSuffix(n, "kullanici") ||
		strings.HasSuffix(n, "kullaniciadi") || strings.HasSuffix(n, "user") {
		return "user"
	}
	return ""
}

// placeholder tells a value that stands for one to fill in, or one already
// hidden, from a real one.
func placeholder(v string) bool {
	v = strings.Trim(v, " \t\r\n\"'")
	if v == "" {
		return true
	}
	l := strings.ToLower(v)
	for _, p := range []string{"${", "#{", "{{", "%(", "$(", "<%", "process.env", "env(", "enc(", "{cipher}", "vault:", "secret:", "ref+",
		// Argo CD Image Updater's credentials: from a pull secret, a
		// variable or a script (credentials: pullsecret:argocd/regcred).
		"pullsecret:", "env:", "ext:",
		// machineKey's AutoGenerate,IsolateApps: ASP.NET makes the key.
		"autogenerate",
		// Grafana's $__file{...}, $__env{...} and $__vault{...}, and what a
		// shell puts in: `cat /run/secrets/db`.
		"$__", "`",
		// Names of secrets kept elsewhere: AWS Secrets Manager and SSM,
		// 1Password, an App Service's Key Vault references.
		"arn:aws", "secretsmanager:", "ssm:", "op://", "@microsoft.keyvault("} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	// <your password>, {password}, [password].
	for _, b := range []string{"<>", "{}", "[]"} {
		if len(v) > 2 && v[0] == b[0] && v[len(v)-1] == b[1] {
			return true
		}
	}
	if standIn.MatchString(v) {
		return true
	}
	if m := shellVar.FindStringSubmatch(v); m != nil && (strings.Contains(m[1], "_") || classify(m[1]) != "") {
		return true
	}
	if strings.Contains(v, "****") || strings.Contains(v, "•••") {
		return true
	}
	if r, _ := utf8.DecodeRuneInString(v); strings.Trim(v, string(r)) == "" {
		return true // xxxxxx, ......, ------
	}
	switch l {
	case "null", "nil", "none", "undefined", "true", "false", "yes", "no", "on", "off", "empty", "required",
		"optional", "string", "str", "text", "value", "hidden", "redacted", "masked", "secret", "password", "passwd",
		"pass", "pwd", "token", "your-password", "yourpassword", "your_password", "your-token", "your_token",
		"example", "sample", "dummy", "placeholder", "todo", "tbd", "n/a", "-", "\"\"", "''":
		return true
	}
	return false
}

var (
	// standIn is a value that stands for another: a format verb (%s, {}), a
	// variable of a shell ($DB_PASS, $1, $env:DB_PASS, %DB_PASS%) or a token
	// that a pipeline replaces (__DB_PASS__).
	// The shell's may have more of a command after it: PGPASSWORD=$DB_PASS
	// psql -h db.
	standIn = regexp.MustCompile(`^(?:%[-+# 0-9.]*[a-zA-Z]|\{\}|\$(?:[A-Z_][A-Z0-9_]*|\d)(?:[ \t;|&)].*)?|\$env:[A-Za-z_][A-Za-z0-9_]*|` +
		`%[A-Za-z_][A-Za-z0-9_]*%|__[A-Za-z0-9_.\-]+__|env\.[A-Za-z_][A-Za-z0-9_]*)$`)
	// shellVar is a variable in lower case: $db_password, $pass. One whose
	// name says nothing may be a password that starts with a dollar.
	shellVar = regexp.MustCompile(`^\$([a-z][a-z_]*)(?:[ \t;|&)].*)?$`)
	// filePath is a value that names a file: ./key.pem, ~/.ssh/id_rsa,
	// /run/secrets/db, C:\certs\api.pfx, \\server\share\key.
	filePath = regexp.MustCompile(`^(?:\.{1,2}[\\/]|~/|file:|[A-Za-z]:[\\/]|\\\\[A-Za-z0-9]|/[^/\s]+/)`)
	// count is a number, a size or a time: max_tokens: 4096, token_ttl: 30m.
	count = regexp.MustCompile(`^\d{1,6}(?:\.\d+)?(?:ns|us|ms|s|m|h|d|w|k|K|M|G|Ki|Mi|Gi)?$`)
)

// pathOrCount tells a value set to a name of a secret that is none: the
// file the secret is in (privateKey: /etc/ssl/private/key.pem, password:
// /run/secrets/db), or a number where tokens are counted (max_tokens: 4096,
// num_tokens: 256). A password of digits alone is still one.
func pathOrCount(kind, v string) bool {
	return filePath.MatchString(v) || (kind == "secret" && (count.MatchString(v) || fetchModes[v]))
}

// fetchModes are what a browser's fetch takes as credentials.
var fetchModes = map[string]bool{"include": true, "omit": true, "same-origin": true}

var (
	dottedName = regexp.MustCompile(`^[a-z0-9_\-]+(?:\.[a-z0-9_\-]+)+$`)
	cssValue   = regexp.MustCompile(`^(?:#[0-9a-fA-F]{3,8}|\d+(?:\.\d+)?(?:px|em|rem|%|vh|vw|s|ms))$`)
	dateValue  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)
	version    = regexp.MustCompile(`^v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?$`)
	// identifier is words joined by - or _, such as same-origin or
	// new_password: names in code, not secrets.
	identifier = regexp.MustCompile(`^[A-Za-z]+(?:[-_][A-Za-z]+)*$`)
)

// looksSecret tells, where names label as often as they hold (code, API
// answers), whether a value looks like a secret rather than words, a name
// or an address.
func looksSecret(v string) bool {
	if len(v) < 6 || (len(v) > longest && !longSecret(v)) || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	if strings.Contains(v, "://") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "#/") {
		return false
	}
	if dottedName.MatchString(v) || cssValue.MatchString(v) || dateValue.MatchString(v) || version.MatchString(v) ||
		identifier.MatchString(v) {
		return false
	}
	l := strings.ToLower(v)
	for _, w := range []string{"password", "passwd", "secret", "token", "parola", "sifre", "şifre", "placeholder"} {
		if strings.Contains(l, w) {
			return false
		}
	}
	letters, others := 0, 0
	for _, r := range v {
		if unicode.IsLetter(r) {
			letters++
		} else {
			others++
		}
	}
	if others == 0 {
		// Only letters: a word or a name, unless long and random.
		return len(v) >= 20 && Entropy(v) >= 3.5
	}
	return Entropy(v) >= 2.5
}

// passwordHash tells whether a value set as a password is a hash of one:
// crypt(3) and LDAP schemes, PostgreSQL's SCRAM-SHA-256 and md5 (as
// pg_dumpall writes roles), MySQL's *<SHA-1 of SHA-1>, and bare hex digests.
var hashRE = regexp.MustCompile(`^(?:\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}|\$(?:1|5|6|argon2i|argon2id|argon2d|pbkdf2[-a-z0-9]*|scrypt)\$\S{8,}|\{S?SHA(?:256|512)?\}\S{8,}|SCRAM-SHA-256\$\d{1,7}:[A-Za-z0-9+/=]{8,}\$[A-Za-z0-9+/=]{20,}:[A-Za-z0-9+/=]{20,}|md5[a-f0-9]{32}|\*[A-F0-9]{40}|[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{128})$`)

func passwordHash(v string) bool { return hashRE.MatchString(v) }

// ---------------------------------------------------------------- checks of single rules

// privateKey keeps a key that is one: its body mostly base64, and long
// enough, not the markers a crypto library parses with.
func privateKey(m *Match) bool {
	body := m.value[strings.Index(m.value, "-----")+5:]
	body = body[strings.Index(body, "-----")+5:]
	if i := strings.Index(body, "-----END"); i >= 0 {
		body = body[:i]
	}
	n, ok := 0, 0
	for _, r := range body {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			continue
		}
		n++
		if r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '+' || r == '/' || r == '=' || r == ':' || r == '-' || r == ',') {
			ok++
		}
	}
	if n < 64 || ok*10 < n*9 {
		return false
	}
	first := m.value
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	m.Masked = fmt.Sprintf("%s … (%d)", strings.TrimSpace(first), len(m.value))
	return true
}

// privateKeyBase64 keeps base64 of a private key, not of a certificate.
func privateKeyBase64(m *Match) bool {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m.value, "="))
	if err != nil {
		return false
	}
	// A certificate may come before the key.
	i := pemPrivateKey.FindIndex(b)
	return i != nil && privateKey(&Match{value: string(b[i[0]:])})
}

var pemPrivateKey = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)

// registryLogin keeps base64 of a user and a password.
func registryLogin(m *Match) bool {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m.value, "="))
	if err != nil || !utf8.Valid(b) {
		return false
	}
	user, password, ok := strings.Cut(string(b), ":")
	return ok && user != "" && !placeholder(password) && !strings.ContainsFunc(string(b), unicode.IsControl)
}

// jwt keeps a token whose header is one; an expired token matters less,
// one signed with "none" more.
func jwt(m *Match) bool {
	parts := strings.Split(m.value, ".")
	var head struct {
		Alg string `json:"alg"`
	}
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "=")); err != nil || json.Unmarshal(b, &head) != nil || head.Alg == "" {
		return false
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "=")); err == nil {
		_ = json.Unmarshal(b, &claims)
	}
	switch {
	case strings.EqualFold(head.Alg, "none"):
		m.Severity, m.Title = High, "Unsigned JSON Web Token (alg none)"
	case claims.Exp > 0 && time.Unix(int64(claims.Exp), 0).Before(now()):
		m.Severity, m.Title = Low, "Expired JSON Web Token"
	}
	return true
}

// turkishID checks the two check digits of a Turkish identity number.
func turkishID(v string) bool {
	if len(v) != 11 || v[0] == '0' {
		return false
	}
	d := make([]int, 11)
	for i := range v {
		d[i] = int(v[i] - '0')
	}
	odd := d[0] + d[2] + d[4] + d[6] + d[8]
	even := d[1] + d[3] + d[5] + d[7]
	if ((odd*7-even)%10+10)%10 != d[9] {
		return false
	}
	sum := 0
	for _, x := range d[:10] {
		sum += x
	}
	if sum%10 != d[10] {
		return false
	}
	return strings.Trim(v, v[:1]) != "" // not 11111111110-like runs
}

// cardNumber keeps a number of a card's length, issuer and check digit.
func cardNumber(m *Match) bool {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, m.value)
	if len(digits) < 13 || len(digits) > 19 || strings.Trim(digits, digits[:1]) == "" {
		return false
	}
	// Each issuer's numbers have a length of their own; other numbers that
	// start like them are none (a time in nanoseconds, an order's number).
	issuer := false
	for _, p := range []string{"4", "51", "52", "53", "54", "55", "2221", "2222", "2223", "2224", "2225", "2226", "2227", "2228",
		"2229", "223", "224", "225", "226", "227", "228", "229", "23", "24", "25", "26", "270", "271", "2720", "34", "37",
		"6011", "65", "9792", "35"} {
		if strings.HasPrefix(digits, p) {
			switch n := len(digits); p {
			case "4":
				issuer = n == 13 || n == 16 || n == 19
			case "34", "37":
				issuer = n == 15
			case "6011", "65", "35":
				issuer = n >= 16
			default:
				issuer = n == 16
			}
			break
		}
	}
	if !issuer || !luhn(digits) {
		return false
	}
	m.Masked = digits[:4] + "…" + digits[len(digits)-2:] + fmt.Sprintf(" (%d)", len(digits))
	return true
}

func luhn(digits string) bool {
	sum, double := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// iban checks an IBAN's check digits (ISO 13616: mod 97 = 1).
func iban(v string) bool {
	s := strings.ReplaceAll(v, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	s = s[4:] + s[:4]
	rem := 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			rem = (rem*10 + int(r-'0')) % 97
		case r >= 'A' && r <= 'Z':
			n := int(r-'A') + 10
			rem = (rem*100 + n) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// privateAddress keeps an address whose four parts are bytes, and which is
// not part of a longer dotted number, such as a version.
func privateAddress(text string, start, end int) bool {
	if start > 0 && (text[start-1] == '.' || (text[start-1] >= '0' && text[start-1] <= '9')) {
		return false
	}
	if end+1 < len(text) && text[end] == '.' && text[end+1] >= '0' && text[end+1] <= '9' {
		return false
	}
	for _, p := range strings.Split(text[start:end], ".") {
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		n := 0
		for _, r := range p {
			n = n*10 + int(r-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- counted rules

func (f *finder) counted() {
	for _, c := range countedRules {
		if c.personal && f.opt.Context == Code {
			continue
		}
		var values []string
		var found []region
		set := map[string]bool{}
		for _, loc := range c.find(f) {
			if c.check != nil && !c.check(f.text, loc[0], loc[1]) {
				continue
			}
			found = append(found, region{loc[0], loc[1]})
			if v := strings.ReplaceAll(f.text[loc[0]:loc[1]], " ", ""); !set[v] {
				set[v] = true
				values = append(values, v)
			}
		}
		if len(values) < c.atLeast {
			continue
		}
		first, firstEnd := found[0].start, found[0].end
		if !c.show {
			for _, r := range found {
				f.spans = append(f.spans, span{r.start, r.end, maskPersonal(strings.ReplaceAll(f.text[r.start:r.end], " ", ""))})
			}
		}
		shown := make([]string, 0, 5)
		for _, v := range values[:min(5, len(values))] {
			if c.show {
				shown = append(shown, v)
			} else {
				shown = append(shown, maskPersonal(v))
			}
		}
		sorted := append([]string(nil), values...)
		sort.Strings(sorted)
		m := Match{Rule: c.id, Title: c.title, Severity: c.severity, Masked: strings.Join(shown, ", "),
			start: first, end: firstEnd, value: strings.Join(sorted, "\n")}
		if len(values) > len(shown) {
			m.Masked += fmt.Sprintf(" … (+%d)", len(values)-len(shown))
		}
		m.Fingerprint = FingerprintWith(f.opt.Key, m.value)
		m.Count = len(values)
		m.Line = f.line(first)
		if c.show {
			m.inExcerpt = f.text[first:firstEnd]
		} else {
			m.noExcerpt = true
		}
		f.all = append(f.all, m)
	}
}

// maskPersonal masks an e-mail address or a phone number: the start of
// the name and the domain of an address, the end of a number.
func maskPersonal(v string) string {
	if at := strings.IndexByte(v, '@'); at > 0 {
		return v[:1] + "…" + v[at:]
	}
	if len(v) > 4 {
		return "…" + v[len(v)-4:]
	}
	return "…"
}

// ---------------------------------------------------------------- helpers

// Mask shows the start of a value, a quarter of it at most and never more
// than four characters, and its length.
func Mask(v string) string {
	r := []rune(v)
	show := min(len(r)/4, 4)
	return fmt.Sprintf("%s…(%d)", string(r[:show]), len(r))
}

// Fingerprint is the start of a value's SHA-256, in hex.
func Fingerprint(v string) string { return FingerprintWith(nil, v) }

// FingerprintWith is the start of a value's HMAC-SHA-256 with key, in hex;
// without a key, of its SHA-256.
func FingerprintWith(key []byte, v string) string {
	if len(key) == 0 {
		sum := sha256.Sum256([]byte(v))
		return hex.EncodeToString(sum[:6])
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(v))
	return hex.EncodeToString(mac.Sum(nil)[:6])
}

// NameKind tells what a name such as DB_PASSWORD or apiKey stands for:
// "password", "secret", "user", or "" for none of them.
func NameKind(name string) string { return classify(name) }

// Entropy is the Shannon entropy of a string, in bits per character.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	e := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

// Rank orders severities: 4 for critical down to 1 for low, 0 otherwise.
func Rank(severity string) int {
	switch strings.ToUpper(severity) {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}
