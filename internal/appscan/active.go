package appscan

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// The active checks send made-up input. None of it can do harm: a marker
// of letters and a tag of no meaning, a quote, an address of the reserved
// .invalid domain, which no one can own, and the identities' own tokens,
// changed so that a careful app refuses them.
const (
	// maxActive bounds the active checks' requests; maxParams the query
	// parameters tried.
	maxActive = 80
	maxParams = 20
	// redirectTo is where the open redirect check asks to be sent.
	redirectTo = "https://kartal-gozu.invalid/"
)

// redirectParams are the names of parameters that say where to go next.
var redirectParams = map[string]bool{
	"redirect": true, "redirect_url": true, "redirecturl": true, "redirect_uri": true, "redirecturi": true,
	"return": true, "returnurl": true, "return_url": true, "returnto": true, "return_to": true, "next": true,
	"url": true, "continue": true, "goto": true, "dest": true, "destination": true, "target": true, "to": true,
	"callback": true, "forward": true, "rurl": true, "redir": true,
}

// active runs the active checks, within maxActive requests.
func (s *scanner) active() {
	limit := s.used + maxActive
	if limit < s.max {
		saved := s.max
		s.max = limit
		defer func() { s.max = saved }()
	}
	s.tokenTampering()
	s.inputChecks()
}

// tokenTampering asks for an address only signed-in users get with each
// identity's token changed: its signature altered, then unsigned (alg
// none); and with the token in the address instead of a header, where
// logs and browsers' histories keep it.
func (s *scanner) tokenTampering() {
	done := map[int]bool{}
	for _, p := range s.protected {
		if done[p.who] {
			continue
		}
		done[p.who] = true
		id := s.opt.Identities[p.who]
		before, tok, after, ok := jwtIn(id.Value)
		if ok {
			parts := strings.Split(tok, ".")
			if len(parts[2]) > 0 {
				sig := []byte(parts[2])
				// The first character holds six bits of the signature:
				// changing it changes the signature, whatever its length.
				if sig[0] == 'A' {
					sig[0] = 'B'
				} else {
					sig[0] = 'A'
				}
				changed := parts[0] + "." + parts[1] + "." + string(sig)
				if s.acceptedAs(p, id.Header, before+changed+after) {
					f := finding("app-jwt-signature-unchecked", s.shown(p.page.url))
					f.Identity = id.Name
					f.Detail = "a token whose signature was changed was answered as the right one: anyone can make tokens"
					s.add(f, "")
				}
			}
			none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
			if s.acceptedAs(p, id.Header, before+none+after) {
				f := finding("app-jwt-alg-none-accepted", s.shown(p.page.url))
				f.Identity = id.Name
				f.Detail = "a token without a signature (alg none) was answered as the right one: anyone can make tokens"
				s.add(f, "")
			}
		}
		if !strings.EqualFold(id.Header, "Authorization") {
			continue
		}
		raw := id.Value
		if scheme, rest, ok := strings.Cut(raw, " "); ok && strings.EqualFold(scheme, "bearer") {
			raw = rest
		}
		u := *p.page.url
		q := u.Query()
		q.Set("access_token", raw)
		u.RawQuery = q.Encode()
		s.unscoped = true
		a, err := s.get(&u, -1, nil)
		s.unscoped = false
		if err != nil {
			if errors.Is(err, errBudget) || s.ctx.Err() != nil {
				return
			}
			continue
		}
		if same(a, p.page) {
			f := finding("app-token-in-query", s.shown(p.page.url))
			f.Identity = id.Name
			f.Detail = "the token is taken from ?access_token= too: logs and browsers' histories keep addresses"
			s.add(f, "")
		}
	}
}

// acceptedAs says an address is answered with value in the identity's
// header as it was with the identity's own token.
func (s *scanner) acceptedAs(p signedIn, header, value string) bool {
	a, err := s.get(p.page.url, -1, http.Header{http.CanonicalHeaderKey(header): {value}})
	return err == nil && same(a, p.page)
}

// inputChecks tries the query parameters of the addresses the crawl saw,
// and of the forms that send with GET: whether what is sent is shown back
// unencoded in a page, whether a quote makes a database fail, and whether
// a parameter that says where to go next sends anywhere.
func (s *scanner) inputChecks() {
	marker := "kgz" + s.rnd
	probe := marker + `"><kgz` + s.rnd + `>`
	shownBack := "<kgz" + s.rnd + ">"
	tried := map[string]bool{}
	n := 0
	for _, u := range s.params {
		for _, name := range sortedKeys(u.Query()) {
			k := u.EscapedPath() + "?" + name
			if tried[k] || n >= maxParams {
				continue
			}
			tried[k] = true
			n++
			who := s.whoFound(u)
			at := u.EscapedPath() + "?" + name + "="
			if redirectParams[strings.ToLower(name)] {
				p, err := s.get(with(u, name, redirectTo), who, nil)
				if errors.Is(err, errBudget) {
					return
				}
				if err == nil && p.status >= 300 && p.status < 400 {
					if loc, err := url.Parse(p.header.Get("Location")); err == nil && strings.EqualFold(loc.Hostname(), "kartal-gozu.invalid") {
						f := finding("app-open-redirect", at)
						f.Key = name
						f.Detail = "it sends to any address given: links that seem to be the app's lead elsewhere"
						s.add(f, at)
					}
				}
				continue
			}
			p, err := s.get(with(u, name, probe), who, nil)
			if errors.Is(err, errBudget) {
				return
			}
			if err == nil && p.html() && strings.Contains(string(p.body), shownBack) {
				f := finding("app-reflected-input", at)
				f.Key = name
				f.Identity = s.identityName(who)
				f.Detail = "a made-up tag sent in it came back as a tag: a link could run scripts in the app's pages"
				s.add(f, at)
			}
			base, err := s.get(u, who, nil)
			if errors.Is(err, errBudget) {
				return
			}
			if err != nil || sqlError(base.body) {
				continue
			}
			quoted, err := s.get(with(u, name, u.Query().Get(name)+"'"), who, nil)
			if errors.Is(err, errBudget) {
				return
			}
			if err == nil && sqlError(quoted.body) {
				f := finding("app-sql-error", at)
				f.Key = name
				f.Identity = s.identityName(who)
				f.Detail = "a quote added to it made the database fail: what is sent may be run as SQL"
				s.add(f, at)
			}
		}
	}
}

// whoFound is the identity to ask an address as: the first, when there is
// one, as the crawl did.
func (s *scanner) whoFound(*url.URL) int {
	if len(s.opt.Identities) > 0 {
		return 0
	}
	return -1
}

// with is an address with a query parameter set to value.
func with(u *url.URL, name, value string) *url.URL {
	v := *u
	q := v.Query()
	q.Set(name, value)
	v.RawQuery = q.Encode()
	return &v
}

func sortedKeys(q url.Values) []string {
	out := make([]string, 0, len(q))
	for k := range q {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
