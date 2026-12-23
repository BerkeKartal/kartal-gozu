package appscan

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// signedIn is an answer only an identity got: anyone asking for the same
// was told to sign in.
type signedIn struct {
	who  int
	page *page
}

// signInChecks asks again as anyone for what the identities were answered,
// and compares. Where anyone is answered alike, while the app makes anyone
// sign in elsewhere, a guard is missing.
func (s *scanner) signInChecks() {
	if len(s.opt.Identities) == 0 {
		return
	}
	differs := make([]bool, len(s.opt.Identities))
	refused := make([]bool, len(s.opt.Identities))
	var open []*page
	// An address each user was answered is asked for as anyone once: what
	// anyone is answered there is kept, as small as the users' answers, and
	// compared with each of theirs.
	anons := map[string]*page{key(s.base): s.home}
	// Past maxCompared addresses, what each user was answered is compared
	// where anyone was asked already. cut says the scan's requests or time
	// ran out: who was answered as anyone is not known then.
	asked, capped, cut := 0, false, false
	for _, p := range s.byWho {
		if p.status == http.StatusUnauthorized {
			refused[p.who] = true
		}
		if cut || !p.ok() || s.soft404(p) || p.script() || strings.Contains(p.media, "css") || strings.HasPrefix(p.media, "image/") {
			continue
		}
		k := key(p.url)
		anon, seen := anons[k]
		if !seen {
			if asked >= maxCompared {
				capped = true
				continue
			}
			asked++
			var err error
			anon, err = s.get(p.url, -1, nil)
			if errors.Is(err, errBudget) || s.ctx.Err() != nil {
				cut = true
				continue
			}
			if err == nil {
				anon = s.keep(anon)
			}
			anons[k] = anon
		}
		if anon == nil {
			continue
		}
		switch {
		case s.needsSignIn(anon, p):
			differs[p.who] = true
			s.protected = append(s.protected, signedIn{p.who, p})
		case same(anon, p):
			if p.data() {
				open = append(open, p)
			}
		default:
			differs[p.who] = true
		}
	}
	if capped {
		s.skip(fmt.Sprintf("only the first %d of the addresses signed-in users were answered were asked for again as anyone", maxCompared))
	}
	s.othersSignedIn(differs, refused)
	cut = cut || s.used >= s.max || s.ctx.Err() != nil
	if len(s.protected) > 0 {
		for _, p := range open {
			if !s.amongProtected(p) {
				continue
			}
			f := finding("app-no-auth", s.shown(p.url))
			f.Detail = fmt.Sprintf("anyone is answered %d with the same %d bytes as %s, while other addresses ask anyone to sign in",
				p.status, p.size, s.identityName(p.who))
			s.add(f, f.Path)
		}
	}
	for i, id := range s.opt.Identities {
		// A token that says when it ends says why it was refused: tokens
		// often last minutes, and a scan given one earlier is too late. One
		// that had ended well before, and was answered where anyone is told
		// to sign in, says the app does not look when its tokens end.
		exp, ok := expiry(id)
		at := slices.IndexFunc(s.protected, func(x signedIn) bool { return x.who == i })
		switch {
		case ok && at >= 0 && exp.Before(s.start.Add(-clockSkew)) && tokenAlone(id.Value):
			f := finding("app-jwt-expired-accepted", s.shown(s.protected[at].page.url))
			f.Identity = id.Name
			f.Detail = fmt.Sprintf("it expired at %s, before the scan began", exp.Format("2006-01-02 15:04:05 UTC"))
			s.add(f, "")
		case ok && !exp.After(s.start):
			s.skip(fmt.Sprintf("%s's token had expired before the scan began, at %s: give a new one, and scan right after",
				id.Name, exp.Format("2006-01-02 15:04:05 UTC")))
		case ok && !exp.After(s.opt.Now()) && refused[i]:
			s.skip(fmt.Sprintf("%s's token expired during the scan, at %s: what was asked as %s after that was refused; give one that lasts longer, or scan right after giving it",
				id.Name, exp.Format("2006-01-02 15:04:05 UTC"), id.Name))
		case cut || differs[i]:
		case refused[i]:
			s.skip(fmt.Sprintf("the app refused %s's token (401): it may be wrong or have expired", id.Name))
		case slices.ContainsFunc(s.byWho, func(p *page) bool { return p.who == i }):
			s.skip(fmt.Sprintf("the app answered %s as it answers anyone: its token may be wrong, or nothing the scan found needs signing in", id.Name))
		}
	}
}

// amongProtected says an address anyone is answered alike is among those
// that need signing in: not a file (a manifest, a translation), and under
// the same first part of the path as one of them (/api/orders beside
// /api/me). Elsewhere, an app's public data is what it is meant to be.
func (s *scanner) amongProtected(p *page) bool {
	if path.Ext(p.url.Path) != "" {
		return false
	}
	part := firstPart(s.base, p.url)
	if part == "" {
		return false
	}
	return slices.ContainsFunc(s.protected, func(x signedIn) bool { return firstPart(s.base, x.page.url) == part })
}

// firstPart is the first part of an address's path under the base.
func firstPart(base, u *url.URL) string {
	rest := strings.TrimPrefix(u.Path, base.Path)
	part, _, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	return part
}

// othersSignedIn asks for a few of the addresses only signed-in users were
// answered as each user not yet known to be signed in: the crawl asks as
// the first user, so the others were asked for little more than the app's
// root, which a single-page app gives everyone alike. A user answered
// there is signed in, and the active checks try their token too; one
// refused with 403 is signed in, without the rights.
func (s *scanner) othersSignedIn(differs, refused []bool) {
	known := slices.Clone(s.protected)
	for i := range s.opt.Identities {
		if differs[i] {
			continue
		}
		tried := 0
		for _, x := range known {
			if x.who == i || tried >= 3 || differs[i] {
				continue
			}
			tried++
			q, err := s.get(x.page.url, i, nil)
			if errors.Is(err, errBudget) || s.ctx.Err() != nil {
				return
			}
			if err != nil {
				continue
			}
			switch {
			case q.status == http.StatusUnauthorized:
				refused[i] = true
			case q.status == http.StatusForbidden:
				differs[i] = true
			case q.ok() && !s.soft404(q) && !s.needsSignIn(q, x.page):
				differs[i] = true
				s.protected = append(s.protected, signedIn{i, s.keep(q)})
			}
		}
	}
}

// maxCompared bounds the answers asked for again as anyone.
const maxCompared = 150

// loginPath finds where apps send those who must sign in.
var loginPath = regexp.MustCompile(`(?i)log-?in|sign-?in|auth|sso|oauth|openid|account|session|cas/|saml|idp`)

// needsSignIn says an answer to anyone asks to sign in first, where an
// identity's (signed) was answered.
func (s *scanner) needsSignIn(anon, signed *page) bool {
	switch {
	case anon.status == http.StatusUnauthorized || anon.status == http.StatusForbidden:
		return true
	case anon.status >= 300 && anon.status < 400:
		return loginPath.MatchString(anon.header.Get("Location"))
	case anon.ok() && anon.html() && !signed.html():
		return true // an API's address that gives anyone a page: the sign-in's
	case anon.ok() && anon.html() && passwordField.Match(anon.body) && !passwordField.Match(signed.body):
		return true
	}
	return false
}

// jwtIn finds a JSON Web Token in an identity's value: the whole of it,
// after a scheme ("Bearer "), or a cookie's value. before and after are
// what is around it, to put a changed one in its place.
func jwtIn(v string) (before, token, after string, ok bool) {
	for _, m := range jwtFind.FindAllStringIndex(v, -1) {
		if m[0] > 0 && !strings.ContainsRune(" =;\t,", rune(v[m[0]-1])) {
			continue
		}
		if m[1] < len(v) && !strings.ContainsRune(" ;\t,", rune(v[m[1]])) {
			continue
		}
		if _, ok := readJWT(v[m[0]:m[1]]); ok {
			return v[:m[0]], v[m[0]:m[1]], v[m[1]:], true
		}
	}
	return "", "", "", false
}

var jwtFind = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// claims are the parts of a token's payload that the checks read.
type claims struct {
	Alg string
	Exp *float64
	Iat *float64
	All map[string]json.RawMessage
}

func readJWT(token string) (claims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims{}, false
	}
	var head struct {
		Alg string `json:"alg"`
	}
	h, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(h, &head) != nil {
		return claims{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims{}, false
	}
	c := claims{Alg: head.Alg, All: map[string]json.RawMessage{}}
	if json.Unmarshal(b, &c.All) != nil {
		return claims{}, false
	}
	num := func(k string) *float64 {
		// A pointer: null is no number, where a number would stay 0, 1970.
		var f *float64
		if raw, ok := c.All[k]; ok && json.Unmarshal(raw, &f) == nil {
			return f
		}
		return nil
	}
	c.Exp, c.Iat = num("exp"), num("iat")
	return c, true
}

// clockSkew is how long after its end apps take a token, as their clocks
// and the issuer's differ: a minute, often; more is not that.
const clockSkew = 5 * time.Minute

// tokenAlone says a JWT is all a user's header carries, after its scheme:
// beside a session's cookie, an app may well answer the session.
func tokenAlone(v string) bool {
	before, _, after, ok := jwtIn(v)
	scheme := strings.TrimSpace(before)
	return ok && strings.TrimSpace(after) == "" && !strings.ContainsAny(scheme, " =;,")
}

// TokenExpiry is when a token given for a user, a JWT that says it, stops
// being valid: whether the app's next scan comes too late for it.
func TokenExpiry(value string) (time.Time, bool) {
	return expiry(protocol.AppIdentity{Value: value})
}

// expiry is when a user's token, a JWT that says it, stops being valid.
// One that ends after the year 9999 does not end, as far as a scan goes.
func expiry(id protocol.AppIdentity) (time.Time, bool) {
	_, tok, _, ok := jwtIn(id.Value)
	if !ok {
		return time.Time{}, false
	}
	c, ok := readJWT(tok)
	if !ok || c.Exp == nil || math.IsNaN(*c.Exp) || *c.Exp > 253402300799 || *c.Exp < -62135596800 {
		return time.Time{}, false
	}
	return time.Unix(int64(*c.Exp), 0).UTC(), true
}

// secretClaim finds the names of claims that hold secrets.
var secretClaim = regexp.MustCompile(`(?i)^(?:.*_)?(?:password|passwd|pwd|secret|client_secret|api_?key|private_?key|credentials?)$`)

// tokenChecks looks at the identities' tokens themselves: whether they are
// signed, when they end, and what they hold. Anyone who gets one, from a
// browser's storage or a log, reads what it holds.
func (s *scanner) tokenChecks() {
	for _, id := range s.opt.Identities {
		_, tok, _, ok := jwtIn(id.Value)
		if !ok {
			continue
		}
		c, ok := readJWT(tok)
		if !ok {
			continue
		}
		if strings.EqualFold(c.Alg, "none") {
			f := finding("app-jwt-none", "")
			f.Identity = id.Name
			s.add(f, "")
		}
		switch {
		case c.Exp == nil:
			f := finding("app-jwt-no-expiry", "")
			f.Identity = id.Name
			f.Detail = "it has no exp: one stolen works for ever"
			s.add(f, "")
		default:
			from := float64(s.opt.Now().Unix())
			if c.Iat != nil {
				from = *c.Iat
			}
			// In seconds, as a float: a token valid until the year 9999, as
			// some are made never to end, is more than a Duration holds.
			if life := *c.Exp - from; life > 24*60*60 {
				f := finding("app-jwt-long", "")
				f.Identity = id.Name
				f.Detail = fmt.Sprintf("it is valid for %d days", int64(life/(24*60*60)))
				s.add(f, "")
			}
		}
		names := make([]string, 0, len(c.All))
		for k := range c.All {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			if secretClaim.MatchString(k) {
				f := finding("app-jwt-secret-claim", "")
				f.Identity = id.Name
				f.Key = k
				f.Detail = "the token's payload is only encoded: anyone who has the token reads it"
				s.add(f, k)
			}
		}
	}
}
