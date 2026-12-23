package apptarget

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// A token is pasted as a browser shows it: the JWT alone, the header's
// value, or the whole header line. Each is kept as the header's value,
// Bearer and all; what is not a JWT is kept as it was given.
func TestTokenAsPasted(t *testing.T) {
	jwt := "eyJhbGciOiJSUzI1NiJ9" + "." + "eyJzdWIiOiJheXNlIn0" + "." + "c2lnbmF0dXJl"
	for _, c := range []struct{ header, value, want string }{
		{"Authorization", jwt, "Bearer " + jwt},
		{"Authorization", "  Bearer " + jwt + " ", "Bearer " + jwt},
		{"Authorization", "authorization: Bearer " + jwt, "Bearer " + jwt},
		{"Authorization", "Authorization: " + jwt, "Bearer " + jwt},
		{"authorization", jwt, "Bearer " + jwt},
		{"Authorization", "Basic " + "YXlzZTpzZWNyZXQ=", "Basic " + "YXlzZTpzZWNyZXQ="},
		{"Authorization", "opaque-" + "token-0123456789", "opaque-" + "token-0123456789"},
		{"X-Api-Key", jwt, jwt},
		{"Cookie", "Cookie: session=" + "abc:def", "session=" + "abc:def"},
		{"Cookie", "session=" + "abc:def", "session=" + "abc:def"},
	} {
		tg := settings.AppTarget{Name: "shop", Kind: "url", URL: "https://shop.example.org",
			Identities: []settings.AppIdentity{{Name: "ayse", Header: c.header, Value: c.value}}}
		if err := Normalize(&tg); err != nil {
			t.Errorf("%s %q: %v", c.header, c.value, err)
			continue
		}
		if got := tg.Identities[0].Value; got != c.want {
			t.Errorf("%s %q: kept %q, want %q", c.header, c.value, got, c.want)
		}
	}
}

// An API whose pages link nowhere is named path by path: a hundred paths
// to start at are taken, one more is not; so are fifty to leave out.
func TestPathLimits(t *testing.T) {
	paths := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("/api/things-%d", i)
		}
		return out
	}
	for _, c := range []struct {
		paths, exclude int
		ok             bool
	}{
		{20, 0, true}, {21, 0, true}, {MaxPaths, MaxExclude, true},
		{MaxPaths + 1, 0, false}, {0, MaxExclude + 1, false},
	} {
		tg := settings.AppTarget{Name: "shop", Kind: "url", URL: "https://shop.example.org", Paths: paths(c.paths), Exclude: paths(c.exclude)}
		err := Normalize(&tg)
		if (err == nil) != c.ok {
			t.Errorf("%d paths, %d left out: error %v, want ok %v", c.paths, c.exclude, err, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), fmt.Sprintf("up to %d paths", MaxPaths)) {
			t.Errorf("%d paths, %d left out: %v does not tell the bounds", c.paths, c.exclude, err)
		}
	}
}

// The UI is told when a user's token ends, where it says so: tokens that
// last minutes are too late for a scan hours later. Never the token.
func TestViewTellsWhenTokensEnd(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	ends := time.Date(2026, 12, 20, 9, 5, 0, 0, time.UTC)
	jwt := enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(fmt.Sprintf(`{"sub":"ayse","exp":%d}`, ends.Unix()))) + ".c2ln"
	v := ViewOf(settings.AppTarget{Name: "shop", Identities: []settings.AppIdentity{
		{Name: "ayse", Header: "Authorization", Value: "Bearer " + jwt},
		{Name: "mehmet", Header: "X-Api-Key", Value: "opaque-" + "key-0123456789"},
	}})
	if e := v.Identities[0].Expires; e == nil || !e.Equal(ends) {
		t.Errorf("ayse's token ends %v, want %v", e, ends)
	}
	if e := v.Identities[1].Expires; e != nil {
		t.Errorf("an opaque key ends %v", e)
	}
	b, _ := json.Marshal(v)
	if s := string(b); strings.Contains(s, jwt) || strings.Contains(s, "key-0123456789") || !strings.Contains(s, `"expires":"2026-12-20T09:05:00Z"`) {
		t.Errorf("view %s", s)
	}
}

// A long path in Turkish is not cut inside a letter: an acceptance is saved
// as JSON, where half a letter comes back as another.
func TestObjectIsCutBetweenLetters(t *testing.T) {
	for n := range 3 {
		o := Object(settings.AppTarget{Name: "shop"}, "/"+strings.Repeat("a", n)+strings.Repeat("ş", 200))
		if len(o) > 290 || len(o) < 287 || !utf8.ValidString(o) {
			t.Errorf("%d bytes, whole letters: %v", len(o), utf8.ValidString(o))
		}
	}
	if o := Object(settings.AppTarget{Name: "shop"}, "/orders"); o != "App/shop/orders" {
		t.Error(o)
	}
}
