package apptarget

import (
	"fmt"
	"strings"
	"testing"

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
