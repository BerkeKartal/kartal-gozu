package ldap

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
)

// Rule gives a grant to the members of a group, named by its whole DN or
// just its CN.
type Rule struct {
	Group string
	Grant auth.Grant
}

// ParseRules reads "group => grant" rules, one per line or separated by
// ";", where grant is what auth.ParseGrant reads:
//
//	CN=K8s-Admins,OU=Groups,DC=example,DC=org => admin
//	Team-A => operator@production/team-a+staging/team-a
func ParseRules(raw string) ([]Rule, error) {
	var out []Rule
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == ';' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		group, grantText, ok := strings.Cut(line, "=>")
		group = strings.TrimSpace(group)
		if !ok || group == "" {
			return nil, fmt.Errorf("group rule %q must look like group => role", line)
		}
		g, err := auth.ParseGrant(grantText)
		if err != nil {
			return nil, fmt.Errorf("group rule for %q: %w", group, err)
		}
		out = append(out, Rule{Group: group, Grant: g})
	}
	return out, nil
}

// Grants are what the member of groups (their DNs) gets.
func Grants(rules []Rule, groups []string) []auth.Grant {
	var out []auth.Grant
	for _, r := range rules {
		for _, dn := range groups {
			if r.matches(dn) {
				out = append(out, r.Grant)
				break
			}
		}
	}
	return out
}

func (r Rule) matches(dn string) bool { return MatchGroup(r.Group, dn) }

// MatchGroup tells whether a group's DN is the group named by pattern: a
// whole DN, compared without regard to case or the spaces around
// separators, or just its CN ("Team-A").
func MatchGroup(pattern, dn string) bool {
	pattern = strings.TrimSpace(pattern)
	if strings.Contains(pattern, "=") {
		return normalizeDN(pattern) == normalizeDN(dn)
	}
	return strings.EqualFold(firstValue(dn), pattern)
}

// normalizeDN makes two spellings of a DN compare equal: case and the
// spaces around separators do not matter.
func normalizeDN(dn string) string {
	parts := strings.Split(dn, ",")
	for i, p := range parts {
		k, v, _ := strings.Cut(p, "=")
		parts[i] = strings.ToLower(strings.TrimSpace(k)) + "=" + strings.ToLower(strings.TrimSpace(v))
	}
	return strings.Join(parts, ",")
}

// firstValue is the value of a DN's first part: "Team-A" in
// "CN=Team-A,OU=Groups,DC=example,DC=org", and "Team, A" in
// "CN=Team\, A,OU=Groups,DC=example,DC=org".
func firstValue(dn string) string {
	_, v, _ := strings.Cut(dn, "=")
	v = strings.TrimLeft(v, " ")
	var out []byte
	kept := 0 // up to here, a space was written with a backslash
	for i := 0; i < len(v) && v[i] != ','; i++ {
		if v[i] != '\\' || i+1 == len(v) {
			out = append(out, v[i])
			continue
		}
		// A character as it is, or a byte as two hex digits (RFC 4514).
		i++
		if b, err := hex.DecodeString(v[i:min(i+2, len(v))]); err == nil && len(b) == 1 {
			out = append(out, b[0])
			i++
		} else {
			out = append(out, v[i])
		}
		kept = len(out)
	}
	return string(out[:kept]) + strings.TrimRight(string(out[kept:]), " ")
}

// ErrNoAccess is someone the directory knows but no rule lets in.
var ErrNoAccess = auth.ErrNoAccess

// Authenticator signs people in: their password is checked against the
// directory and their groups become grants. Extra, when set, adds what
// admins gave in the UI to the person (by name) or to their groups.
type Authenticator struct {
	Config Config
	Rules  []Rule
	Extra  func(name string, groups []string) []auth.Grant
}

func (a Authenticator) Login(ctx context.Context, user, password string) (auth.User, error) {
	e, err := a.Config.Authenticate(ctx, user, password)
	if err != nil {
		return auth.User{}, err
	}
	grants := Grants(a.Rules, e.Groups)
	if a.Extra != nil {
		grants = append(grants, a.Extra(e.Name, e.Groups)...)
	}
	if len(grants) == 0 {
		// The groups go to the audit log, so that whoever writes the rules
		// sees what the directory said.
		names := []string{}
		for _, g := range e.Groups {
			if len(names) == 10 {
				names = append(names, "…")
				break
			}
			names = append(names, firstValue(g))
		}
		if len(names) == 0 {
			return auth.User{}, fmt.Errorf("%w (it is in no group)", ErrNoAccess)
		}
		return auth.User{}, fmt.Errorf("%w (its groups: %s)", ErrNoAccess, strings.Join(names, ", "))
	}
	u := auth.NewUser(e.Name, grants)
	u.Directory = append([]string{}, e.Groups...)
	return u, nil
}
