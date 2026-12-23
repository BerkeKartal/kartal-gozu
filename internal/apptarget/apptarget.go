// Package apptarget keeps the web apps that app scans scan (package
// appscan), with the settings: where each is, how to scan it, and the
// tokens of the users to scan it as. The tokens never leave the server but
// to the agent that scans: the UI is told only whether one is kept.
package apptarget

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/appscan"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

var (
	// ErrNotFound is an app that is not (any more) among a cluster's.
	ErrNotFound = errors.New("no such app")
	// ErrMoved is a change of where an app is that keeps its tokens: they
	// are not sent to another address without being given again.
	ErrMoved = errors.New("the app's address changed: give its users' tokens again, as the kept ones are not sent to a new address")
)

// MaxPaths and MaxExclude bound the paths an app's scan starts at and
// leaves alone. An API whose pages link nowhere is named path by path.
const (
	MaxPaths   = 100
	MaxExclude = 50
)

// Manager keeps the apps in the settings.
type Manager struct {
	keeper *settings.Keeper
	edit   sync.Mutex
	// Now can be replaced in tests.
	Now func() time.Time
}

func New(keeper *settings.Keeper) *Manager { return &Manager{keeper: keeper, Now: time.Now} }

// Where names the store the apps are kept in; empty is memory.
func (m *Manager) Where() string { return m.keeper.Where() }

// List is the apps of a cluster, or of all when cluster is empty.
func (m *Manager) List(cluster string) []settings.AppTarget {
	var out []settings.AppTarget
	for _, t := range m.keeper.Get().AppTargets {
		if cluster == "" || t.Cluster == cluster {
			out = append(out, t)
		}
	}
	return out
}

// Get finds an app of a cluster by its ID.
func (m *Manager) Get(cluster, id string) (settings.AppTarget, bool) {
	for _, t := range m.keeper.Get().AppTargets {
		if t.ID == id && t.Cluster == cluster {
			return t, true
		}
	}
	return settings.AppTarget{}, false
}

// IdentityView is a user an app is scanned as, for the UI: whether its
// token is kept, never the token; and when it ends, where it says so, as
// tokens that last minutes are too late for a scan hours later.
type IdentityView struct {
	Name     string     `json:"name"`
	Header   string     `json:"header"`
	ValueSet bool       `json:"valueSet"`
	Expires  *time.Time `json:"expires,omitempty"`
}

// View is an app for the UI.
type View struct {
	settings.AppTarget
	Identities []IdentityView `json:"identities"`
}

func ViewOf(t settings.AppTarget) View {
	v := View{AppTarget: t, Identities: make([]IdentityView, len(t.Identities))}
	for i, id := range t.Identities {
		v.Identities[i] = IdentityView{Name: id.Name, Header: id.Header, ValueSet: id.Value != ""}
		if exp, ok := appscan.TokenExpiry(id.Value); ok {
			v.Identities[i].Expires = &exp
		}
	}
	v.AppTarget.Identities = nil
	return v
}

// Object is how alerts and suppressions name an app, or a path of it.
func Object(t settings.AppTarget, path string) string {
	o := "App/" + t.Name + path
	o = strings.Join(strings.Fields(o), "%20")
	if len(o) <= 290 {
		return o
	}
	end := 290
	for !utf8.RuneStart(o[end]) {
		end-- // half a character is none: it would not be read back as it was
	}
	return o[:end]
}

// Address is where an app is, in words: its address, or its Service or
// Pod and port.
func Address(t settings.AppTarget) string {
	if t.Kind == "url" {
		return t.URL
	}
	scheme := "http"
	if t.HTTPS {
		scheme = "https"
	}
	return fmt.Sprintf("%s %s/%s:%d (%s)", t.Kind, t.Namespace, t.Object, t.Port, scheme)
}

// Request is what the agent is asked to scan.
func Request(t settings.AppTarget) protocol.AppScanRequest {
	r := protocol.AppScanRequest{Kind: t.Kind, URL: t.URL, Namespace: t.Namespace, Name: t.Object, Port: t.Port, HTTPS: t.HTTPS,
		Paths: slices.Clone(t.Paths), Exclude: slices.Clone(t.Exclude), Active: t.Active, MaxRequests: t.MaxRequests, PerSecond: t.PerSecond}
	for _, id := range t.Identities {
		r.Identities = append(r.Identities, protocol.AppIdentity{Name: id.Name, Header: id.Header, Value: id.Value})
	}
	return r
}

var (
	namePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$`)
	labelPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	objPattern   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
)

// Normalize trims what was typed and tells what is wrong, if anything.
// Identities without a token are wrong: Complete gives them the kept one
// first.
func Normalize(t *settings.AppTarget) error {
	for _, f := range []*string{&t.Name, &t.Kind, &t.URL, &t.Namespace, &t.Object} {
		*f = strings.TrimSpace(*f)
	}
	if !namePattern.MatchString(t.Name) {
		return errors.New("the name may be up to 60 letters, digits, . _ and -, and start with a letter or a digit")
	}
	base := "http://app/"
	switch t.Kind {
	case "url":
		u, err := url.Parse(t.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" || len(t.URL) > 500 {
			return errors.New("the address must be http:// or https://, a host, and a path, without a name and password")
		}
		base, t.Namespace, t.Object, t.Port, t.HTTPS = t.URL, "", "", 0, false
	case "service", "pod":
		if !labelPattern.MatchString(t.Namespace) {
			return fmt.Errorf("invalid namespace %q", t.Namespace)
		}
		if !objPattern.MatchString(t.Object) {
			return fmt.Errorf("invalid %s name %q", t.Kind, t.Object)
		}
		if t.Port < 1 || t.Port > 65535 {
			return errors.New("the port must be from 1 to 65535")
		}
		t.URL = ""
	default:
		return errors.New(`the kind must be "url", "service" or "pod"`)
	}
	if len(t.Paths) > MaxPaths || len(t.Exclude) > MaxExclude {
		return fmt.Errorf("up to %d paths to start at, and %d to leave out", MaxPaths, MaxExclude)
	}
	if t.EveryHours < 0 || t.EveryHours > 24*30 {
		return errors.New("scan it every 1 to 720 hours, or 0 for only when asked")
	}
	ids := make([]protocol.AppIdentity, len(t.Identities))
	for i, id := range t.Identities {
		id.Name, id.Header = strings.TrimSpace(id.Name), strings.TrimSpace(id.Header)
		id.Value = tokenValue(id.Header, id.Value)
		t.Identities[i] = id
		ids[i] = protocol.AppIdentity{Name: id.Name, Header: id.Header, Value: id.Value}
	}
	return appscan.Options{Base: base, Paths: t.Paths, Exclude: t.Exclude, Identities: ids,
		MaxRequests: t.MaxRequests, PerSecond: t.PerSecond}.Check()
}

// bareJWT is a JWT with nothing before it.
var bareJWT = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

// tokenValue is what a user's header is to carry, from what was pasted:
// the whole header line ("Authorization: Bearer …", as a browser copies a
// request) is cut to what follows its colon, and a JWT alone in
// Authorization gets the Bearer it goes with; sent without, the app
// refuses it.
func tokenValue(header, v string) string {
	v = strings.TrimSpace(v)
	if name, rest, ok := strings.Cut(v, ":"); ok && header != "" && strings.EqualFold(strings.TrimSpace(name), header) {
		v = strings.TrimSpace(rest)
	}
	if strings.EqualFold(header, "Authorization") && bareJWT.MatchString(v) {
		v = "Bearer " + v
	}
	return v
}

// sameAddress says two apps are at the same place: the tokens of one may
// go to the other.
func sameAddress(a, b settings.AppTarget) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == "url" {
		ua, ea := url.Parse(strings.TrimSpace(a.URL))
		ub, eb := url.Parse(strings.TrimSpace(b.URL))
		return ea == nil && eb == nil && strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
	}
	return strings.TrimSpace(a.Namespace) == b.Namespace && strings.TrimSpace(a.Object) == b.Object && a.Port == b.Port && a.HTTPS == b.HTTPS
}

// complete gives the identities of a changed app that came without a
// token the kept token of the identity of that name.
func complete(t *settings.AppTarget, old settings.AppTarget) error {
	for i, id := range t.Identities {
		if id.Value != "" {
			continue
		}
		j := slices.IndexFunc(old.Identities, func(o settings.AppIdentity) bool { return o.Name == strings.TrimSpace(id.Name) })
		if j < 0 {
			continue
		}
		if !sameAddress(*t, old) {
			return ErrMoved
		}
		t.Identities[i].Value = old.Identities[j].Value
	}
	return nil
}

func invalid(err error) error {
	if err == nil {
		return nil
	}
	return &settings.InvalidError{Err: err}
}

// Add saves a new app of a cluster, made by user.
func (m *Manager) Add(ctx context.Context, t settings.AppTarget, user string) (settings.AppTarget, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	t.ID, t.By, t.At = settings.NewCheckID(), user, m.Now().UTC()
	if err := Normalize(&t); err != nil {
		return t, invalid(err)
	}
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		if len(s.AppTargets) >= settings.MaxAppTargets {
			return invalid(fmt.Errorf("at most %d apps may be scanned", settings.MaxAppTargets))
		}
		if slices.ContainsFunc(s.AppTargets, func(x settings.AppTarget) bool { return x.Cluster == t.Cluster && x.Name == t.Name }) {
			return invalid(fmt.Errorf("an app of this cluster is named %s already", t.Name))
		}
		s.AppTargets = append(s.AppTargets, t)
		return nil
	})
	return t, err
}

// Change saves an app's new settings; an identity without a token keeps
// the one kept for its name, if the app did not move. It returns the app
// as it was, too.
func (m *Manager) Change(ctx context.Context, cluster, id string, t settings.AppTarget, user string) (saved, was settings.AppTarget, err error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	old, ok := m.Get(cluster, id)
	if !ok {
		return t, old, ErrNotFound
	}
	t.ID, t.Cluster, t.By, t.At = id, cluster, user, m.Now().UTC()
	if err := complete(&t, old); err != nil {
		return t, old, invalid(err)
	}
	if err := Normalize(&t); err != nil {
		return t, old, invalid(err)
	}
	_, err = m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.AppTargets, func(x settings.AppTarget) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		if slices.ContainsFunc(s.AppTargets, func(x settings.AppTarget) bool { return x.Cluster == cluster && x.Name == t.Name && x.ID != id }) {
			return invalid(fmt.Errorf("an app of this cluster is named %s already", t.Name))
		}
		s.AppTargets[i] = t
		return nil
	})
	return t, old, err
}

// Remove deletes an app of a cluster.
func (m *Manager) Remove(ctx context.Context, cluster, id string) (settings.AppTarget, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	var gone settings.AppTarget
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.AppTargets, func(x settings.AppTarget) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		gone = s.AppTargets[i]
		s.AppTargets = slices.Delete(s.AppTargets, i, i+1)
		return nil
	})
	return gone, err
}
