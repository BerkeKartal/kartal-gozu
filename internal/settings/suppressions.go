package settings

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Suppression accepts what security scans find that people decided to
// live with: a container that must run privileged, a namespace left
// without NetworkPolicies on purpose. The findings it covers still show,
// marked, but raise no alerts.
type Suppression struct {
	ID      string `json:"id"`
	Cluster string `json:"cluster"`
	// Check is the kind of finding it covers, such as "privileged";
	// Namespace, Object, Container and Key narrow it, empty meaning any.
	// A namespace or an object ending in * covers the names it starts.
	Check     string `json:"check"`
	Namespace string `json:"namespace,omitempty"`
	Object    string `json:"object,omitempty"`
	Container string `json:"container,omitempty"`
	Key       string `json:"key,omitempty"`
	// Reason says why it is accepted, for those who look again.
	Reason string `json:"reason"`
	// Until, when set, is when it lapses and the findings count again.
	Until *time.Time `json:"until,omitempty"`
	By    string     `json:"by"`
	At    time.Time  `json:"at"`
}

// MaxSuppressions bounds the suppressions in force: they share the
// settings' Secret, of at most a megabyte.
const MaxSuppressions = 500

// Normalize trims what was typed, so that what is checked is what is kept.
func (x *Suppression) Normalize() {
	for _, f := range []*string{&x.Cluster, &x.Check, &x.Namespace, &x.Object, &x.Container, &x.Key, &x.Reason} {
		*f = strings.TrimSpace(*f)
	}
	if x.Until != nil {
		u := x.Until.UTC()
		x.Until = &u
	}
}

// Validate tells what is wrong with a suppression made at now, if anything.
func (x Suppression) Validate(now time.Time) error {
	if x.Cluster == "" || x.Check == "" {
		return errors.New("a suppression needs a cluster and the check it accepts")
	}
	for _, f := range []struct {
		name, value string
		most        int
		// pattern: it may end in *; line: it may hold spaces (a key
		// such as "appsettings.json: ConnectionStrings.Db").
		pattern, line bool
	}{
		{"cluster", x.Cluster, 100, false, false}, {"check", x.Check, 50, false, false},
		{"namespace", x.Namespace, 100, true, false}, {"object", x.Object, 300, true, false},
		{"container", x.Container, 100, false, false}, {"key", x.Key, 300, false, true},
	} {
		bad, how := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }, "without spaces"
		if f.line {
			bad, how = unicode.IsControl, "on one line"
		}
		if longer(f.value, f.most) || strings.IndexFunc(f.value, bad) >= 0 {
			return fmt.Errorf("the %s may be up to %d characters, %s", f.name, f.most, how)
		}
		if f.pattern && strings.Contains(strings.TrimSuffix(f.value, "*"), "*") {
			return fmt.Errorf("a * may only end the %s %q", f.name, f.value)
		}
	}
	if x.Reason == "" || longer(x.Reason, 500) || strings.IndexFunc(x.Reason, unicode.IsControl) >= 0 {
		return errors.New("say why it is accepted, in up to 500 characters on one line")
	}
	if x.Until != nil && !x.Until.After(now) {
		return errors.New("this suppression would have lapsed already")
	}
	return nil
}

// Lapsed tells whether the suppression no longer holds at now.
func (x Suppression) Lapsed(now time.Time) bool { return x.Until != nil && !now.Before(*x.Until) }

// Covers tells whether the suppression accepts, at now, a finding of a
// check about a container of an object in a namespace (empty for none),
// under a key, in a cluster.
func (x Suppression) Covers(cluster, check, namespace, object, container, key string, now time.Time) bool {
	switch {
	case x.Lapsed(now), x.Cluster != cluster, x.Check != check:
		return false
	case x.Namespace != "" && (namespace == "" || !startsOrIs(x.Namespace, namespace)):
		return false
	case x.Object != "" && !startsOrIs(x.Object, object):
		return false
	case x.Container != "" && x.Container != container, x.Key != "" && x.Key != key:
		return false
	}
	return true
}
