// Package settings keeps what admins change in the UI, such as the e-mail
// server for notifications, so that it survives restarts: in a Kubernetes
// Secret next to the server, or in a file when it runs elsewhere.
package settings

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/mail"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/disk"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
)

// Email is the e-mail channel for notifications.
type Email struct {
	Enabled  bool     `json:"enabled"`
	Addr     string   `json:"addr"` // host:port of the SMTP server
	From     string   `json:"from"`
	To       []string `json:"to"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
}

// Settings is everything kept.
type Settings struct {
	Email    Email     `json:"email"`
	Checks   []Check   `json:"checks,omitempty"`
	Silences []Silence `json:"silences,omitempty"`
	// Suppressions accept findings of security scans.
	Suppressions []Suppression `json:"suppressions,omitempty"`
	LogRules     []LogRule     `json:"logRules,omitempty"`
	SLOs         []SLO         `json:"slos,omitempty"`
	// SLODashboard is the ID of the dashboard that was made of the SLOs.
	SLODashboard string       `json:"sloDashboard,omitempty"`
	Watches      []Watch      `json:"watches,omitempty"`
	Collect      Collect      `json:"collect"`
	DataSources  []DataSource `json:"dataSources,omitempty"`
	Dashboards   []Dashboard  `json:"dashboards,omitempty"`
	Users        []User       `json:"users,omitempty"`
	Groups       []Group      `json:"groups,omitempty"`
	Robots       []Robot      `json:"robots,omitempty"`
	// AppTargets are the web apps that app scans scan.
	AppTargets []AppTarget `json:"appTargets,omitempty"`
	// Modules are switched on and off by admins; Databases are those of
	// the databases module.
	Modules   Modules    `json:"modules,omitempty"`
	Databases []Database `json:"databases,omitempty"`
	Buckets   []Bucket   `json:"buckets,omitempty"`

	// later are the parts this version does not know: a later one saved
	// them, before the server went back to this. They are kept for it.
	later map[string]json.RawMessage
}

// known are the names of the parts this version knows.
var known = func() map[string]bool {
	out := map[string]bool{}
	for t, i := reflect.TypeFor[Settings](), 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" {
			out[name] = true
		}
	}
	return out
}()

// UnmarshalJSON reads settings, and keeps what it does not know of them.
func (s *Settings) UnmarshalJSON(b []byte) error {
	type plain Settings
	if err := json.Unmarshal(b, (*plain)(s)); err != nil {
		return err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	maps.DeleteFunc(all, func(name string, _ json.RawMessage) bool { return known[name] })
	s.later = nil
	if len(all) > 0 {
		s.later = all
	}
	return nil
}

// MarshalJSON writes settings, with what a later version had saved.
func (s Settings) MarshalJSON() ([]byte, error) {
	type plain Settings
	b, err := json.Marshal(plain(s))
	if err != nil || len(s.later) == 0 {
		return b, err
	}
	more, err := json.Marshal(s.later)
	if err != nil {
		return nil, err
	}
	return append(append(b[:len(b)-1], ','), more[1:]...), nil
}

// maxRecipients keeps a mistake from mailing a whole address book.
const maxRecipients = 50

// Check validates the e-mail settings. Turned off, they may be incomplete.
func (e Email) Check() error {
	if !e.Enabled && e.Addr == "" && e.From == "" && len(e.To) == 0 {
		return nil
	}
	host, port, err := net.SplitHostPort(e.Addr)
	if err != nil || host == "" {
		return fmt.Errorf("the SMTP server must look like host:port, such as smtp.example.org:587")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("the SMTP port %q is not a port number", port)
	}
	if _, err := mail.ParseAddress(e.From); err != nil {
		return fmt.Errorf("the sender %q is not an e-mail address", e.From)
	}
	if len(e.To) == 0 {
		return errors.New("at least one recipient is needed")
	}
	if len(e.To) > maxRecipients {
		return fmt.Errorf("at most %d recipients", maxRecipients)
	}
	for _, to := range e.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("the recipient %q is not an e-mail address", to)
		}
	}
	if strings.ContainsAny(e.Username+e.Password, "\r\n") {
		return errors.New("the user name and password may not contain line breaks")
	}
	return nil
}

// Recipients splits a list of addresses separated by commas, semicolons or
// new lines.
func Recipients(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// Store keeps the settings.
type Store interface {
	Load(ctx context.Context) (Settings, error)
	Save(ctx context.Context, s Settings) error
	// Where names the place, for the UI and the log; empty for memory.
	Where() string
}

// Memory keeps the settings until the server stops.
type Memory struct{}

func (Memory) Load(context.Context) (Settings, error) { return Settings{}, nil }
func (Memory) Save(context.Context, Settings) error   { return nil }
func (Memory) Where() string                          { return "" }

// File keeps the settings in a JSON file, readable by its owner only.
type File struct{ Path string }

func (f File) Where() string { return f.Path }

func (f File) Load(context.Context) (Settings, error) {
	var s Settings
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w", f.Path, err)
	}
	return s, nil
}

func (f File) Save(_ context.Context, s Settings) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return disk.Replace(f.Path, b, 0o600)
}

// secretKey is where the settings sit in the Secret.
const secretKey = "settings.json"

// Secret keeps the settings in a Kubernetes Secret, which must exist; the
// server only needs to get and patch that one Secret.
type Secret struct {
	Kube      *kube.Client
	Namespace string
	Name      string
}

func (s Secret) Where() string { return "Secret " + s.Namespace + "/" + s.Name }

func (s Secret) path() string {
	return "/api/v1/namespaces/" + kube.Seg(s.Namespace) + "/secrets/" + kube.Seg(s.Name)
}

func (s Secret) Load(ctx context.Context) (Settings, error) {
	var out Settings
	var sec struct {
		Data map[string]string `json:"data"`
	}
	if err := s.Kube.Get(ctx, s.path(), &sec); err != nil {
		if kube.IsNotFound(err) {
			return out, fmt.Errorf("%s does not exist; create it (deploy/server/settings-secret.yaml)", s.Where())
		}
		return out, err
	}
	raw, ok := sec.Data[secretKey]
	if !ok {
		return out, nil // nothing saved yet
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return out, fmt.Errorf("%s: %w", s.Where(), err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("%s: %w", s.Where(), err)
	}
	return out, nil
}

func (s Secret) Save(ctx context.Context, st Settings) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// The answer, the Secret as it is now, is not read: it is larger than
	// the settings, and too large an answer is no failed save.
	patch := map[string]any{"data": map[string]string{secretKey: base64.StdEncoding.EncodeToString(b)}}
	if err := s.Kube.Patch(ctx, s.path(), "application/merge-patch+json", patch); err != nil {
		if kube.IsNotFound(err) {
			return fmt.Errorf("%s does not exist; create it (deploy/server/settings-secret.yaml)", s.Where())
		}
		return err
	}
	return nil
}
