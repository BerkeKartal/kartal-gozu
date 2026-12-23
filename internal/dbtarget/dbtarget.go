// Package dbtarget keeps the databases that admins look at and back up,
// with the settings: where each is, which Secret of its cluster has the
// password, and when it is backed up and where to. It holds no password
// and no key: only the names of the Secrets that do.
package dbtarget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// ErrNotFound is a database that is not (any more) among a cluster's.
var ErrNotFound = errors.New("no such database")

// Manager keeps the databases in the settings.
type Manager struct {
	keeper *settings.Keeper
	edit   sync.Mutex
	// Now can be replaced in tests.
	Now func() time.Time
}

func New(keeper *settings.Keeper) *Manager { return &Manager{keeper: keeper, Now: time.Now} }

// Where names the store the databases are kept in; empty is memory.
func (m *Manager) Where() string { return m.keeper.Where() }

// Known tells whether the settings could be read: without them, a server
// knows of no database and must not take that for there being none.
func (m *Manager) Known() bool { return m.keeper.LoadError() == "" }

// List is the databases of a cluster, or of all when cluster is empty.
func (m *Manager) List(cluster string) []settings.Database {
	var out []settings.Database
	for _, d := range m.keeper.Get().Databases {
		if cluster == "" || d.Cluster == cluster {
			out = append(out, d)
		}
	}
	return out
}

// Get finds a database of a cluster by its ID.
func (m *Manager) Get(cluster, id string) (settings.Database, bool) {
	for _, d := range m.keeper.Get().Databases {
		if d.ID == id && d.Cluster == cluster {
			return d, true
		}
	}
	return settings.Database{}, false
}

// Object is how alerts name a database.
func Object(d settings.Database) string { return "Database/" + d.Name }

// Address is where a database is, in words.
func Address(d settings.Database) string {
	return fmt.Sprintf("%s/%s:%d/%s", d.Namespace, d.Service, d.Port, d.Database)
}

// Target is where the agent finds a database.
func Target(d settings.Database) protocol.DatabaseTarget {
	return protocol.DatabaseTarget{Namespace: d.Namespace, Service: d.Service, Port: d.Port, Database: d.Database,
		User: d.User, Secret: d.Secret, PasswordKey: d.PasswordKey, TLS: d.TLS}
}

var notInDir = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// Dir is the bucket's directory of a database's backups, below the prefix.
// Two clusters never share one, also when their names differ only in what a
// directory's cannot have, such as prod.eu and prod-eu: the backups of one
// would be deleted, and tried, as the other's.
func Dir(d settings.Database) string {
	cluster := strings.Trim(notInDir.ReplaceAllString(d.Cluster, "-"), "-")
	if cluster == "" {
		cluster = "cluster"
	}
	if cluster != d.Cluster {
		sum := sha256.Sum256([]byte(d.Cluster))
		cluster += "-" + hex.EncodeToString(sum[:4])
	}
	return cluster + "/" + d.Name
}

// BucketDir is where in the bucket a database's backups are: the prefix,
// and its directory below that.
func BucketDir(d settings.Database) string {
	return strings.TrimPrefix(d.Backup.Prefix+"/", "/") + Dir(d) + "/"
}

// Plan is what the agent is told of a database's backups.
func Plan(d settings.Database) protocol.BackupPlan {
	b := d.Backup
	return protocol.BackupPlan{ID: d.ID, Name: d.Name, Dir: Dir(d), DatabaseTarget: Target(d), Hour: b.Hour, Minute: b.Minute, TimeZone: b.TimeZone,
		KeepDays: b.KeepDays, MaxGB: b.MaxGB, Bucket: protocol.BucketPlace{Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket,
			Prefix: b.Prefix, PathStyle: b.PathStyle, Secret: b.Secret}}
}

// Limits of what is watched of a database's replicas.
const (
	MaxReplicas = 50
	MinLag      = 10
	MaxLag      = 7 * 24 * 60 * 60
)

// Normalize trims what was typed, fills in what is usual, and tells what
// is wrong, if anything.
func Normalize(d *settings.Database) error {
	b := &d.Backup
	for _, f := range []*string{&d.Name, &d.Namespace, &d.Service, &d.Database, &d.User, &d.Secret, &d.PasswordKey, &d.TLS,
		&b.TimeZone, &b.Endpoint, &b.Region, &b.Bucket, &b.Prefix, &b.Secret} {
		*f = strings.TrimSpace(*f)
	}
	if err := protocol.CheckDatabaseName(d.Name); err != nil {
		return err
	}
	if d.Port == 0 {
		d.Port = 5432
	}
	if d.TLS == "" {
		d.TLS = "prefer"
	}
	if err := Target(*d).Check(); err != nil {
		return err
	}
	if d.Replicas < 0 || d.Replicas > MaxReplicas {
		return fmt.Errorf("a database may have 0 to %d replicas to watch for", MaxReplicas)
	}
	if d.LagSeconds != 0 && (d.LagSeconds < MinLag || d.LagSeconds > MaxLag) {
		return fmt.Errorf("a replica may be %d to %d seconds behind, or 0 for not to watch it", MinLag, MaxLag)
	}
	if b.DrillDays < 0 || b.DrillDays > 365 {
		return errors.New("a restore is tried every 1 to 365 days, or 0 for only when asked")
	}
	if b.TimeZone == "" {
		b.TimeZone = "Etc/UTC"
	}
	if b.KeepDays == 0 {
		b.KeepDays = 14
	}
	if b.MaxGB == 0 {
		b.MaxGB = 20
	}
	b.Endpoint = strings.TrimRight(b.Endpoint, "/")
	b.Prefix = strings.Trim(b.Prefix, "/")
	if !b.Enabled && b.Bucket == "" && b.Endpoint == "" && b.Secret == "" {
		return nil
	}
	p := Plan(*d)
	p.ID = "00000000" // given when it is saved
	return p.Check()
}

func invalid(err error) error {
	if err == nil {
		return nil
	}
	return &settings.InvalidError{Err: err}
}

// Add saves a new database of a cluster, made by user.
func (m *Manager) Add(ctx context.Context, d settings.Database, user string) (settings.Database, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	d.ID, d.By, d.At = settings.NewCheckID(), user, m.Now().UTC()
	d.Backup.Since = time.Time{}
	if d.Backup.Enabled {
		d.Backup.Since = d.At
	}
	if err := Normalize(&d); err != nil {
		return d, invalid(err)
	}
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		if len(s.Databases) >= settings.MaxDatabases {
			return invalid(fmt.Errorf("at most %d databases may be added", settings.MaxDatabases))
		}
		if slices.ContainsFunc(s.Databases, func(x settings.Database) bool { return x.Cluster == d.Cluster && x.Name == d.Name }) {
			return invalid(fmt.Errorf("a database of this cluster is named %s already", d.Name))
		}
		s.Databases = append(s.Databases, d)
		return nil
	})
	return d, err
}

// Change saves a database's new settings. Its name stays: the backups are
// kept under it.
func (m *Manager) Change(ctx context.Context, cluster, id string, d settings.Database, user string) (settings.Database, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	old, ok := m.Get(cluster, id)
	if !ok {
		return d, ErrNotFound
	}
	d.ID, d.Cluster, d.By, d.At = id, cluster, user, m.Now().UTC()
	if d.Name = strings.TrimSpace(d.Name); d.Name == "" {
		d.Name = old.Name
	}
	if d.Name != old.Name {
		return d, invalid(errors.New("a database's name cannot be changed: its backups are kept under it"))
	}
	if err := Normalize(&d); err != nil {
		return d, invalid(err)
	}
	// Another database, one whose backups were off, or one backed up at
	// another time is given a day to have its next one: moved from the
	// afternoon to a morning that is over, that is later than a day after
	// the last.
	d.Backup.Since = old.Backup.Since
	if !d.Backup.Enabled {
		d.Backup.Since = time.Time{}
	} else if !old.Backup.Enabled || old.Backup.Since.IsZero() || Address(d) != Address(old) ||
		d.Backup.Hour != old.Backup.Hour || d.Backup.Minute != old.Backup.Minute || d.Backup.TimeZone != old.Backup.TimeZone {
		d.Backup.Since = d.At
	}
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.Databases, func(x settings.Database) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		s.Databases[i] = d
		return nil
	})
	return d, err
}

// Remove deletes a database of a cluster from the settings.
func (m *Manager) Remove(ctx context.Context, cluster, id string) (settings.Database, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	var gone settings.Database
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.Databases, func(x settings.Database) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		gone = s.Databases[i]
		s.Databases = slices.Delete(s.Databases, i, i+1)
		return nil
	})
	return gone, err
}
