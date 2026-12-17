// Package suppress keeps the findings of security scans that people
// accepted (settings.Suppression). They are kept with the other settings,
// and in memory too, since every report shown and every alert raised asks
// them.
package suppress

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

var (
	// ErrNotFound is a suppression that does not exist, or has lapsed.
	ErrNotFound = errors.New("no such suppression; it may have lapsed already")
	// ErrExists is a suppression made a second time.
	ErrExists = errors.New("the same suppression is in force already")
)

// Manager keeps the suppressions.
type Manager struct {
	keeper *settings.Keeper
	edit   sync.Mutex

	mu   sync.RWMutex
	list []settings.Suppression
	// Now can be replaced in tests.
	Now func() time.Time
}

func New(keeper *settings.Keeper) *Manager {
	m := &Manager{keeper: keeper, Now: time.Now}
	m.Reload()
	return m
}

// Reload reads the suppressions from the settings again, as when they
// could not be read at the start.
func (m *Manager) Reload() { m.set(m.keeper.Get().Suppressions) }

func (m *Manager) set(list []settings.Suppression) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.list = slices.Clone(list)
}

// Where names the store they are kept in; empty is memory.
func (m *Manager) Where() string { return m.keeper.Where() }

// LoadError is why the saved settings could not be read, if they could not.
func (m *Manager) LoadError() string { return m.keeper.LoadError() }

// List is a cluster's suppressions in force, the newest first.
func (m *Manager) List(cluster string) []settings.Suppression {
	now := m.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []settings.Suppression{}
	for _, x := range m.list {
		if x.Cluster == cluster && !x.Lapsed(now) {
			out = append(out, x)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// Covering is the ID of a suppression in force at now that accepts a
// finding of a cluster, or "" when none does.
func (m *Manager) Covering(cluster string, f protocol.SecurityFinding, now time.Time) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, x := range m.list {
		if x.Covers(cluster, f.Check, f.Namespace, f.Object, f.Container, f.Key, now) {
			return x.ID
		}
	}
	return ""
}

// LapsedBetween tells whether a suppression of a cluster lapsed after
// since and by now: the findings it accepted raise alerts again.
func (m *Manager) LapsedBetween(cluster string, since, now time.Time) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, x := range m.list {
		if x.Cluster == cluster && !x.Lapsed(since) && x.Lapsed(now) {
			return true
		}
	}
	return false
}

// inForce drops the suppressions lapsed by now.
func inForce(list []settings.Suppression, now time.Time) []settings.Suppression {
	return slices.DeleteFunc(slices.Clone(list), func(x settings.Suppression) bool { return x.Lapsed(now) })
}

// same tells two suppressions that accept the same findings.
func same(a, b settings.Suppression) bool {
	return a.Cluster == b.Cluster && a.Check == b.Check && a.Namespace == b.Namespace && a.Object == b.Object &&
		a.Container == b.Container && a.Key == b.Key
}

// Add saves a new suppression made by user; the lapsed ones are dropped.
func (m *Manager) Add(ctx context.Context, x settings.Suppression, user string) (settings.Suppression, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	now := m.Now().UTC()
	x.ID, x.By, x.At = settings.NewCheckID(), user, now
	x.Normalize()
	if err := x.Validate(now); err != nil {
		return x, &settings.InvalidError{Err: err}
	}
	saved, err := m.keeper.Update(ctx, func(all *settings.Settings) error {
		kept := inForce(all.Suppressions, now)
		if slices.ContainsFunc(kept, func(y settings.Suppression) bool { return same(x, y) }) {
			return ErrExists
		}
		if len(kept) >= settings.MaxSuppressions {
			return &settings.InvalidError{Err: fmt.Errorf("at most %d suppressions may be in force; remove some first", settings.MaxSuppressions)}
		}
		all.Suppressions = append(kept, x)
		return nil
	})
	if err == nil {
		m.set(saved.Suppressions)
	}
	return x, err
}

// Remove ends a suppression of a cluster at once.
func (m *Manager) Remove(ctx context.Context, cluster, id string) (settings.Suppression, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	now := m.Now().UTC()
	var gone settings.Suppression
	saved, err := m.keeper.Update(ctx, func(all *settings.Settings) error {
		kept := inForce(all.Suppressions, now)
		i := slices.IndexFunc(kept, func(x settings.Suppression) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		gone = kept[i]
		all.Suppressions = slices.Delete(kept, i, i+1)
		return nil
	})
	if err == nil {
		m.set(saved.Suppressions)
	}
	return gone, err
}

// Rename moves a cluster's suppressions of an object, and of what is under
// it (object/…), to another name, for the checks owns says: an app scanned
// under a new name keeps what was accepted of it. It returns how many it
// moved.
func (m *Manager) Rename(ctx context.Context, cluster, from, to string, owns func(check string) bool) (int, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	moved := 0
	saved, err := m.keeper.Update(ctx, func(all *settings.Settings) error {
		for i, x := range all.Suppressions {
			rest, ok := strings.CutPrefix(x.Object, from)
			if x.Cluster != cluster || !owns(x.Check) || !ok || rest != "" && rest != "*" && !strings.HasPrefix(rest, "/") {
				continue
			}
			all.Suppressions[i].Object = to + rest
			moved++
		}
		if moved == 0 {
			return errUnchanged
		}
		return nil
	})
	switch {
	case errors.Is(err, errUnchanged):
		return 0, nil
	case err != nil:
		return 0, err
	}
	m.set(saved.Suppressions)
	return moved, nil
}

// errUnchanged leaves the settings as they are: nothing was to change.
var errUnchanged = errors.New("nothing to change")
