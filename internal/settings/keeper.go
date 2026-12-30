package settings

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

// Keeper holds the saved settings for every part of the server that changes
// them (e-mail, URL checks), so that one part's save never undoes another's.
type Keeper struct {
	store Store

	// edit lets one change at a time reach the store. mu guards what is
	// kept here, and is never held while the store is asked: every sign-in
	// reads the settings, and a slow API server must not hold them all up.
	edit      sync.Mutex
	mu        sync.RWMutex
	all       Settings
	loadError string
	onLoad    []func()
}

// storeTimeout is how long the store may take to be read or written.
const storeTimeout = 15 * time.Second

// NewKeeper loads what the store has. When that fails, the server still
// starts, with nothing set, and the error is shown in the UI; Retry and
// the next Update read them again.
func NewKeeper(ctx context.Context, store Store, log *slog.Logger) *Keeper {
	k := &Keeper{store: store}
	if err := k.load(ctx); err != nil && log != nil {
		log.Error("the saved settings could not be read", "store", store.Where(), "err", err)
	}
	return k
}

// load reads the settings, with edit held or before anyone else can see k.
func (k *Keeper) load(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	all, err := k.store.Load(ctx)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		k.loadError = err.Error()
		return err
	}
	k.all, k.loadError = all, ""
	return nil
}

// OnLoad adds what to do when settings that could not be read at first
// are read after all, such as turning the e-mail channel on.
func (k *Keeper) OnLoad(f func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.onLoad = append(k.onLoad, f)
}

func (k *Keeper) loaded() {
	k.mu.Lock()
	fs := slices.Clone(k.onLoad)
	k.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

// Retry reads settings that could not be read again, every so often, until
// that works or ctx ends.
func (k *Keeper) Retry(ctx context.Context, every time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		k.edit.Lock()
		if k.LoadError() == "" {
			k.edit.Unlock()
			return
		}
		err := k.load(ctx)
		k.edit.Unlock()
		if err == nil {
			k.loaded()
			return
		}
	}
}

// Get returns a copy of the settings.
func (k *Keeper) Get() Settings {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.all.clone()
}

// Update applies change to a copy of the settings and saves it. Nothing
// changes when change fails or the save does; change may not call Update.
// Settings that could not be read are read again first: saving without them
// would replace them.
func (k *Keeper) Update(ctx context.Context, change func(*Settings) error) (Settings, error) {
	recovered := false
	defer func() {
		// After the lock is let go: what is done on loading reads them.
		if recovered {
			k.loaded()
		}
	}()
	k.edit.Lock()
	defer k.edit.Unlock()
	if k.LoadError() != "" {
		if err := k.load(ctx); err != nil {
			return Settings{}, fmt.Errorf("the saved settings still cannot be read, and saving now would replace them: %w", err)
		}
		recovered = true
	}
	next := k.Get()
	if err := change(&next); err != nil {
		return Settings{}, err
	}
	// Whoever asked for the change may close the page meanwhile: a save cut
	// short may have reached the store all the same, which would hold what
	// the server does not, until a restart brings it back.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if err := k.store.Save(sctx, next); err != nil {
		return Settings{}, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.all = next
	return next.clone(), nil
}

// Where names the store; empty means changes last until a restart.
func (k *Keeper) Where() string { return k.store.Where() }

// LoadError is why the saved settings could not be read, if they could not.
func (k *Keeper) LoadError() string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.loadError
}

func (s Settings) clone() Settings {
	s.Email.To = slices.Clone(s.Email.To)
	s.Checks = slices.Clone(s.Checks)
	s.Silences = slices.Clone(s.Silences)
	s.Suppressions = slices.Clone(s.Suppressions)
	for i, x := range s.Suppressions {
		if x.Until != nil {
			t := *x.Until
			s.Suppressions[i].Until = &t
		}
	}
	s.LogRules = slices.Clone(s.LogRules)
	s.SLOs = slices.Clone(s.SLOs)
	s.Watches = slices.Clone(s.Watches)
	for i, w := range s.Watches {
		s.Watches[i] = w.clone()
	}
	s.Collect.Targets = slices.Clone(s.Collect.Targets)
	s.DataSources = slices.Clone(s.DataSources)
	s.Dashboards = slices.Clone(s.Dashboards)
	for i, d := range s.Dashboards {
		s.Dashboards[i].Variables = slices.Clone(d.Variables)
		s.Dashboards[i].Panels = slices.Clone(d.Panels)
	}
	s.Users = slices.Clone(s.Users)
	for i, u := range s.Users {
		s.Users[i].Grants = slices.Clone(u.Grants)
	}
	s.Groups = slices.Clone(s.Groups)
	for i, g := range s.Groups {
		s.Groups[i].Grants = slices.Clone(g.Grants)
		s.Groups[i].Members = slices.Clone(g.Members)
		s.Groups[i].Directory = slices.Clone(g.Directory)
	}
	s.Robots = slices.Clone(s.Robots)
	for i, r := range s.Robots {
		s.Robots[i].Grants = slices.Clone(r.Grants)
		if r.Expires != nil {
			t := *r.Expires
			s.Robots[i].Expires = &t
		}
	}
	s.AppTargets = slices.Clone(s.AppTargets)
	for i, t := range s.AppTargets {
		s.AppTargets[i].Paths = slices.Clone(t.Paths)
		s.AppTargets[i].Exclude = slices.Clone(t.Exclude)
		s.AppTargets[i].Identities = slices.Clone(t.Identities)
	}
	s.Modules = maps.Clone(s.Modules)
	s.Databases = slices.Clone(s.Databases)
	s.Buckets = slices.Clone(s.Buckets)
	return s
}

// Module tells whether an admin switched a module on or off; set is false
// when none did.
func (k *Keeper) Module(name string) (on, set bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	on, set = k.all.Modules[name]
	return on, set
}

// SetModule switches a module on or off.
func (k *Keeper) SetModule(ctx context.Context, name string, on bool) error {
	_, err := k.Update(ctx, func(s *Settings) error {
		if s.Modules == nil {
			s.Modules = Modules{}
		}
		s.Modules[name] = on
		return nil
	})
	return err
}
