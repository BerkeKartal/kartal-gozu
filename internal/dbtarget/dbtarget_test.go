package dbtarget

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

func shop() settings.Database {
	return settings.Database{Cluster: "production", Name: "shop", Namespace: "shop", Service: "postgres", Database: "shop", User: "kartal",
		Secret: "shop-db", PasswordKey: "password",
		Backup: settings.DatabaseBackup{Enabled: true, Hour: 3, Endpoint: "https://s3.example.org/", Bucket: "backups", Prefix: "/db/", Secret: "bucket"}}
}

func TestNormalize(t *testing.T) {
	d := shop()
	if err := Normalize(&d); err != nil {
		t.Fatal(err)
	}
	if b := d.Backup; d.Port != 5432 || d.TLS != "prefer" || b.KeepDays != 14 || b.TimeZone != "Etc/UTC" || b.Endpoint != "https://s3.example.org" || b.Prefix != "db" ||
		b.MaxGB != 20 {
		t.Errorf("%+v", d)
	}
	for name, change := range map[string]func(*settings.Database){
		"name":              func(d *settings.Database) { d.Name = "Shop DB" },
		"service":           func(d *settings.Database) { d.Service = "a.b" },
		"no user":           func(d *settings.Database) { d.User = "" },
		"libpq settings":    func(d *settings.Database) { d.Database = "x host=evil" },
		"a URL":             func(d *settings.Database) { d.Database = "postgres://evil/x" },
		"a variable":        func(d *settings.Database) { d.User = "$(PGPASSWORD)" },
		"an option":         func(d *settings.Database) { d.Database = "-x" },
		"hour":              func(d *settings.Database) { d.Backup.Hour = 24 },
		"zone":              func(d *settings.Database) { d.Backup.TimeZone = "Europe/Istanbul; x" },
		"days":              func(d *settings.Database) { d.Backup.KeepDays = -1 },
		"drill days":        func(d *settings.Database) { d.Backup.DrillDays = 400 },
		"bucket":            func(d *settings.Database) { d.Backup.Bucket = "" },
		"endpoint":          func(d *settings.Database) { d.Backup.Endpoint = "s3.example.org" },
		"keys in the URL":   func(d *settings.Database) { d.Backup.Endpoint = "https://a:b@s3.example.org" },
		"prefix":            func(d *settings.Database) { d.Backup.Prefix = "a/../b" },
		"no bucket Secret":  func(d *settings.Database) { d.Backup.Secret = "" },
		"half a bucket off": func(d *settings.Database) { d.Backup.Enabled, d.Backup.Bucket = false, "" },
	} {
		d := shop()
		change(&d)
		if err := Normalize(&d); err == nil {
			t.Errorf("%s was taken: %+v", name, d)
		}
	}
	d = shop()
	d.Backup = settings.DatabaseBackup{}
	if err := Normalize(&d); err != nil {
		t.Errorf("without backups: %v", err)
	}
}

func TestManager(t *testing.T) {
	ctx := context.Background()
	m := New(settings.NewKeeper(ctx, settings.Memory{}, nil))
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	d, err := m.Add(ctx, shop(), "ayse")
	if err != nil || d.ID == "" || d.By != "ayse" || !d.Backup.Since.Equal(now) {
		t.Fatalf("%+v %v", d, err)
	}
	var invalid *settings.InvalidError
	if _, err := m.Add(ctx, shop(), "ayse"); !errors.As(err, &invalid) {
		t.Errorf("the same name again: %v", err)
	}
	other := shop()
	other.Cluster = "test"
	if _, err := m.Add(ctx, other, "ayse"); err != nil {
		t.Errorf("the same name in another cluster: %v", err)
	}
	if len(m.List("production")) != 1 || len(m.List("")) != 2 {
		t.Errorf("listed %v", m.List(""))
	}
	if _, ok := m.Get("test", d.ID); ok {
		t.Error("found in another cluster")
	}

	first := now
	since := func(change func(*settings.Database)) time.Time {
		t.Helper()
		now = now.Add(time.Hour)
		n, _ := m.Get("production", d.ID)
		change(&n)
		n.Backup.Since = time.Time{} // what comes from the UI does not count
		got, err := m.Change(ctx, "production", d.ID, n, "mehmet")
		if err != nil {
			t.Fatal(err)
		}
		return got.Backup.Since
	}
	if at := since(func(d *settings.Database) { d.Backup.KeepDays = 5 }); !at.Equal(first) {
		t.Errorf("kept for longer: since %s", at)
	}
	if at := since(func(d *settings.Database) { d.Backup.Hour = 5 }); !at.Equal(now) {
		t.Errorf("another hour: since %s", at)
	}
	if at := since(func(d *settings.Database) { d.Backup.TimeZone = "Europe/Istanbul" }); !at.Equal(now) {
		t.Errorf("another time zone: since %s", at)
	}
	if at := since(func(d *settings.Database) { d.Service = "postgres-new" }); !at.Equal(now) {
		t.Errorf("another server: since %s", at)
	}
	if at := since(func(d *settings.Database) { d.Backup.Enabled = false }); !at.IsZero() {
		t.Errorf("switched off: since %s", at)
	}
	if at := since(func(d *settings.Database) { d.Backup.Enabled = true }); !at.Equal(now) {
		t.Errorf("switched on: since %s", at)
	}
	n, _ := m.Get("production", d.ID)
	n.Name = "store"
	if _, err := m.Change(ctx, "production", d.ID, n, "x"); !errors.As(err, &invalid) || !strings.Contains(err.Error(), "cannot be changed") {
		t.Errorf("renamed: %v", err)
	}
	if _, err := m.Change(ctx, "test", d.ID, n, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("changed in another cluster: %v", err)
	}
	if _, err := m.Remove(ctx, "test", d.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed in another cluster: %v", err)
	}
	if gone, err := m.Remove(ctx, "production", d.ID); err != nil || gone.Name != "shop" || len(m.List("production")) != 0 {
		t.Errorf("remove: %+v %v", gone, err)
	}
}

func TestDir(t *testing.T) {
	for cluster, want := range map[string]string{"production": "production/shop", "prod-eu_1": "prod-eu_1/shop", "Üretim 1/a": "retim-1-a-a19fbc2b/shop", "..": "cluster-5ec1f7e7/shop"} {
		if got := Dir(settings.Database{Cluster: cluster, Name: "shop"}); got != want {
			t.Errorf("%q: %q, want %q", cluster, got, want)
		}
	}
	// Clusters whose names differ only in what a directory's cannot have
	// keep their backups apart.
	seen := map[string]string{}
	for _, cluster := range []string{"prod-eu", "prod.eu", "prod eu", "prod/eu", "-prod-eu", "cluster", "...", "ü"} {
		dir := Dir(settings.Database{Cluster: cluster, Name: "shop"})
		if other, ok := seen[dir]; ok {
			t.Errorf("%q and %q share %s", cluster, other, dir)
		}
		seen[dir] = cluster
	}
}
