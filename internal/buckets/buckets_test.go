package buckets

import (
	"context"
	"errors"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

func files() settings.Bucket {
	return settings.Bucket{Cluster: "production", Name: "files", Namespace: "shop", Secret: "files", Endpoint: " https://s3.example.org/ ", Bucket: "files", Prefix: "/team/"}
}

func TestNormalize(t *testing.T) {
	b := files()
	b.PublicEndpoint = "https://s3.example.org"
	if err := Normalize(&b); err != nil || b.Endpoint != "https://s3.example.org" || b.Prefix != "team" || b.PublicEndpoint != "" {
		t.Fatalf("%+v %v", b, err)
	}
	if Address(b) != "https://s3.example.org/files/team" {
		t.Error(Address(b))
	}
	for name, change := range map[string]func(*settings.Bucket){
		"no name":             func(b *settings.Bucket) { b.Name = "" },
		"a backups' name":     func(b *settings.Bucket) { b.Name = "backups-0123" },
		"no endpoint":         func(b *settings.Bucket) { b.Endpoint = "" },
		"two endpoints":       func(b *settings.Bucket) { b.Endpoint = "https://a.example,https://b.example" },
		"keys in the address": func(b *settings.Bucket) { b.PublicEndpoint = "https://a:b@s3.example.org" },
		"a prefix above":      func(b *settings.Bucket) { b.Prefix = "../x" },
		"no Secret":           func(b *settings.Bucket) { b.Secret = "" },
		"no namespace":        func(b *settings.Bucket) { b.Namespace = "" },
		"no bucket":           func(b *settings.Bucket) { b.Bucket = "" },
		"a path as bucket":    func(b *settings.Bucket) { b.Bucket = "a/b" },
	} {
		b := files()
		change(&b)
		if Normalize(&b) == nil {
			t.Errorf("%s was taken: %+v", name, b)
		}
	}
}

func TestManager(t *testing.T) {
	ctx := context.Background()
	keeper := settings.NewKeeper(ctx, settings.Memory{}, nil)
	m := New(keeper)
	a, err := m.Add(ctx, files(), "me")
	if err != nil || a.ID == "" || a.By != "me" {
		t.Fatalf("%+v %v", a, err)
	}
	var invalid *settings.InvalidError
	if _, err := m.Add(ctx, files(), "me"); !errors.As(err, &invalid) {
		t.Errorf("the name again: %v", err)
	}
	other := files()
	other.Cluster = "staging"
	if _, err := m.Add(ctx, other, "me"); err != nil {
		t.Errorf("the name in another cluster: %v", err)
	}
	second := files()
	second.Name = "media"
	b, err := m.Add(ctx, second, "me")
	if err != nil {
		t.Fatal(err)
	}
	b.Name = "files"
	if _, err := m.Change(ctx, "production", b.ID, b, "you"); !errors.As(err, &invalid) {
		t.Errorf("renamed to a name that is taken: %v", err)
	}
	b.Name, b.Prefix = "pictures", ""
	if c, err := m.Change(ctx, "production", b.ID, b, "you"); err != nil || c.By != "you" || c.ID != b.ID {
		t.Errorf("%+v %v", c, err)
	}
	if _, err := m.Change(ctx, "staging", b.ID, b, "you"); !errors.Is(err, ErrNotFound) {
		t.Errorf("of another cluster: %v", err)
	}
	if _, err := m.Remove(ctx, "staging", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("of another cluster: %v", err)
	}
	if gone, err := m.Remove(ctx, "production", a.ID); err != nil || gone.Name != "files" || len(m.List("production")) != 1 || len(m.List("")) != 2 {
		t.Errorf("%+v %v, left %+v", gone, err, m.List(""))
	}
}
