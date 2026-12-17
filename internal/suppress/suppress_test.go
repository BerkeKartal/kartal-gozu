package suppress

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

func TestSuppressions(t *testing.T) {
	ctx := context.Background()
	keeper := settings.NewKeeper(ctx, settings.Memory{}, nil)
	m := New(keeper)
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	soon := now.Add(time.Hour)

	a, err := m.Add(ctx, settings.Suppression{Cluster: "prod", Check: "privileged", Namespace: "monitoring",
		Object: "DaemonSet/node-exporter", Reason: "reads the node's metrics"}, "alice")
	if err != nil || a.ID == "" || a.By != "alice" || !a.At.Equal(now) {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := m.Add(ctx, settings.Suppression{Cluster: "prod", Check: "privileged", Namespace: "monitoring",
		Object: "DaemonSet/node-exporter", Reason: "again"}, "bob"); !errors.Is(err, ErrExists) {
		t.Errorf("the same suppression twice: %v", err)
	}
	var invalid *settings.InvalidError
	if _, err := m.Add(ctx, settings.Suppression{Cluster: "prod", Check: "privileged"}, "bob"); !errors.As(err, &invalid) {
		t.Errorf("without a reason: %v", err)
	}
	now = now.Add(time.Minute)
	b, err := m.Add(ctx, settings.Suppression{Cluster: "prod", Check: "no-network-policy", Reason: "flat network for now", Until: &soon}, "bob")
	if err != nil {
		t.Fatal(err)
	}

	exporter := protocol.SecurityFinding{Check: "privileged", Namespace: "monitoring", Object: "DaemonSet/node-exporter", Container: "c"}
	if m.Covering("prod", exporter, now) != a.ID || m.Covering("test", exporter, now) != "" {
		t.Error("covering")
	}
	ns := protocol.SecurityFinding{Check: "no-network-policy", Namespace: "shop", Object: "Namespace/shop"}
	if m.Covering("prod", ns, now) != b.ID || m.Covering("prod", ns, soon) != "" {
		t.Error("a suppression lapses at its Until")
	}
	if got := m.List("prod"); len(got) != 2 || got[0].ID != b.ID || got[1].ID != a.ID || len(m.List("test")) != 0 {
		t.Errorf("list, newest first: %+v", got)
	}

	// Kept with the settings: a new manager reads them back.
	if again := New(keeper); again.Covering("prod", exporter, now) != a.ID {
		t.Error("not kept")
	}

	// A suppression of another cluster cannot be removed through this one.
	if _, err := m.Remove(ctx, "test", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed through another cluster: %v", err)
	}
	gone, err := m.Remove(ctx, "prod", a.ID)
	if err != nil || gone.ID != a.ID || m.Covering("prod", exporter, now) != "" {
		t.Fatalf("remove: %+v %v", gone, err)
	}

	// Lapsed ones are dropped from the settings at the next change.
	now = soon
	if got := m.List("prod"); len(got) != 0 {
		t.Errorf("a lapsed suppression is listed: %+v", got)
	}
	if _, err := m.Add(ctx, settings.Suppression{Cluster: "prod", Check: "latest-image", Reason: "r"}, "alice"); err != nil {
		t.Fatal(err)
	}
	if n := len(keeper.Get().Suppressions); n != 1 {
		t.Errorf("%d suppressions kept, the lapsed one too", n)
	}
}

// An app's acceptances follow it to its new name: the whole app's, and
// those of its paths, but not another app's whose name starts the same,
// nor another cluster's, nor those of checks not the app scan's.
func TestRename(t *testing.T) {
	ctx := context.Background()
	m := New(settings.NewKeeper(ctx, settings.Memory{}, nil))
	add := func(cluster, check, object string) string {
		t.Helper()
		x, err := m.Add(ctx, settings.Suppression{Cluster: cluster, Check: check, Object: object, Reason: "r"}, "alice")
		if err != nil {
			t.Fatal(err)
		}
		return x.ID
	}
	whole := add("prod", "app-source-map", "App/shop/*")
	path := add("prod", "app-no-csp", "App/shop/admin")
	app := add("prod", "app-no-https", "App/shop")
	other := add("prod", "app-no-csp", "App/shopping/admin")
	elsewhere := add("test", "app-no-csp", "App/shop/admin")
	notApp := add("prod", "privileged", "App/shop/admin")
	owns := func(check string) bool { return strings.HasPrefix(check, "app-") }

	n, err := m.Rename(ctx, "prod", "App/shop", "App/store", owns)
	if err != nil || n != 3 {
		t.Fatalf("Rename = %d, %v; want 3", n, err)
	}
	want := map[string]string{whole: "App/store/*", path: "App/store/admin", app: "App/store",
		other: "App/shopping/admin", elsewhere: "App/shop/admin", notApp: "App/shop/admin"}
	for _, cluster := range []string{"prod", "test"} {
		for _, x := range m.List(cluster) {
			if x.Object != want[x.ID] {
				t.Errorf("%s %s: %q, want %q", cluster, x.Check, x.Object, want[x.ID])
			}
		}
	}
	// Kept with the settings, and covering what the app now finds.
	if again := New(m.keeper); again.Covering("prod", protocol.SecurityFinding{Check: "app-no-csp", Object: "App/store/admin"}, time.Now()) != path {
		t.Error("the renamed acceptance not kept")
	}
	if n, err := m.Rename(ctx, "prod", "App/nothing", "App/else", owns); n != 0 || err != nil {
		t.Errorf("nothing to rename: %d, %v", n, err)
	}
}
