package settings

import (
	"strings"
	"testing"
	"time"
)

func TestSuppressionValidate(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	past, later := now.Add(-time.Hour), now.Add(24*time.Hour)
	ok := Suppression{Cluster: "prod", Check: "privileged", Namespace: "team-*", Object: "DaemonSet/agent",
		Key: "appsettings.json: ConnectionStrings.Db", Reason: "the node agent needs it", Until: &later}
	if err := ok.Validate(now); err != nil {
		t.Fatal(err)
	}
	for want, x := range map[string]Suppression{
		"needs a cluster":             {Check: "privileged", Reason: "r"},
		"needs a cluster and the":     {Cluster: "prod", Reason: "r"},
		"say why":                     {Cluster: "prod", Check: "privileged"},
		"one line":                    {Cluster: "prod", Check: "privileged", Reason: "r", Key: "a\nb"},
		"without spaces":              {Cluster: "prod", Check: "privileged", Reason: "r", Object: "Deployment/a b"},
		"a * may only end the object": {Cluster: "prod", Check: "privileged", Reason: "r", Object: "Deployment/*-api"},
		"lapsed already":              {Cluster: "prod", Check: "privileged", Reason: "r", Until: &past},
		"500 characters":              {Cluster: "prod", Check: "privileged", Reason: strings.Repeat("r", 501)},
	} {
		if err := x.Validate(now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", x, err, want)
		}
	}
	x := Suppression{Cluster: " prod ", Check: " privileged", Reason: " r "}
	x.Normalize()
	if x.Cluster != "prod" || x.Check != "privileged" || x.Reason != "r" {
		t.Errorf("%+v", x)
	}
}

func TestSuppressionCovers(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	x := Suppression{Cluster: "prod", Check: "secret-in-configmap", Namespace: "team-*", Object: "ConfigMap/app-*", Until: &later}
	cases := []struct {
		cluster, check, namespace, object, container, key string
		at                                                time.Time
		want                                              bool
	}{
		{"prod", "secret-in-configmap", "team-a", "ConfigMap/app-settings", "", "appsettings.json", now, true},
		{"test", "secret-in-configmap", "team-a", "ConfigMap/app-settings", "", "", now, false},
		{"prod", "secret-in-env", "team-a", "ConfigMap/app-settings", "", "", now, false},
		{"prod", "secret-in-configmap", "shop", "ConfigMap/app-settings", "", "", now, false},
		{"prod", "secret-in-configmap", "", "ConfigMap/app-settings", "", "", now, false},
		{"prod", "secret-in-configmap", "team-a", "ConfigMap/web", "", "", now, false},
		// It lapses at Until.
		{"prod", "secret-in-configmap", "team-a", "ConfigMap/app-settings", "", "", later, false},
	}
	for _, c := range cases {
		if got := x.Covers(c.cluster, c.check, c.namespace, c.object, c.container, c.key, c.at); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
	narrow := Suppression{Cluster: "prod", Check: "privileged", Container: "agent", Key: "k"}
	if narrow.Covers("prod", "privileged", "x", "DaemonSet/a", "other", "k", now) || narrow.Covers("prod", "privileged", "x", "DaemonSet/a", "agent", "", now) ||
		!narrow.Covers("prod", "privileged", "x", "DaemonSet/a", "agent", "k", now) {
		t.Error("container and key must match whole")
	}
}
