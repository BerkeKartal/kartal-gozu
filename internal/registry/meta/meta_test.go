package meta

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/manifest"
	"github.com/BerkeKartal/kartal-gozu/internal/scanner"
)

const (
	dA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	dC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	dM = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	dS = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func open(t *testing.T, dir string) *DB {
	t.Helper()
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func image(digest string) Artifact {
	return Artifact{Digest: digest, MediaType: manifest.OCIManifest, Kind: "image", Size: 500,
		Config: &manifest.Descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: dA, Size: 100},
		Layers: []manifest.Descriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: dB, Size: 2000}}}
}

// fill pushes an image the way a client does: blobs first, then the
// manifest with a tag.
func push(t *testing.T, d *DB, repo, digest, tag string) {
	t.Helper()
	for _, b := range []struct {
		digest string
		size   int64
	}{{dA, 100}, {dB, 2000}} {
		if err := d.LinkBlob(repo, b.digest, b.size); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.PutArtifact(repo, image(digest), tag, "ci"); err != nil {
		t.Fatal(err)
	}
}

func TestProjectsComeFirst(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	if err := d.LinkBlob("shop/web", dA, 1); !errors.Is(err, ErrNoProject) {
		t.Errorf("a blob without a project: %v", err)
	}
	if err := d.PutArtifact("shop/web", image(dM), "1.0", "ci"); !errors.Is(err, ErrNoProject) {
		t.Errorf("a manifest without a project: %v", err)
	}
	if err := d.CreateProject(Project{Name: "shop"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateProject(Project{Name: "shop"}, "admin"); !errors.Is(err, ErrExists) {
		t.Errorf("the same project twice: %v", err)
	}
	push(t, d, "shop/web", dM, "1.0")
	if err := d.DeleteProject("shop", "admin"); !errors.Is(err, ErrNotEmpty) {
		t.Errorf("deleting a project with repositories: %v", err)
	}
	if err := d.DeleteRepository("shop/web", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProject("shop", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Project("shop"); ok {
		t.Error("the project is still there")
	}
}

func TestArtifactsTagsAndReferrers(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop", Public: true}, "admin")
	push(t, d, "shop/web", dM, "1.0")
	if err := d.Tag("shop/web", "latest", dM, "dev"); err != nil {
		t.Fatal(err)
	}
	if err := d.Tag("shop/web", "x", dC, "dev"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a tag on a missing artifact: %v", err)
	}
	if dg, ok := d.Resolve("shop/web", "latest"); !ok || dg != dM {
		t.Errorf("resolve latest: %q %v", dg, ok)
	}
	if dg, ok := d.Resolve("shop/web", dM); !ok || dg != dM {
		t.Errorf("resolve by digest: %q %v", dg, ok)
	}
	if _, ok := d.Resolve("shop/web", dC); ok {
		t.Error("a missing digest resolved")
	}
	// A signature that refers to the image.
	sig := Artifact{Digest: dS, MediaType: manifest.OCIManifest, ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json", Kind: "signature",
		Size: 300, Subject: dM}
	if err := d.PutArtifact("shop/web", sig, "", "cosign"); err != nil {
		t.Fatal(err)
	}
	if got := d.Referrers("shop/web", dM, ""); len(got) != 1 || got[0].Digest != dS {
		t.Errorf("referrers: %+v", got)
	}
	if got := d.Referrers("shop/web", dM, "application/spdx+json"); len(got) != 0 {
		t.Errorf("filtered referrers: %+v", got)
	}
	arts, _ := d.Artifacts("shop/web")
	if len(arts) != 2 || arts[0].Digest != dS || !reflect.DeepEqual(arts[1].Tags, []string{"1.0", "latest"}) || len(arts[0].Tags) != 0 {
		t.Errorf("artifacts: %+v", arts)
	}
	if tags, _ := d.Tags("shop/web", "1.0", 0); !reflect.DeepEqual(tags, []string{"latest"}) {
		t.Errorf("tags after 1.0: %v", tags)
	}
	if tags, _ := d.Tags("shop/web", "", 1); !reflect.DeepEqual(tags, []string{"1.0"}) {
		t.Errorf("one tag: %v", tags)
	}
	if err := d.Untag("shop/web", "latest", "dev"); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Resolve("shop/web", "latest"); ok {
		t.Error("the tag is still there")
	}
	// Deleting an artifact takes its tags with it, and its signature, which
	// is about nothing then.
	if err := d.DeleteArtifact("shop/web", dM, "dev"); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Resolve("shop/web", "1.0"); ok {
		t.Error("1.0 still points at the deleted artifact")
	}
	if _, ok := d.Artifact("shop/web", dS); ok {
		t.Error("the signature of the deleted artifact is still there")
	}
	projects := d.Projects()
	if len(projects) != 1 || projects[0].Repositories != 1 || projects[0].Artifacts != 0 || projects[0].Size != 100+2000 {
		t.Errorf("projects: %+v", projects)
	}
	events := d.Events(nil, 0)
	if len(events) != 7 || events[0].Action != "delete" || events[0].Digest != dS || events[0].Detail != "about "+dM ||
		events[1].Digest != dM || events[len(events)-1].Action != "project-create" {
		t.Errorf("events: %+v", events)
	}
}

// An image an index lists stays until the index goes.
// An index's images go with it, unless something else keeps them: a tag
// of their own, another index that lists them.
func TestAnIndexTakesItsImages(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop"}, "admin")
	alone, tagged, shared := dM, dS, "sha256:"+strings.Repeat("3", 64)
	push(t, d, "shop/web", alone, "")
	push(t, d, "shop/web", tagged, "solo")
	push(t, d, "shop/web", shared, "")
	list := func(digests ...string) []manifest.Descriptor {
		var out []manifest.Descriptor
		for _, dg := range digests {
			out = append(out, manifest.Descriptor{MediaType: manifest.OCIManifest, Digest: dg, Size: 500})
		}
		return out
	}
	index := Artifact{Digest: dC, MediaType: manifest.OCIIndex, Kind: "index", Size: 200, Manifests: list(alone, tagged, shared)}
	other := Artifact{Digest: "sha256:" + strings.Repeat("4", 64), MediaType: manifest.OCIIndex, Kind: "index", Size: 200, Manifests: list(shared)}
	if err := d.PutArtifact("shop/web", index, "1.0", "ci"); err != nil {
		t.Fatal(err)
	}
	if err := d.PutArtifact("shop/web", other, "other", "ci"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteArtifact("shop/web", alone, "dev"); !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), dC) {
		t.Errorf("deleting an index's image: %v", err)
	}
	if err := d.DeleteArtifact("shop/web", dC, "dev"); err != nil {
		t.Fatal(err)
	}
	left := func() string {
		arts, _ := d.Artifacts("shop/web")
		var out []string
		for _, a := range arts {
			out = append(out, a.Digest[7:8])
		}
		sort.Strings(out)
		return strings.Join(out, "")
	}
	// The image alone went with it; the tagged one and the one another
	// index lists stay.
	if got := left(); got != "234" {
		t.Errorf("left: %s", got)
	}
	if !hasEvent(d.Events(nil, 0), "delete", "of the index "+dC) {
		t.Error("the image's deletion is not in the log")
	}
	// Replayed, the log says the same.
	d.Close()
	d = open(t, d.dir)
	if got := left(); got != "234" {
		t.Errorf("after reopening: %s", got)
	}
}

func TestPushedAgainKeepsHistory(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop"}, "admin")
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return t0 }
	push(t, d, "shop/web", dM, "1.0")
	d.RecordPull("shop/web", dM)
	d.now = func() time.Time { return t0.Add(time.Hour) }
	push(t, d, "shop/web", dM, "1.0-again")
	a, _ := d.Artifact("shop/web", dM)
	if !a.Pushed.Equal(t0) || a.PushedBy != "ci" || a.Pulls != 1 {
		t.Errorf("pushed again: %+v", a)
	}
}

// What an earlier version took for an image, as the log and the snapshot
// have it, is what its layers say.
func TestKindsAreReadAgain(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop"}, "admin")
	push(t, d, "shop/web", dM, "1.0")
	att := image(dS)
	att.Layers = []manifest.Descriptor{{MediaType: "application/vnd.in-toto+json", Digest: dB, Size: 2000}}
	if err := d.PutArtifact("shop/web", att, "", "ci"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		again := open(t, dir)
		a, _ := again.Artifact("shop/web", dM)
		b, _ := again.Artifact("shop/web", dS)
		if a.Kind != "image" || b.Kind != "attestation" {
			t.Errorf("opened %d: %s and %s", i, a.Kind, b.Kind)
		}
		again.Close()
	}
}

func TestAbout(t *testing.T) {
	hex := strings.TrimPrefix(dM, "sha256:")
	for _, c := range []struct {
		subject string
		tags    []string
		want    string
	}{
		{"", []string{"sha256-" + hex + ".sig"}, dM}, {"", []string{"sha256-" + hex + ".att", "sha256-" + hex + ".sbom"}, dM},
		{"", []string{"sha256-" + hex}, dM}, {dS, nil, dS}, {"", nil, ""}, {"", []string{"1.0"}, ""},
		{"", []string{"sha256-" + hex + ".sig", "1.0"}, ""}, {"", []string{"sha256-" + hex + ".zip"}, ""}, {"", []string{"sha256-" + hex[1:]}, ""},
	} {
		if got := (Artifact{Subject: c.subject}).About(c.tags); got != c.want {
			t.Errorf("%q %v: %q, want %q", c.subject, c.tags, got, c.want)
		}
	}
}

func TestCatalog(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	for _, p := range []string{"shop", "infra"} {
		d.CreateProject(Project{Name: p}, "admin")
	}
	for _, r := range []string{"shop/web", "shop/api", "infra/proxy", "shop/api/worker"} {
		push(t, d, r, dM, "1")
	}
	all := d.Catalog(func(string) bool { return true }, "", 0)
	if !reflect.DeepEqual(all, []string{"infra/proxy", "shop/api", "shop/api/worker", "shop/web"}) {
		t.Errorf("catalog: %v", all)
	}
	shop := d.Catalog(func(p string) bool { return p == "shop" }, "shop/api", 1)
	if !reflect.DeepEqual(shop, []string{"shop/api/worker"}) {
		t.Errorf("shop's after shop/api: %v", shop)
	}
	if repos := d.Repositories("shop"); len(repos) != 3 || repos[0].Name != "shop/api" || repos[0].Tags != 1 || repos[0].Size != 2600 {
		t.Errorf("repositories: %+v", repos)
	}
}

func TestReopen(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop", Public: true, Description: "the shop"}, "admin")
	push(t, d, "shop/web", dM, "1.0")
	d.RecordPull("shop/web", dM)
	d.RecordPull("shop/web", dM)
	if err := d.Flush(); err != nil {
		t.Fatal(err)
	}
	// Reopened from the log alone: the process ended without closing.
	d.wal.Close()
	d2 := open(t, dir)
	check := func(d *DB, when string) {
		t.Helper()
		p, ok := d.Project("shop")
		a, aok := d.Artifact("shop/web", dM)
		dg, tok := d.Resolve("shop/web", "1.0")
		n, bok := d.Blob("shop/web", dB)
		if !ok || !p.Public || p.Description != "the shop" || !aok || a.Pulls != 2 || a.LastPull == nil || !tok || dg != dM || !bok || n != 2000 {
			t.Errorf("%s: project %+v, artifact %+v, tag %q, blob %d", when, p, a, dg, n)
		}
	}
	check(d2, "from the log")
	// Reopened from a snapshot.
	if err := d2.Close(); err != nil {
		t.Fatal(err)
	}
	if lineCount(filepath.Join(dir, "wal.jsonl")) != 0 {
		t.Error("the log was not started over")
	}
	d3 := open(t, dir)
	check(d3, "from the snapshot")
	// And from a snapshot and a log.
	d3.Tag("shop/web", "stable", dM, "dev")
	d3.wal.Close()
	d4 := open(t, dir)
	defer d4.Close()
	check(d4, "from both")
	if dg, ok := d4.Resolve("shop/web", "stable"); !ok || dg != dM {
		t.Error("the tag made after the snapshot is lost")
	}
}

func TestCrashes(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop"}, "admin")
	push(t, d, "shop/web", dM, "1.0")
	d.wal.Close()
	wal := filepath.Join(dir, "wal.jsonl")
	b, _ := os.ReadFile(wal)

	// A last line cut short is dropped, and what comes after it is written
	// cleanly.
	os.WriteFile(wal, append(append([]byte{}, b...), `{"op":"tag","repo":"shop/web","ta`...), 0o640)
	d2 := open(t, dir)
	if _, ok := d2.Resolve("shop/web", "1.0"); !ok {
		t.Error("the whole lines were lost")
	}
	if err := d2.Tag("shop/web", "after", dM, "dev"); err != nil {
		t.Fatal(err)
	}
	d2.wal.Close()
	d3 := open(t, dir)
	if _, ok := d3.Resolve("shop/web", "after"); !ok {
		t.Error("a change after the cut line is lost")
	}
	d3.wal.Close()

	// A broken line in the middle is not skipped: what follows it may
	// depend on it.
	b, _ = os.ReadFile(wal)
	lines := strings.SplitAfter(string(b), "\n")
	lines[1] = "{not json}\n"
	os.WriteFile(wal, []byte(strings.Join(lines, "")), 0o640)
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a broken line in the middle: %v", err)
	}
}

func TestReplayedTwiceChangesNothing(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop"}, "admin")
	push(t, d, "shop/web", dM, "1.0")
	for i := 0; i < 3; i++ {
		d.RecordPull("shop/web", dM)
	}
	d.Flush()
	wal := filepath.Join(dir, "wal.jsonl")
	before, _ := os.ReadFile(wal)
	// A crash after the snapshot was written but before the log was cut:
	// the log is replayed over a snapshot that holds it already.
	if err := d.Snapshot(); err != nil {
		t.Fatal(err)
	}
	d.wal.Close()
	os.WriteFile(wal, before, 0o640)
	d2 := open(t, dir)
	if a, _ := d2.Artifact("shop/web", dM); a.Pulls != 3 {
		t.Errorf("pulls after a double replay: %d", a.Pulls)
	}
	if n, want := len(d2.Events(nil, 0)), len(d.Events(nil, 0)); n != want {
		t.Errorf("%d events after a double replay, not %d", n, want)
	}
	// What is written after such a start stays, through another of them.
	if err := d2.Tag("shop/web", "after", dM, "dev"); err != nil {
		t.Fatal(err)
	}
	d2.wal.Close()
	d3 := open(t, dir)
	defer d3.Close()
	if _, ok := d3.Resolve("shop/web", "after"); !ok || len(d3.Events(nil, 0)) != len(d2.Events(nil, 0)) {
		t.Errorf("a change after the double replay: %v, %d events, not %d", ok, len(d3.Events(nil, 0)), len(d2.Events(nil, 0)))
	}
}

// A log that started over is applied whole, also once it is longer than the
// one the snapshot was made from.
func TestALogStartedOverIsApplied(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop"}, "admin")
	if err := d.Snapshot(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := d.Record("ci", "push-failed", "shop", "shop/web", "", fmt.Sprint(i), ""); err != nil {
			t.Fatal(err)
		}
	}
	want := len(d.Events(nil, 0))
	d.wal.Close()
	d2 := open(t, dir)
	defer d2.Close()
	if n := len(d2.Events(nil, 0)); n != want {
		t.Errorf("%d events, not %d", n, want)
	}
}

func TestSnapshotAfterManyChanges(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	defer d.Close()
	d.CreateProject(Project{Name: "shop"}, "admin")
	for i := 0; i < snapshotEvery; i++ {
		if err := d.Record("ci", "push-failed", "shop", "shop/web", "", fmt.Sprint(i), ""); err != nil {
			t.Fatal(err)
		}
	}
	if n := lineCount(filepath.Join(dir, "wal.jsonl")); n >= snapshotEvery {
		t.Errorf("the log has %d lines; no snapshot was taken", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "snapshot.json")); err != nil {
		t.Error(err)
	}
	if err := d.Healthy(); err != nil {
		t.Error(err)
	}
	if n := len(d.Events(nil, 0)); n != snapshotEvery+1 {
		t.Errorf("%d events", n)
	}
}

func lineCount(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return strings.Count(string(b), "\n")
}

func TestImmutableTags(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop", Immutable: []string{"v*"}}, "admin")
	push(t, d, "shop/web", dM, "v1")
	push(t, d, "shop/web", dC, "latest")
	// The same artifact pushed again under its tag is fine; another one is not.
	if err := d.PutArtifact("shop/web", image(dM), "v1", "ci"); err != nil {
		t.Errorf("the same push again: %v", err)
	}
	if err := d.PutArtifact("shop/web", image(dC), "v1", "ci"); !errors.Is(err, ErrImmutable) || !strings.Contains(err.Error(), "the tag v1 of shop/web") {
		t.Errorf("moving an immutable tag by a push: %v", err)
	}
	if err := d.Tag("shop/web", "v1", dC, "dev"); !errors.Is(err, ErrImmutable) {
		t.Errorf("moving an immutable tag: %v", err)
	}
	if err := d.Untag("shop/web", "v1", "dev"); !errors.Is(err, ErrImmutable) {
		t.Errorf("removing an immutable tag: %v", err)
	}
	if err := d.DeleteArtifact("shop/web", dM, "dev"); !errors.Is(err, ErrImmutable) {
		t.Errorf("deleting an artifact with an immutable tag: %v", err)
	}
	if err := d.DeleteRepository("shop/web", "dev"); !errors.Is(err, ErrImmutable) {
		t.Errorf("deleting a repository with an immutable tag: %v", err)
	}
	// Other tags move as ever, and a new immutable tag may be put on.
	if err := d.Tag("shop/web", "latest", dM, "dev"); err != nil {
		t.Errorf("moving a tag that is not immutable: %v", err)
	}
	if err := d.Tag("shop/web", "v2", dC, "dev"); err != nil {
		t.Errorf("a new immutable tag: %v", err)
	}
	// Without the rule, everything goes.
	none := []string{}
	if _, err := d.UpdateProject("shop", ProjectChange{Immutable: &none}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteRepository("shop/web", "admin"); err != nil {
		t.Errorf("deleting the repository without the rule: %v", err)
	}
	if e := d.Events(nil, 0); e[1].Action != "project-update" || e[1].Detail != "no immutable tags" {
		t.Errorf("events: %+v", e[:2])
	}
}

func TestQuota(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop", Quota: 2500}, "admin")
	if err := d.LinkBlob("shop/web", dA, 100); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkBlob("shop/web", dB, 2000); err != nil {
		t.Fatal(err)
	}
	// A blob the project holds takes no more room in another repository.
	if err := d.LinkBlob("shop/api", dB, 2000); err != nil {
		t.Errorf("a blob the project has: %v", err)
	}
	err := d.LinkBlob("shop/web", dC, 500)
	if !errors.Is(err, ErrQuota) || !strings.Contains(err.Error(), "shop holds 2.1 KiB of 2.4 KiB") {
		t.Errorf("over the quota: %v", err)
	}
	if p := d.Projects(); p[0].Size != 2100 {
		t.Errorf("the project's size: %+v", p)
	}
	zero := int64(0)
	if _, err := d.UpdateProject("shop", ProjectChange{Quota: &zero}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkBlob("shop/web", dC, 500); err != nil {
		t.Errorf("without a quota: %v", err)
	}
	if e := d.Events(nil, 1); e[0].Detail != "no quota" {
		t.Errorf("events: %+v", e)
	}
}

func TestProjectChangeLeavesTheRest(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop", Public: true, Description: "the shop", Immutable: []string{"v*"}, Quota: 10 << 30}, "admin")
	desc := "the shop's images"
	p, err := d.UpdateProject("shop", ProjectChange{Description: &desc}, "admin")
	if err != nil || !p.Public || p.Description != desc || len(p.Immutable) != 1 || p.Quota != 10<<30 {
		t.Errorf("after changing the description: %+v %v", p, err)
	}
	d.Close()
	d = open(t, d.dir)
	if p, _ := d.Project("shop"); p.Quota != 10<<30 || p.Immutable[0] != "v*" || p.Description != desc {
		t.Errorf("after reopening: %+v", p)
	}
}

// Links keep when they were made across a restart, and only garbage that
// is still garbage goes.
func TestGarbageLinks(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop"}, "admin")
	now := time.Now()
	d.SetClock(func() time.Time { return now.Add(-3 * time.Hour) })
	push(t, d, "shop/web", dM, "1.0")
	d.LinkBlob("shop/web", dC, 50)
	d.SetClock(time.Now)
	d.Close()
	d = open(t, dir)
	defer d.Close()
	before := now.Add(-2 * time.Hour)
	g := d.GarbageLinks(before)
	if len(g) != 1 || len(g["shop/web"]) != 1 || g["shop/web"][0] != dC {
		t.Fatalf("garbage: %v", g)
	}
	if in := d.BlobsInUse(g); in[dC] || !in[dA] || !in[dB] || !in[dM] {
		t.Errorf("in use but for the garbage: %v", in)
	}
	// Used again meanwhile: it stays.
	if err := d.LinkBlob("shop/web", dC, 50); err != nil {
		t.Fatal(err)
	}
	if n, err := d.UnlinkGarbage(g, before); err != nil || n != 0 {
		t.Errorf("garbage used again: %d %v", n, err)
	}
	if !d.InUse(dC) || !d.InUse(dM) || d.InUse(dS) {
		t.Error("InUse")
	}
}

// What an artifact deleted leaves behind counts no more in its project's
// quota, though garbage is not collected yet; a push under way does.
func TestQuotaAfterADelete(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.CreateProject(Project{Name: "shop", Quota: 3000}, "admin")
	now := time.Now()
	d.SetClock(func() time.Time { return now.Add(-3 * time.Hour) })
	push(t, d, "shop/web", dM, "1.0")
	d.SetClock(time.Now)
	if p := d.Projects(); p[0].Size != 100+2000+500 {
		t.Fatalf("with the image: %+v", p)
	}
	if err := d.LinkBlob("shop/web", dC, 1000); !errors.Is(err, ErrQuota) {
		t.Errorf("over the quota: %v", err)
	}
	if err := d.DeleteArtifact("shop/web", dM, "dev"); err != nil {
		t.Fatal(err)
	}
	if p := d.Projects(); p[0].Size != 0 {
		t.Errorf("after the delete: %+v", p)
	}
	if err := d.LinkBlob("shop/web", dC, 1000); err != nil {
		t.Errorf("room again: %v", err)
	}
	if p, r := d.Projects(), d.Repositories("shop"); p[0].Size != 1000 || r[0].Size != 1000 {
		t.Errorf("a push under way: %+v %+v", p, r)
	}
}

// Jobs are remembered so many of each kind: many hourly ones push out no
// night's collection.
func TestJobsOfEachKind(t *testing.T) {
	d := open(t, t.TempDir())
	defer d.Close()
	d.PutJob(Job{ID: "gc", Kind: "gc", Status: JobFailed})
	for i := 0; i < 30; i++ {
		d.PutJob(Job{ID: fmt.Sprintf("r%02d", i), Kind: "replication", Rule: "hourly", Status: JobDone})
	}
	jobs := d.Jobs(0)
	if len(jobs) != keepJobsEach+1 || jobs[0].ID != "r29" || jobs[len(jobs)-1].ID != "gc" {
		t.Errorf("%d jobs: %+v", len(jobs), jobs[len(jobs)-1])
	}
	if _, ok := d.Job("r09"); ok {
		t.Error("an old replication is still there")
	}
	d.Close()
	d = open(t, d.dir)
	if len(d.Jobs(0)) != keepJobsEach+1 {
		t.Errorf("after reopening: %d", len(d.Jobs(0)))
	}
}

func TestScansAreKept(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	if err := d.CreateProject(Project{Name: "shop"}, "root"); err != nil {
		t.Fatal(err)
	}
	d.PutArtifact("shop/web", image(dM), "1", "ci")
	d.PutArtifact("shop/api", image(dM), "", "ci")
	if got := d.Holders(dM); len(got) != 2 || got[0] != "shop/api" {
		t.Errorf("holders %v", got)
	}
	if got := d.Images("image"); len(got) != 1 || got[dM] != "shop/api" {
		t.Errorf("images %v", got)
	}
	at := time.Date(2026, 11, 26, 5, 0, 0, 0, time.UTC)
	sum := scanner.Summary{Critical: 2, Fixable: 1}
	d.PutScan(Scan{Digest: dM, Repo: "shop/web", Status: ScanDone, Scanned: &at, Summary: &sum, Scanner: "Trivy 0.69.3"})
	d.PutScan(Scan{Digest: dS, Repo: "shop/web", Status: ScanQueued})
	d.DeleteScan(dS)
	// From the log, then from the snapshot.
	for round := 0; round < 2; round++ {
		other := open(t, dir)
		sc, ok := other.Scan(dM)
		if !ok || sc.Summary == nil || sc.Summary.Critical != 2 || sc.Scanner != "Trivy 0.69.3" || !sc.Scanned.Equal(at) {
			t.Errorf("round %d: %+v %v", round, sc, ok)
		}
		if _, ok := other.Scan(dS); ok || len(other.Scans()) != 1 {
			t.Errorf("round %d: a forgotten scan came back", round)
		}
		if round == 0 {
			other.Close()
		}
	}
	d.Close()
}

func hasEvent(events []Event, action, detail string) bool {
	for _, e := range events {
		if e.Action == action && strings.Contains(e.Detail, detail) {
			return true
		}
	}
	return false
}

// A log that was not started over after the snapshot, and grew since: what
// it has more is applied, and is still there the time after.
func TestALogThatGrewAfterTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	d := open(t, dir)
	d.CreateProject(Project{Name: "shop"}, "admin")
	record := func(d *DB, what string) {
		t.Helper()
		if err := d.Record("ci", "push-failed", "shop", "shop/web", "", what, ""); err != nil {
			t.Fatal(err)
		}
	}
	record(d, "before")
	wal := filepath.Join(dir, "wal.jsonl")
	first, err := os.ReadFile(wal)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Snapshot(); err != nil {
		t.Fatal(err)
	}
	record(d, "after")
	want := len(d.Events(nil, 0))
	d.wal.Close()
	then, err := os.ReadFile(wal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wal, append(first, then...), 0o640); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		d := open(t, dir)
		if n := len(d.Events(nil, 0)); n != want+i {
			t.Errorf("opened %d times: %d events, not %d", i+1, n, want+i)
		}
		record(d, "more")
		d.wal.Close()
	}
}

// What a power cut left of the last change, zeros where its first lines
// were, does not keep the registry from starting: nobody was told of that
// change. It is kept aside, and the changes after it are kept.
func TestZerosInTheLog(t *testing.T) {
	dir := t.TempDir()
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CreateProject(Project{Name: "a"}, "admin"); err != nil {
		t.Fatal(err)
	}
	d.wal.Close()
	path := filepath.Join(dir, "wal.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tail := append(append([]byte(`{"op":"pro`), make([]byte, 700)...), []byte("\"}\n{\"op\":\"project\",\"project\":{\"name\":\"lost\"}}\n")...)
	if err := os.WriteFile(path, append(b, tail...), 0o640); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b", "c"} {
		if d, err = Open(dir); err != nil {
			t.Fatal(err)
		}
		if err := d.CreateProject(Project{Name: name}, "admin"); err != nil {
			t.Fatal(err)
		}
		d.wal.Close()
	}
	if d, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var got []string
	for _, p := range d.Projects() {
		got = append(got, p.Name)
	}
	if strings.Join(got, " ") != "a b c" {
		t.Errorf("projects %v", got)
	}
	if kept, _ := os.ReadFile(filepath.Join(dir, "wal.jsonl.damaged")); !bytes.Equal(kept, tail) {
		t.Errorf("kept aside: %q", kept)
	}
}
