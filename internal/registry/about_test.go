package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/manifest"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
)

// ociManifest pushes a manifest of an image's config and one layer of a
// type, by ref or, without one, by its digest.
func (e *env) ociManifest(repo, ref, token, layerType, content string) string {
	e.t.Helper()
	cfg := []byte(`{"architecture":"unknown","os":"unknown","config":{},"rootfs":{"type":"layers","diff_ids":["` + content + `"]}}`)
	c, l := e.pushBlob(repo, token, cfg), e.pushBlob(repo, token, []byte(content))
	body := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},
		"layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`, manifest.OCIManifest, c, len(cfg), layerType, l, len(content)))
	d := blobstore.Digest(body)
	if ref == "" {
		ref = d
	}
	if a := e.do("PUT", "/v2/"+repo+"/manifests/"+ref, token, body, "Content-Type", manifest.OCIManifest); a.code != 201 {
		e.t.Fatalf("%s: %d %s", ref, a.code, a.body)
	}
	return d
}

// buildx pushes an image as this: an index of it and of how it was built.
func (e *env) pushBuildx(repo, tag, token, arch string) (image, attestation, index string) {
	e.t.Helper()
	image, _ = e.pushImage(repo, "tmp", token, arch)
	if a := e.do("DELETE", "/v2/"+repo+"/manifests/tmp", token, nil); a.code != 202 {
		e.t.Fatalf("untag: %d %s", a.code, a.body)
	}
	attestation = e.ociManifest(repo, "", token, "application/vnd.in-toto+json", `{"subject":"`+image+`"}`)
	body := []byte(`{"schemaVersion":2,"mediaType":"` + manifest.OCIIndex + `","manifests":[
		{"mediaType":"` + manifest.OCIManifest + `","digest":"` + image + `","size":1,"platform":{"architecture":"` + arch + `","os":"linux"}},
		{"mediaType":"` + manifest.OCIManifest + `","digest":"` + attestation + `","size":1,"platform":{"architecture":"unknown","os":"unknown"},
		 "annotations":{"vnd.docker.reference.digest":"` + image + `","vnd.docker.reference.type":"attestation-manifest"}}]}`)
	if a := e.do("PUT", "/v2/"+repo+"/manifests/"+tag, token, body, "Content-Type", manifest.OCIIndex); a.code != 201 {
		e.t.Fatalf("index: %d %s", a.code, a.body)
	}
	return image, attestation, blobstore.Digest(body)
}

// How an image was built is no image: it is not scanned, and what the scan
// of its image found is what the index's page shows.
func TestAttestationIsNoImage(t *testing.T) {
	e := newEnv(t)
	ci := e.token("ci", "repository:shop/web:pull,push,delete")
	image, att, index := e.pushBuildx("shop/web", "1.0", ci, "amd64")
	if a, _ := e.db.Artifact("shop/web", att); a.Kind != "attestation" {
		t.Errorf("the attestation is a %s", a.Kind)
	}
	if got := e.db.Images("image"); len(got) != 1 || got[image] == "" {
		t.Errorf("the images to scan: %v", got)
	}
	a, _ := e.db.Artifact("shop/web", index)
	if v := e.reg.scanView(a, e.reg.children("shop/web", a)); v != nil && v.Images != 1 {
		t.Errorf("the index has %d images", v.Images)
	}
}

// An index of the platforms a rule keeps has how each was built, and is the
// source's own, with its signatures, when it lacks nothing.
func TestReplicateAttestations(t *testing.T) {
	up := newUpstream(t)
	ci := up.token("ci", "repository:infra/app:pull,push,delete")
	image, att, index := up.pushBuildx("infra/app", "1.0", ci, "amd64")
	e := newEnv(t)
	src := e.source(t, up.srv.URL)
	r := e.rule(t, src, meta.ReplicationRule{Name: "amd", Repositories: "infra/app", Tags: "1.0", Project: "pub", Platforms: []string{"linux/amd64"}})
	if rep, err := e.reg.Replicate(context.Background(), r.ID, false, "root", nil); err != nil || rep.Copied != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if d, _ := e.db.Resolve("pub/app", "1.0"); d != index {
		a, _ := e.db.Artifact("pub/app", d)
		t.Errorf("the index here is another, of %+v; want %s and %s", a.Manifests, image, att)
	}
	// Of a platform the image does not have, no attestation comes alone.
	r = e.rule(t, src, meta.ReplicationRule{Name: "arm", Repositories: "infra/app", Tags: "1.0", Project: "shop", Platforms: []string{"linux/arm64"}})
	if rep, err := e.reg.Replicate(context.Background(), r.ID, false, "root", nil); err != nil || rep.Failed != 1 || !strings.Contains(rep.Items[0].Error, "no image of the platforms") {
		t.Errorf("no such platform: %+v %v", rep, err)
	}
}

func cosignTag(digest, kind string) string {
	return "sha256-" + strings.TrimPrefix(digest, "sha256:") + "." + kind
}

// Cosign keeps an image's signature by a tag of the image's digest: it is
// about the image, and is no build of its own to retention.
func TestSignaturesByTag(t *testing.T) {
	e := newEnv(t)
	e.reg.cfg.Running = &images{}
	ci := e.token("ci", "repository:shop/web:pull,push,delete")
	at := time.Now().Add(-10 * time.Hour)
	e.db.SetClock(func() time.Time { return at })
	digests := map[string]string{}
	for i, arch := range []string{"amd64", "arm64", "s390x"} {
		at = at.Add(time.Hour)
		tag := fmt.Sprint(i + 1)
		digests[tag], _ = e.pushImage("shop/web", tag, ci, arch)
	}
	// Signed later, the oldest last.
	for _, tag := range []string{"3", "2", "1"} {
		at = at.Add(time.Hour)
		e.ociManifest("shop/web", cosignTag(digests[tag], "sig"), ci, "application/vnd.dev.cosign.simplesigning.v1+json", "sig of "+tag)
	}
	var page struct {
		Referrers    int             `json:"referrers"`
		ReferrerList []meta.Artifact `json:"referrerList"`
	}
	a := e.do("GET", "/admin/v1/artifact?repo=shop/web&ref=1", "admin-secret", nil)
	if err := json.Unmarshal(a.body, &page); err != nil || page.Referrers != 1 || len(page.ReferrerList) != 1 || page.ReferrerList[0].Kind != "signature" {
		t.Errorf("about the first image: %+v %v", page, err)
	}
	two := []meta.RetentionRule{{Tags: "**", Untagged: true, Keep: KeepLatestPushed, Count: 2}}
	e.db.UpdateProject("shop", meta.ProjectChange{Retention: &two}, "root")
	for _, dry := range []bool{true, false} {
		if rep, err := e.reg.Retention(context.Background(), "shop", dry, "root"); err != nil || rep.Picked != 3 || rep.Kept != 2 || rep.Deleted != 1 {
			t.Errorf("retention, dry run %v: %+v %v", dry, rep, err)
		}
	}
	tags, _ := e.db.Tags("shop/web", "", 0)
	want := []string{"2", "3", cosignTag(digests["2"], "sig"), cosignTag(digests["3"], "sig")}
	slices.Sort(want)
	if !slices.Equal(tags, want) {
		t.Errorf("left: %v, want %v", tags, want)
	}
}

// A rule that copies some tags copies what cosign keeps of them too.
func TestReplicateSignaturesByTag(t *testing.T) {
	up := newUpstream(t)
	ci := up.token("ci", "repository:infra/proxy:pull,push")
	sig := up.ociManifest("infra/proxy", cosignTag(up.amd, "sig"), ci, "application/vnd.dev.cosign.simplesigning.v1+json", "of 1.0")
	up.ociManifest("infra/proxy", cosignTag(up.arm, "sig"), ci, "application/vnd.dev.cosign.simplesigning.v1+json", "of 1.1")
	e := newEnv(t)
	src := e.source(t, up.srv.URL)
	r := e.rule(t, src, meta.ReplicationRule{Name: "one", Repositories: "infra/proxy", Tags: "1.0", Project: "shop", Referrers: true})
	for i := 0; i < 2; i++ {
		rep, err := e.reg.Replicate(context.Background(), r.ID, false, "root", nil)
		if err != nil || rep.Picked != 1 || rep.Failed != 0 || len(rep.Items) > 0 && rep.Items[0].Error != "" {
			t.Fatalf("%+v %v", rep, err)
		}
	}
	tags, _ := e.db.Tags("shop/proxy", "", 0)
	if !slices.Equal(tags, []string{"1.0", cosignTag(up.amd, "sig")}) {
		t.Errorf("here: %v", tags)
	}
	if d, _ := e.db.Resolve("shop/proxy", cosignTag(up.amd, "sig")); d != sig {
		t.Errorf("the signature here is %s, want %s", d, sig)
	}
}

// The same image built again and pushed by a new tag is the latest push,
// not the old one it was before.
func TestRetentionOfAnImagePushedAgain(t *testing.T) {
	e := newEnv(t)
	e.reg.cfg.Running = &images{}
	ci := e.token("ci", "repository:shop/web:pull,push,delete")
	at := time.Now().Add(-1000 * time.Hour)
	e.db.SetClock(func() time.Time { return at })
	push := func(tag, arch string) {
		at = at.Add(time.Hour)
		e.pushImage("shop/web", tag, ci, arch)
	}
	push("1", "amd64")
	push("2", "arm64")
	push("3", "s390x")
	push("4", "amd64")
	rules := []meta.RetentionRule{{Tags: "**", Untagged: true, Keep: KeepLatestPushed, Count: 2}}
	e.db.UpdateProject("shop", meta.ProjectChange{Retention: &rules}, "root")
	if _, err := e.reg.Retention(context.Background(), "shop", false, "root"); err != nil {
		t.Fatal(err)
	}
	if tags, _ := e.db.Tags("shop/web", "", 0); !slices.Equal(tags, []string{"1", "3", "4"}) {
		t.Errorf("left: %v", tags)
	}
	if ri := e.db.Repositories("shop"); !ri[0].Updated.Equal(at.UTC()) {
		t.Errorf("updated %v, want %v", ri[0].Updated, at)
	}
}

// team/** is everything below team, as in the rules of replication and the
// webhooks.
func TestRetainBelow(t *testing.T) {
	now := time.Now()
	rules := []meta.RetentionRule{{Repositories: "base/**", Tags: "**", Keep: KeepAlways}, {Tags: "**", Keep: KeepPushedWithin, Days: 1}}
	arts := []meta.ArtifactInfo{info("d1", now.AddDate(0, 0, -9), "1.0")}
	for rel, want := range map[string]bool{"base/go": true, "base/go/tools": true, "base": false, "web": false} {
		if _, kept := retain(rules, rel, arts, now); kept["d1"] != want {
			t.Errorf("%s: kept %v", rel, kept["d1"])
		}
	}
}

// A new tag at the source for an image that is here already is a push here
// too: retention must not take the image for as old as its first tag.
func TestReplicatedTagIsAPush(t *testing.T) {
	up, e := newUpstream(t), newEnv(t)
	r := e.rule(t, e.source(t, up.srv.URL), meta.ReplicationRule{Name: "infra", Repositories: "infra/proxy", Tags: "1.*", Project: "shop"})
	at := time.Now().Add(-1000 * time.Hour)
	e.db.SetClock(func() time.Time { return at })
	if rep, err := e.reg.Replicate(context.Background(), r.ID, false, "root", nil); err != nil || rep.Copied != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	first := at.UTC()
	at = at.Add(500 * time.Hour)
	up.pushImage("infra/proxy", "1.2", up.token("ci", "repository:infra/proxy:pull,push"), "amd64")
	if rep, err := e.reg.Replicate(context.Background(), r.ID, false, "root", nil); err != nil || rep.Copied+rep.Present != 3 {
		t.Fatalf("%+v %v", rep, err)
	}
	arts, _ := e.db.Artifacts("shop/proxy")
	for _, a := range arts {
		want := first
		if a.Digest == up.amd {
			want = at.UTC()
		}
		if !a.Pushed.Equal(first) || !a.LastPushed().Equal(want) {
			t.Errorf("%v: pushed %s, last %s, want %s", a.Tags, a.Pushed, a.LastPushed(), want)
		}
	}
}
