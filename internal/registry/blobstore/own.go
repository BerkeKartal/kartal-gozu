package blobstore

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// OwnCount is what the service itself says that the bucket holds, where it
// keeps count: S3 has no way to ask, but a MinIO counts what it stores all
// the time, minutes to hours behind, and tells whoever has keys for the
// bucket. A listing makes it read every file's record from its disk. Nil
// when the service says nothing of the bucket, or has not counted it yet.
func (b *Bucket) OwnCount(ctx context.Context) *protocol.BucketUsage {
	// It counts whole buckets, and has its own paths at the root only.
	if b.s.cfg.Prefix != "" || strings.Trim(b.s.base.Path, "/") != "" {
		return nil
	}
	// Whether it is one is asked without the keys.
	if resp := b.ask(ctx, "/minio/health/live", "", false); resp == nil {
		return nil
	} else {
		resp.Body.Close()
	}
	resp := b.ask(ctx, "/minio/admin/v3/accountinfo", "prefix-usage=true", true)
	if resp == nil {
		return nil
	}
	defer resp.Body.Close()
	var info struct {
		Buckets []struct {
			Name    string           `json:"name"`
			Size    int64            `json:"size"`
			Objects int64            `json:"objects"`
			Tops    map[string]int64 `json:"prefixUsage"`
		}
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&info) != nil {
		return nil
	}
	for _, x := range info.Buckets {
		if x.Name != b.s.cfg.Bucket || x.Objects <= 0 || x.Size < 0 {
			continue
		}
		u := &protocol.BucketUsage{Files: x.Objects, Bytes: x.Size, By: "MinIO", Dirs: b.ownDirs(ctx, x.Tops, x.Size), Largest: []protocol.BucketFile{}}
		u.Trim(protocol.MaxCountedDirs)
		return u
	}
	return nil
}

// ask gets a path of the service that is not the bucket's; nil unless it
// answers with 200.
func (b *Bucket) ask(ctx context.Context, path, query string, signed bool) *http.Response {
	u := *b.s.base
	u.Path, u.RawPath, u.RawQuery = path, "", query
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	if signed {
		signV4(req, b.s.cfg.AccessKey, b.s.cfg.SecretKey, b.s.cfg.Region, "s3", emptySHA256, b.s.now())
	}
	resp, err := b.s.client.Do(req)
	if err != nil {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil
	}
	return resp
}

// ownDirs are the first directories among what a MinIO says is at the top
// of a bucket: to it a file there is one as well, so the bucket is asked
// which are. None when it does not say.
func (b *Bucket) ownDirs(ctx context.Context, tops map[string]int64, all int64) []protocol.BucketDir {
	dirs := []protocol.BucketDir{}
	if len(tops) == 0 {
		return dirs
	}
	p, err := b.page(ctx, "", "", false, protocol.MaxBucketPage)
	if err != nil {
		return dirs
	}
	for _, name := range p.dirs {
		if n, ok := tops[strings.TrimSuffix(name, "/")]; ok {
			dirs = append(dirs, protocol.BucketDir{Name: name, Bytes: n})
			all -= n
		}
	}
	if len(dirs) > 0 && len(p.files) > 0 && p.next == "" && all > 0 {
		dirs = append(dirs, protocol.BucketDir{Bytes: all})
	}
	return dirs
}
