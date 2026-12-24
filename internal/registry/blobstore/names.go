package blobstore

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// maxNamePages bounds the pages of names that are asked for: AWS gives up to
// 10,000 a page, and all at once where there are fewer.
const maxNamePages = 10

// BucketNames are the buckets of a service that the keys of cfg see. Its
// Bucket and Prefix are not used.
func BucketNames(ctx context.Context, cfg S3Config) (*protocol.BucketNames, error) {
	// The service itself is asked, at the root of its address: a bucket's
	// name has no part in it.
	cfg.Bucket, cfg.Prefix, cfg.PathStyle = "names", "", true
	b, err := NewBucket(cfg)
	if err != nil {
		return nil, err
	}
	b.s.cfg.Bucket = ""
	out := &protocol.BucketNames{Names: []string{}}
	next := ""
	for range maxNamePages {
		q := url.Values{}
		if next != "" {
			q.Set("continuation-token", next)
		}
		resp, err := b.get(ctx, "", q, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("listing the buckets: %w", s3Error(resp))
		}
		var page struct {
			XMLName xml.Name `xml:"ListAllMyBucketsResult"`
			Buckets []struct {
				Name string `xml:"Name"`
			} `xml:"Buckets>Bucket"`
			ContinuationToken string `xml:"ContinuationToken"`
		}
		err = xml.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return nil, errors.New("listing the buckets: what answers does not say which there are, as an S3 service does")
		}
		for _, x := range page.Buckets {
			if protocol.CheckBucketName(x.Name) {
				out.Names = append(out.Names, x.Name)
			} else {
				out.Others++
			}
		}
		if page.ContinuationToken == "" || page.ContinuationToken == next {
			break
		}
		next = page.ContinuationToken
	}
	slices.Sort(out.Names)
	out.Names = slices.Compact(out.Names)
	return out, nil
}
