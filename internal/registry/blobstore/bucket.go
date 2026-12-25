package blobstore

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// Bucket is a bucket as people look at it: its directories, what they
// hold, a part of a file, a link to one, and the rules by which it deletes
// old files (lifecycle.go). It has no way to write or delete a file. Names
// are below the prefix it was made with, and may be anything S3 takes.
type Bucket struct{ s *S3 }

// NewBucket makes one; Staging is not needed. Its requests are not sent on
// to where an answer says: what the keys sign goes to the endpoint alone.
func NewBucket(cfg S3Config) (*Bucket, error) {
	s, err := newS3(cfg)
	if err != nil {
		return nil, err
	}
	client := *s.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.client = &client
	return &Bucket{s: s}, nil
}

// ErrChanged is a file that is no longer the one that was asked for.
var ErrChanged = errors.New("the file was changed meanwhile")

func (b *Bucket) get(ctx context.Context, name string, q url.Values, h http.Header) (*http.Response, error) {
	key := ""
	if name != "" {
		key = b.s.cfg.Prefix + name
	}
	return b.s.doIn(ctx, http.MethodGet, key, q, nil, 0, emptySHA256, h)
}

type listPage struct {
	dirs  []string
	files []protocol.BucketFile
	next  string
}

// page asks for a page of the names that start with dir: with flat, all of
// them, otherwise dir's own files and directories.
func (b *Bucket) page(ctx context.Context, dir, next string, flat bool, limit int) (*listPage, error) {
	// Names are asked for encoded: XML cannot hold all that they may.
	q := url.Values{"list-type": {"2"}, "prefix": {b.s.cfg.Prefix + dir}, "max-keys": {strconv.Itoa(limit)}, "encoding-type": {"url"}}
	if !flat {
		q.Set("delimiter", "/")
	}
	if next != "" {
		q.Set("continuation-token", next)
	}
	resp, err := b.get(ctx, "", q, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("listing the bucket: %w", s3Error(resp))
	}
	defer resp.Body.Close()
	var page struct {
		EncodingType          string `xml:"EncodingType"`
		IsTruncated           bool   `xml:"IsTruncated"`
		NextContinuationToken string `xml:"NextContinuationToken"`
		Contents              []struct {
			Key          string    `xml:"Key"`
			Size         int64     `xml:"Size"`
			LastModified time.Time `xml:"LastModified"`
			ETag         string    `xml:"ETag"`
			StorageClass string    `xml:"StorageClass"`
		} `xml:"Contents"`
		CommonPrefixes []struct {
			Prefix string `xml:"Prefix"`
		} `xml:"CommonPrefixes"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&page); err != nil {
		return nil, fmt.Errorf("listing the bucket: %w", err)
	}
	below := func(key string) (string, error) {
		if page.EncodingType == "url" {
			plain, err := url.QueryUnescape(key)
			if err != nil {
				return "", errors.New("listing the bucket: a name cannot be read")
			}
			key = plain
		}
		name, ok := strings.CutPrefix(key, b.s.cfg.Prefix)
		if !ok || !strings.HasPrefix(name, dir) {
			return "", errors.New("the bucket listed files that were not asked for")
		}
		return name, nil
	}
	out := &listPage{}
	for _, c := range page.Contents {
		name, err := below(c.Key)
		if err != nil {
			return nil, err
		}
		if name == dir && !flat || name == "" {
			// What stands for the directory itself.
			continue
		}
		out.files = append(out.files, protocol.BucketFile{Name: name, Bytes: c.Size, Modified: c.LastModified.UTC(), ETag: c.ETag, Class: class(c.StorageClass)})
	}
	for _, p := range page.CommonPrefixes {
		name, err := below(p.Prefix)
		if err != nil {
			return nil, err
		}
		out.dirs = append(out.dirs, name)
	}
	if page.IsTruncated {
		if out.next = page.NextContinuationToken; out.next == "" || out.next == next {
			return nil, errNoNextPage
		}
	}
	return out, nil
}

func class(s string) string {
	if s == "STANDARD" {
		return ""
	}
	return s
}

// smallPage is how much of a directory is asked for when a whole page takes
// the service too long.
const smallPage = 50

// List is a page of a directory: empty, or ending in "/".
func (b *Bucket) List(ctx context.Context, dir, next string) (*protocol.BucketListing, error) {
	first, cancel := ctx, func() {}
	if end, ok := ctx.Deadline(); ok {
		first, cancel = context.WithDeadline(ctx, time.Now().Add(time.Until(end)/2))
	}
	p, err := b.page(first, dir, next, false, protocol.MaxBucketPage)
	cancel()
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		// Some read every file's record from a slow disk for it.
		p, err = b.page(ctx, dir, next, false, smallPage)
	}
	if err != nil {
		return nil, err
	}
	return &protocol.BucketListing{Dirs: append([]string{}, p.dirs...), Files: append([]protocol.BucketFile{}, p.files...), Next: p.next}, nil
}

// maxMeasuredDirs bounds what one Measure keeps in memory.
const maxMeasuredDirs = 50_000

// Measure counts what the bucket holds, from where next says until enough,
// when it says where to go on. What it counted before a page that could not
// be had is worth as much: that page is where to go on then.
func (b *Bucket) Measure(ctx context.Context, next string, enough time.Time) (*protocol.BucketUsage, error) {
	u := &protocol.BucketUsage{Dirs: []protocol.BucketDir{}, Largest: []protocol.BucketFile{}}
	at := map[string]int{}
	for {
		p, err := b.page(ctx, "", next, true, 1000)
		if err != nil && u.Files == 0 {
			return nil, err
		}
		if err != nil {
			u.Next = next
			u.Trim(protocol.MaxCountedDirs)
			return u, nil
		}
		for _, f := range p.files {
			u.Files++
			u.Bytes += f.Bytes
			dir := ""
			if i := strings.IndexByte(f.Name, '/'); i >= 0 {
				dir = f.Name[:i+1]
			}
			i, ok := at[dir]
			if !ok {
				i = len(u.Dirs)
				at[dir] = i
				u.Dirs = append(u.Dirs, protocol.BucketDir{Name: dir})
			}
			u.Dirs[i].Files++
			u.Dirs[i].Bytes += f.Bytes
			if u.Newest == nil || f.Modified.After(u.Newest.Modified) {
				u.Newest = &f
			}
		}
		u.Largest = append(u.Largest, p.files...)
		next = p.next
		if next == "" || !time.Now().Before(enough) || len(u.Dirs) > maxMeasuredDirs {
			u.Next = next
			u.Trim(protocol.MaxCountedDirs)
			return u, nil
		}
		// The directories stay as they were met, for at.
		largest := protocol.BucketUsage{Largest: u.Largest}
		largest.Trim(0)
		u.Largest = largest.Largest
	}
}

// Stat is a file as it is now.
func (b *Bucket) Stat(ctx context.Context, name string) (*protocol.BucketFile, error) {
	resp, err := b.s.doIn(ctx, http.MethodHead, b.s.cfg.Prefix+name, nil, nil, 0, emptySHA256, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("the bucket has no such file (any more)")
	case http.StatusForbidden:
		return nil, errors.New("the keys may not read this file")
	default:
		return nil, s3Error(resp)
	}
	if resp.ContentLength < 0 {
		return nil, errors.New("the storage does not say how large the file is")
	}
	mod, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	return &protocol.BucketFile{Name: name, Bytes: resp.ContentLength, Modified: mod.UTC(), ETag: resp.Header.Get("ETag"), Class: class(resp.Header.Get("X-Amz-Storage-Class"))}, nil
}

// Read is n bytes of a file from an offset, or fewer at its end, as long
// as it is the one that etag names.
func (b *Bucket) Read(ctx context.Context, name string, off, n int64, etag string) ([]byte, error) {
	h := http.Header{"Range": {fmt.Sprintf("bytes=%d-%d", off, off+n-1)}, "If-Match": {etag}}
	resp, err := b.get(ctx, name, nil, h)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusPartialContent:
	case http.StatusOK:
		if off > 0 || resp.ContentLength > n {
			resp.Body.Close()
			return nil, errors.New("the bucket does not give parts of files")
		}
	case http.StatusPreconditionFailed:
		resp.Body.Close()
		return nil, ErrChanged
	default:
		return nil, s3Error(resp)
	}
	defer resp.Body.Close()
	// Not every service minds If-Match.
	if got := resp.Header.Get("ETag"); got != "" && got != etag {
		return nil, ErrChanged
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, n+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > n {
		return nil, errors.New("the bucket gave more of the file than was asked for")
	}
	return data, nil
}

// Link makes a link to a file that works for so many seconds: at endpoint,
// when the service has another address for people. A browser saves what it
// leads to rather than show it.
func (b *Bucket) Link(name, endpoint string, seconds int) (*protocol.BucketLink, error) {
	base := b.s.base
	if endpoint != "" {
		var err error
		if base, err = url.Parse(strings.TrimRight(endpoint, "/")); err != nil {
			return nil, err
		}
	}
	u := b.s.objectURLAt(base, b.s.cfg.Prefix+name, url.Values{"response-content-disposition": {protocol.Attachment(name)}})
	now := b.s.now()
	return &protocol.BucketLink{URL: presignV4(*u, b.s.cfg.AccessKey, b.s.cfg.SecretKey, b.s.cfg.Region, seconds, now),
		Expires: now.Add(time.Duration(seconds) * time.Second).UTC().Truncate(time.Second)}, nil
}
