package blobstore

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Objects are a bucket's objects by name, below the prefix it was made
// with, for what is not a registry's blob: the databases' backups.
type Objects struct{ s *S3 }

// NewObjects makes one; Staging is not needed.
func NewObjects(cfg S3Config) (*Objects, error) {
	s, err := newS3(cfg)
	if err != nil {
		return nil, err
	}
	return &Objects{s: s}, nil
}

// sumHeader keeps an object's SHA-256 with it, as a multipart upload has
// no checksum of the whole of its own.
const sumHeader = "X-Amz-Meta-Sha256"

// Object is an object of the bucket.
type Object struct {
	Name     string
	Size     int64
	Modified time.Time
}

func (o *Objects) key(name string) (string, error) {
	if name == "" || !prefixRE.MatchString(name) || strings.Contains(name, "..") || strings.Contains(name, "//") || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%q is not a name for an object", name)
	}
	return o.s.cfg.Prefix + name, nil
}

// PutFile stores a file, whose SHA-256 is sha in hex, under a name.
func (o *Objects) PutFile(name, path string, size int64, sha string) error {
	key, err := o.key(name)
	if err != nil {
		return err
	}
	return o.s.uploadWith(key, path, size, sha, http.Header{sumHeader: {sha}})
}

// Open reads an object from its start; sha is the SHA-256 it was stored
// with, empty when something else stored it.
func (o *Objects) Open(name string) (r io.ReadCloser, size int64, sha string, err error) {
	key, err := o.key(name)
	if err != nil {
		return nil, 0, "", err
	}
	resp, err := o.s.do(http.MethodHead, key, nil, nil, 0, emptySHA256, nil)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, 0, "", ErrNotFound
	default:
		return nil, 0, "", fmt.Errorf("S3 HEAD %s: %w", key, s3Error(resp))
	}
	return &s3Reader{s: o.s, key: key, size: resp.ContentLength}, resp.ContentLength, resp.Header.Get(sumHeader), nil
}

// Remove deletes an object; one that is not there is no error.
func (o *Objects) Remove(name string) error {
	key, err := o.key(name)
	if err != nil {
		return err
	}
	return o.s.deleteObject(key)
}

// List is every object whose name starts with prefix, which may be empty,
// in the order of their names.
func (o *Objects) List(prefix string) ([]Object, error) {
	var out []Object
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {o.s.cfg.Prefix + prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := o.s.do(http.MethodGet, "", q, nil, 0, emptySHA256, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("S3 listing %s: %w", o.s.cfg.Prefix+prefix, s3Error(resp))
		}
		var page struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key          string    `xml:"Key"`
				Size         int64     `xml:"Size"`
				LastModified time.Time `xml:"LastModified"`
			} `xml:"Contents"`
		}
		err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("S3 listing %s: %w", o.s.cfg.Prefix+prefix, err)
		}
		for _, c := range page.Contents {
			name, ok := strings.CutPrefix(c.Key, o.s.cfg.Prefix)
			if !ok {
				return nil, errors.New("S3 listed objects that were not asked for")
			}
			out = append(out, Object{Name: name, Size: c.Size, Modified: c.LastModified})
		}
		if !page.IsTruncated {
			return out, nil
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == token {
			return nil, fmt.Errorf("S3 listing %s: %w", o.s.cfg.Prefix+prefix, errNoNextPage)
		}
		token = page.NextContinuationToken
	}
}
