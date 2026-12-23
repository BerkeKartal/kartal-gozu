// Package buckets keeps the S3 buckets that admins look at, with the
// settings: where each is, and which Secret of its cluster has the keys.
// It holds no key: only the name of the Secret that does.
package buckets

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// ErrNotFound is a bucket that is not (any more) among a cluster's.
var ErrNotFound = errors.New("no such bucket")

// Manager keeps the buckets in the settings.
type Manager struct {
	keeper *settings.Keeper
	edit   sync.Mutex
	// Now can be replaced in tests.
	Now func() time.Time
}

func New(keeper *settings.Keeper) *Manager { return &Manager{keeper: keeper, Now: time.Now} }

// Where names the store the buckets are kept in; empty is memory.
func (m *Manager) Where() string { return m.keeper.Where() }

// List is the buckets of a cluster, or of all when cluster is empty.
func (m *Manager) List(cluster string) []settings.Bucket {
	var out []settings.Bucket
	for _, b := range m.keeper.Get().Buckets {
		if cluster == "" || b.Cluster == cluster {
			out = append(out, b)
		}
	}
	return out
}

// Target is where the agent finds a bucket.
func Target(b settings.Bucket) protocol.BucketTarget {
	return protocol.BucketTarget{Namespace: b.Namespace, PublicEndpoint: b.PublicEndpoint, BucketPlace: protocol.BucketPlace{
		Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket, Prefix: b.Prefix, PathStyle: b.PathStyle, Secret: b.Secret}}
}

// Address is where a bucket is, in words.
func Address(b settings.Bucket) string {
	out := strings.TrimRight(b.Endpoint, "/") + "/" + b.Bucket
	if b.Prefix != "" {
		out += "/" + b.Prefix
	}
	return out
}

// Normalize trims what was typed and tells what is wrong, if anything.
func Normalize(b *settings.Bucket) error {
	for _, f := range []*string{&b.Name, &b.Namespace, &b.Secret, &b.Endpoint, &b.PublicEndpoint, &b.Region, &b.Bucket, &b.Prefix} {
		*f = strings.TrimSpace(*f)
	}
	b.Endpoint, b.PublicEndpoint = strings.TrimRight(b.Endpoint, "/"), strings.TrimRight(b.PublicEndpoint, "/")
	b.Prefix = strings.Trim(b.Prefix, "/")
	if b.PublicEndpoint == b.Endpoint {
		b.PublicEndpoint = ""
	}
	if err := protocol.CheckDatabaseName(b.Name); err != nil {
		return err
	}
	// The addresses of the backups' buckets, which nobody added here, look
	// like this.
	if strings.HasPrefix(b.Name, DerivedPrefix) {
		return fmt.Errorf("a name does not begin with %q: that is for the backups' buckets", DerivedPrefix)
	}
	return Target(*b).Check()
}

// DerivedPrefix starts the IDs of the buckets that are looked at because
// databases are backed up to them.
const DerivedPrefix = "backups-"

func invalid(err error) error { return &settings.InvalidError{Err: err} }

// Add saves a new bucket of a cluster, made by user.
func (m *Manager) Add(ctx context.Context, b settings.Bucket, user string) (settings.Bucket, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	b.ID, b.By, b.At = settings.NewCheckID(), user, m.Now().UTC()
	if err := Normalize(&b); err != nil {
		return b, invalid(err)
	}
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		if len(s.Buckets) >= settings.MaxBuckets {
			return invalid(fmt.Errorf("at most %d buckets may be added", settings.MaxBuckets))
		}
		if taken(s.Buckets, b) {
			return invalid(fmt.Errorf("a bucket of this cluster is named %s already", b.Name))
		}
		s.Buckets = append(s.Buckets, b)
		return nil
	})
	return b, err
}

func taken(all []settings.Bucket, b settings.Bucket) bool {
	return slices.ContainsFunc(all, func(x settings.Bucket) bool { return x.Cluster == b.Cluster && x.Name == b.Name && x.ID != b.ID })
}

// Change saves a bucket's new settings.
func (m *Manager) Change(ctx context.Context, cluster, id string, b settings.Bucket, user string) (settings.Bucket, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	b.ID, b.Cluster, b.By, b.At = id, cluster, user, m.Now().UTC()
	if err := Normalize(&b); err != nil {
		return b, invalid(err)
	}
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.Buckets, func(x settings.Bucket) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		if taken(s.Buckets, b) {
			return invalid(fmt.Errorf("a bucket of this cluster is named %s already", b.Name))
		}
		s.Buckets[i] = b
		return nil
	})
	return b, err
}

// Remove deletes a bucket of a cluster from the settings; the bucket
// itself is left as it is.
func (m *Manager) Remove(ctx context.Context, cluster, id string) (settings.Bucket, error) {
	m.edit.Lock()
	defer m.edit.Unlock()
	var gone settings.Bucket
	_, err := m.keeper.Update(ctx, func(s *settings.Settings) error {
		i := slices.IndexFunc(s.Buckets, func(x settings.Bucket) bool { return x.ID == id && x.Cluster == cluster })
		if i < 0 {
			return ErrNotFound
		}
		gone = s.Buckets[i]
		s.Buckets = slices.Delete(s.Buckets, i, i+1)
		return nil
	})
	return gone, err
}
