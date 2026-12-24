package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/collect"
	"github.com/BerkeKartal/kartal-gozu/internal/found"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/query"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// What runs in the clusters is on the pages of the databases and of the
// buckets without being added: the pods, their disks, and the backups that
// others than Kartal Gözü take, as far as metrics tell of them.

// The metrics by which any script tells of the backups it takes: when the
// last good one ended (Unix seconds; 0 when there was none), and how large
// it is. Their label "database" is namespace/name of the database's
// workload or Service, and "place", when there is one, where the copy is.
const (
	metricBackupAt    = "kartal_backup_last_success_timestamp_seconds"
	metricBackupBytes = "kartal_backup_size_bytes"
)

// outerBackup is a backup that somebody else takes of a database.
type outerBackup struct {
	Place string `json:"place,omitempty"`
	// At is when the last good one ended; without it there was none.
	At    *time.Time `json:"at,omitempty"`
	Bytes int64      `json:"bytes,omitempty"`
	Late  bool       `json:"late,omitempty"`

	// pod is the one that tells of it.
	pod string
}

func (b outerBackup) unix() int64 {
	if b.At == nil {
		return 0
	}
	return b.At.Unix()
}

type foundDatabase struct {
	Cluster string `json:"cluster"`
	found.Workload
	// Added are the names of the databases here that are this server's.
	Added []string `json:"added,omitempty"`
	// Backups are those that others take, by place.
	Backups []outerBackup `json:"backups,omitempty"`
}

type foundStore struct {
	Cluster string `json:"cluster"`
	found.Workload
	// Buckets counts its buckets that are looked at.
	Buckets int `json:"buckets"`
}

func foundDatabases(ci store.ClusterInfo, added []settings.Database, outer map[string][]outerBackup) []foundDatabase {
	var out []foundDatabase
	for _, w := range found.Databases(ci.Snapshot) {
		f := foundDatabase{Cluster: ci.Name, Workload: w}
		for _, d := range added {
			if d.Namespace == w.Namespace && w.ServedBy(d.Service) {
				f.Added = append(f.Added, d.Name)
			}
		}
		for key, b := range outer {
			if ns, name, ok := strings.Cut(key, "/"); ok && ns == w.Namespace && (name == w.Name || w.ServedBy(name)) {
				f.Backups = append(f.Backups, b...)
			}
		}
		slices.SortFunc(f.Backups, func(a, b outerBackup) int {
			return cmp.Or(cmp.Compare(a.Place, b.Place), cmp.Compare(a.unix(), b.unix()))
		})
		out = append(out, f)
	}
	return out
}

// outerBackups asks the metric store for the backups that others take of a
// cluster's databases, by the metrics' label "database".
func (s *Server) outerBackups(ctx context.Context) map[string]map[string][]outerBackup {
	if s.cfg.Collect == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	now := s.now()
	// What was told last counts for a day: metrics may be read once an hour,
	// and who tells of the backups may be away for a while. The time of the
	// backup itself says when it is too old.
	ask := func(metric string, f func(cluster, database, place, pod string, v float64)) {
		res, err := query.NewEngine(s.cfg.Collect.DB()).Range(ctx, "last_over_time("+metric+"[1d])", now.UnixMilli(), now.UnixMilli(), 1, nil)
		if err != nil {
			s.log.Warn("the backups that others take could not be looked up", "metric", metric, "err", err)
			return
		}
		for _, x := range res.Series {
			if n := len(x.Values.V); n > 0 && x.Values.OK[n-1] {
				if v := x.Values.V[n-1]; !math.IsNaN(v) && !math.IsInf(v, 0) {
					f(x.Labels[collect.LabelCluster], x.Labels["database"], x.Labels["place"], x.Labels[collect.LabelPod], v)
				}
			}
		}
	}
	type key struct{ cluster, database, place string }
	all := map[key]*outerBackup{}
	ask(metricBackupAt, func(cluster, database, place, pod string, v float64) {
		k := key{cluster, database, place}
		at := time.Unix(int64(max(0, min(v, 1<<40))), 0).UTC()
		if at.After(now.Add(time.Hour)) {
			// No backup ended in the future: it is not in seconds, or a clock
			// is wrong.
			return
		}
		// The one that tells of them may have been replaced since, and what
		// both said be there still.
		if b := all[k]; b != nil && (v <= 0 || b.At != nil && !at.After(*b.At)) {
			return
		}
		b := &outerBackup{Place: place, pod: pod, Late: v <= 0 || now.Sub(at) > backupLate}
		if v > 0 {
			b.At = &at
		}
		all[k] = b
	})
	if len(all) == 0 {
		return nil
	}
	ask(metricBackupBytes, func(cluster, database, place, pod string, v float64) {
		if b := all[key{cluster, database, place}]; b != nil && b.At != nil && b.pod == pod && v > 0 {
			b.Bytes = int64(min(v, 1<<62))
		}
	})
	out := map[string]map[string][]outerBackup{}
	for k, b := range all {
		if out[k.cluster] == nil {
			out[k.cluster] = map[string][]outerBackup{}
		}
		out[k.cluster][k.database] = append(out[k.cluster][k.database], *b)
	}
	return out
}

// atStore tells whether an address is of an S3 service that was found.
func atStore(w found.Workload, endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && w.At(u.Host)
}

func foundStores(ci store.ClusterInfo, looked []bucketEntry) []foundStore {
	var out []foundStore
	for _, w := range found.Stores(ci.Snapshot) {
		f := foundStore{Cluster: ci.Name, Workload: w}
		seen := map[string]bool{}
		for _, b := range looked {
			if atStore(w, b.Endpoint) {
				seen[b.Bucket.Bucket] = true
			}
		}
		f.Buckets = len(seen)
		out = append(out, f)
	}
	return out
}

// ---------------------------------------------------------------- the buckets of a service

// serviceBucket is a bucket that a service has: Added is the name it is
// looked at by already, and Name one that it could be added with.
type serviceBucket struct {
	Bucket string `json:"bucket"`
	Name   string `json:"name,omitempty"`
	Added  string `json:"added,omitempty"`
}

type serviceBuckets struct {
	Buckets []serviceBucket `json:"buckets"`
	// Others counts those that cannot be looked at, for their names.
	Others int `json:"others,omitempty"`
}

var errOldBucketAgent = errors.New("the agent of this cluster is of an older version, which cannot ask a service for its buckets: update it, or add the buckets one by one")

const serviceFields = `{"namespace", "secret", "endpoint", "region"}`

// findBuckets asks an S3 service which buckets it has, with the keys of a
// Secret that says it may be used so.
func (s *Server) findBuckets(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Namespace string `json:"namespace"`
		Secret    string `json:"secret"`
		Endpoint  string `json:"endpoint"`
		Region    string `json:"region"`
	}
	if !readJSON(w, r, &in, serviceFields) {
		return
	}
	cluster := r.PathValue("cluster")
	req := protocol.BucketRequest{Op: protocol.BucketNamesOp}
	req.Namespace, req.Secret, req.Region = strings.TrimSpace(in.Namespace), strings.TrimSpace(in.Secret), strings.TrimSpace(in.Region)
	req.Endpoint = strings.TrimRight(strings.TrimSpace(in.Endpoint), "/")
	if err := req.Check(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.can(w, cluster, protocol.CapabilityBuckets, errNoBuckets) {
		return
	}
	res, err := s.askWithin(r.Context(), cluster, protocol.Command{Type: protocol.CommandBucket, Bucket: &req}, bucketWithin)
	if err != nil {
		if strings.Contains(err.Error(), "is not a bucket's name") {
			// It takes the question for one of a bucket.
			err = errOldBucketAgent
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	var names protocol.BucketNames
	if err := json.Unmarshal([]byte(res.Output), &names); err != nil {
		writeError(w, http.StatusBadGateway, "the agent's answer cannot be read: "+err.Error())
		return
	}
	// A Service has more than one name, and may have been added by another.
	same := func(endpoint string) bool { return protocol.SameEndpoint(endpoint, req.Endpoint) }
	if ci, ok := s.st.Cluster(cluster); ok {
		for _, w := range found.Stores(ci.Snapshot) {
			if atStore(w, req.Endpoint) {
				same = func(endpoint string) bool { return atStore(w, endpoint) }
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, serviceBuckets{Others: names.Others, Buckets: nameBuckets(names.Names, req.Namespace, same, s.cfg.Buckets.List(cluster))})
}

// nameBuckets says which of a service's buckets are looked at, and gives
// the others names that none has yet.
func nameBuckets(names []string, namespace string, same func(endpoint string) bool, have []settings.Bucket) []serviceBucket {
	taken := map[string]bool{}
	for _, b := range have {
		taken[b.Name] = true
	}
	out := []serviceBucket{}
	for _, name := range names {
		b := serviceBucket{Bucket: name}
		if i := slices.IndexFunc(have, func(x settings.Bucket) bool {
			return x.Bucket == name && x.Prefix == "" && same(x.Endpoint)
		}); i >= 0 {
			b.Added = have[i].Name
		} else {
			b.Name = freeName(namespace, name, taken)
			taken[b.Name] = true
		}
		out = append(out, b)
	}
	return out
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// freeName is what a bucket could be named here: as it is there, or, when
// another is named so, with its service's namespace before it.
func freeName(ns, bucket string, taken map[string]bool) string {
	const longest = 37
	plain := func(s string) string { return strings.Trim(notInName.ReplaceAllString(strings.ToLower(s), "-"), "-") }
	cut := func(s string, n int) string { return strings.TrimRight(s[:min(len(s), n)], "-") }
	free := func(s string) bool {
		return !taken[s] && !strings.HasPrefix(s, buckets.DerivedPrefix) && protocol.CheckDatabaseName(s) == nil
	}
	base := plain(bucket)
	for _, s := range []string{base, plain(ns + "-" + bucket), cut(base, longest)} {
		if free(s) {
			return s
		}
	}
	if strings.HasPrefix(base, buckets.DerivedPrefix) {
		base = "bucket-" + base
	}
	for n := 2; ; n++ {
		end := "-" + strconv.Itoa(n)
		if s := cut(base, longest-len(end)) + end; free(s) {
			return s
		}
	}
}
