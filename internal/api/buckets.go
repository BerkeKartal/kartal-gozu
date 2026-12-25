package api

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// The buckets module: S3 buckets that admins look at through a cluster's
// agent (internal/agent/buckets.go), which has the keys. Those that
// databases are backed up to are among them without being added. Nothing
// here writes or deletes a file; what deletes files is a bucket's own
// rules, which admins may add where the agent lets them. A file may hold
// anything, a database's backup all of it, so all of this is for the
// admins of the whole cluster, and what leaves a bucket is in the audit
// log.
func (s *Server) routeBuckets(mux *http.ServeMux) {
	const c = "/api/v1/clusters/{cluster}/buckets"
	in := func(h http.HandlerFunc) http.HandlerFunc { return s.inCluster(auth.Admin, wholeCluster, h) }
	mux.HandleFunc("GET /api/v1/buckets", s.require(auth.Admin, s.bucketList))
	mux.HandleFunc("POST "+c, in(s.addBucket))
	mux.HandleFunc("POST "+c+"/find", in(s.findBuckets))
	mux.HandleFunc("GET "+c+"/{id}", in(s.bucketOne))
	mux.HandleFunc("PUT "+c+"/{id}", in(s.changeBucket))
	mux.HandleFunc("DELETE "+c+"/{id}", in(s.removeBucket))
	mux.HandleFunc("GET "+c+"/{id}/files", in(s.bucketFiles))
	mux.HandleFunc("POST "+c+"/{id}/measure", in(s.bucketMeasure))
	mux.HandleFunc("POST "+c+"/{id}/share", in(s.bucketShare))
	mux.HandleFunc("POST "+c+"/{id}/download", in(s.bucketDownload))
	mux.HandleFunc("GET "+c+"/{id}/rules", in(s.bucketRules))
	mux.HandleFunc("POST "+c+"/{id}/rules", in(s.addBucketRule))
	mux.HandleFunc("DELETE "+c+"/{id}/rules/{key}", in(s.removeBucketRule))
	mux.HandleFunc("GET /api/v1/downloads/{ticket}", s.downloadFile)
}

const (
	// measureEvery is how often a bucket's files are counted, and
	// measureAgain how long after a count that failed, twice as long each
	// time it does: a service that is slow is not helped by more of it.
	measureEvery = 6 * time.Hour
	measureAgain = 20 * time.Minute
	// measureRounds and measureFor bound one count: each round has the
	// agent count for ten seconds, some hundred thousand files, or longer
	// when the service is slow. Where the service keeps count itself, the
	// files are listed as long as that takes ownRounds at most.
	measureRounds = 30
	measureFor    = 10 * time.Minute
	ownRounds     = 6
	bucketWithin  = 40 * time.Second
	measureWithin = 100 * time.Second
)

var (
	errNoBuckets     = errors.New(`the agent of this cluster does not look at buckets: set KARTAL_BUCKETS to "true" in its deployment`)
	errNoBucketFiles = errors.New(`the agent of this cluster reads no files of buckets: set KARTAL_BUCKET_FILES to "true" in its deployment`)
	errNoBucketRules = errors.New(`the agent of this cluster changes no rules of buckets: set KARTAL_BUCKET_RULES to "true" in its deployment`)
	errDerivedBucket = errors.New("this bucket is here because databases are backed up to it: its settings are theirs")
)

// bucketEntry is a bucket to look at: one that an admin added, or one that
// databases are backed up to.
type bucketEntry struct {
	settings.Bucket
	// Backups are the databases that are backed up to it, and Derived says
	// that this is why it is here.
	Backups []string `json:"backups,omitempty"`
	Derived bool     `json:"derived,omitempty"`
}

// bucketEntries are the buckets of a cluster, or of all.
func (s *Server) bucketEntries(cluster string) []bucketEntry {
	var out []bucketEntry
	// A place is one entry, whichever of the Secrets with its keys, one in
	// each namespace, is used to look at it: the first is.
	type place struct {
		cluster string
		target  protocol.BucketTarget
	}
	at := map[place]int{}
	key := func(b settings.Bucket) place {
		t := buckets.Target(b)
		t.PublicEndpoint, t.Namespace, t.Secret = "", "", ""
		return place{b.Cluster, t}
	}
	for _, b := range s.cfg.Buckets.List(cluster) {
		if _, ok := at[key(b)]; !ok {
			at[key(b)] = len(out)
		}
		out = append(out, bucketEntry{Bucket: b})
	}
	if !s.moduleOn(ModuleDatabases) {
		return out
	}
	for _, d := range s.cfg.Databases.List(cluster) {
		p := d.Backup
		if p.Bucket == "" {
			continue
		}
		b := settings.Bucket{Cluster: d.Cluster, Namespace: d.Namespace, Secret: p.Secret, Endpoint: p.Endpoint, Region: p.Region,
			Bucket: p.Bucket, Prefix: p.Prefix, PathStyle: p.PathStyle, By: d.By, At: d.At}
		i, ok := at[key(b)]
		if !ok {
			sum := sha256.Sum256(fmt.Appendf(nil, "%+v", key(b)))
			b.ID = buckets.DerivedPrefix + hex.EncodeToString(sum[:6])
			b.Name = p.Bucket
			if p.Prefix != "" {
				b.Name += "/" + p.Prefix
			}
			i = len(out)
			at[key(b)] = i
			out = append(out, bucketEntry{Bucket: b, Derived: true})
		}
		out[i].Backups = append(out[i].Backups, d.Name)
	}
	return out
}

func (s *Server) theBucket(w http.ResponseWriter, r *http.Request) (bucketEntry, bool) {
	id := r.PathValue("id")
	for _, b := range s.bucketEntries(r.PathValue("cluster")) {
		if b.ID == id || !b.Derived && b.Name == id {
			return b, true
		}
	}
	writeError(w, http.StatusNotFound, buckets.ErrNotFound.Error())
	return bucketEntry{}, false
}

// ---------------------------------------------------------------- counting

// bucketLooks is what the buckets held when they were last counted, by
// their cluster and ID. A restart forgets it, and they are counted again.
type bucketLooks struct {
	mu sync.Mutex
	of map[string]*bucketLook
}

type bucketLook struct {
	// target is the bucket that was counted: one whose settings changed
	// since is counted anew.
	target protocol.BucketTarget
	// running says a count is under way, begun at asked.
	running bool
	asked   time.Time
	usage   *protocol.BucketUsage
	at      time.Time
	// err is why the last count failed, and fails how many have in a row.
	err   string
	fails int
	// soon asks for a count at the next turn.
	soon bool
}

func bucketKey(b settings.Bucket) string { return b.Cluster + "/" + b.ID }

// look is a bucket's look, new when it is another bucket now.
func (l *bucketLooks) look(b settings.Bucket) *bucketLook {
	if l.of == nil {
		l.of = map[string]*bucketLook{}
	}
	k, t := bucketKey(b), buckets.Target(b)
	x := l.of[k]
	if x == nil || x.target != t {
		x = &bucketLook{target: t}
		l.of[k] = x
	}
	return x
}

func (l *bucketLook) due(now time.Time) bool {
	switch {
	case l.running:
		return false
	case l.soon || l.asked.IsZero():
		return true
	case l.err != "":
		return !now.Before(l.asked.Add(min(measureAgain<<min(max(l.fails-1, 0), 5), measureEvery)))
	}
	return !now.Before(l.asked.Add(measureEvery))
}

// before tells whether a bucket's turn is before another's.
func (l *bucketLook) before(o *bucketLook) bool {
	if l.soon != o.soon {
		return l.soon
	}
	return l.asked.Before(o.asked)
}

// scheduleBuckets has the buckets counted when it is time to, in the
// background, one of a cluster's at a time.
func (s *Server) scheduleBuckets(now time.Time) {
	if s.cfg.Buckets == nil || !s.moduleOn(ModuleBuckets) {
		return
	}
	known := map[string]bool{}
	for _, ci := range s.st.Clusters() {
		var next *bucketEntry
		busy := false
		s.bucketLooks.mu.Lock()
		for _, b := range s.bucketEntries(ci.Name) {
			known[bucketKey(b.Bucket)] = true
			l := s.bucketLooks.look(b.Bucket)
			busy = busy || l.running
			// What was asked for first, then what waited the longest.
			if l.due(now) && (next == nil || l.before(s.bucketLooks.look(next.Bucket))) {
				next = &b
			}
		}
		ready := next != nil && !busy && capable(ci, protocol.CapabilityBuckets) && s.status(ci) == statusOnline
		var l *bucketLook
		if ready {
			l = s.bucketLooks.look(next.Bucket)
			l.running, l.soon, l.asked = true, false, now
		}
		s.bucketLooks.mu.Unlock()
		if ready {
			go func() {
				if err := guard.Do(s.log, "counting a bucket's files", func() { s.measureBucket(next.Bucket, l) }); err != nil {
					s.bucketLooks.mu.Lock()
					defer s.bucketLooks.mu.Unlock()
					l.running, l.err, l.fails = false, err.Error(), l.fails+1
				}
			}()
		}
	}
	s.bucketLooks.mu.Lock()
	defer s.bucketLooks.mu.Unlock()
	for k, l := range s.bucketLooks.of {
		if !known[k] && !l.running {
			delete(s.bucketLooks.of, k)
		}
	}
}

// measureBucket counts what a bucket holds: by listing its files, or, when
// that would take long and the service keeps count itself, as it says.
func (s *Server) measureBucket(b settings.Bucket, l *bucketLook) {
	var sum protocol.BucketUsage
	var own *protocol.BucketUsage
	start := time.Now()
	err := func() error {
		for round := int64(1); round <= measureRounds; round++ {
			res, err := s.askBucket(context.Background(), b, protocol.BucketRequest{Op: protocol.BucketMeasure, Next: sum.Next})
			if err != nil {
				return err
			}
			var u protocol.BucketUsage
			if err := json.Unmarshal([]byte(res.Output), &u); err != nil {
				return fmt.Errorf("the agent's answer cannot be read: %w", err)
			}
			if u.Own != nil {
				own = u.Own
			}
			sum.Add(u)
			if sum.Next == "" || !s.moduleOn(ModuleBuckets) || time.Since(start) > measureFor {
				break
			}
			if own != nil && sum.Files*ownRounds < own.Files*round {
				break
			}
		}
		return nil
	}()
	if own != nil && (err != nil || sum.Next != "") {
		sum, err = *own, nil
	}
	s.bucketLooks.mu.Lock()
	defer s.bucketLooks.mu.Unlock()
	l.running, l.err = false, ""
	if err != nil {
		l.err = err.Error()
		l.fails++
		// What was counted until then is of use when it is more than what is
		// known: it holds as much at least.
		if sum.Files == 0 || l.usage != nil && l.usage.Files >= sum.Files {
			return
		}
	} else {
		l.fails = 0
	}
	sum.Trim(protocol.MaxUsageDirs)
	if sum.Dirs == nil {
		sum.Dirs = []protocol.BucketDir{}
	}
	if sum.Largest == nil {
		sum.Largest = []protocol.BucketFile{}
	}
	l.usage, l.at = &sum, s.now().UTC()
}

func (s *Server) bucketMeasure(w http.ResponseWriter, r *http.Request) {
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBuckets, errNoBuckets) {
		return
	}
	s.bucketLooks.mu.Lock()
	s.bucketLooks.look(b.Bucket).soon = true
	s.bucketLooks.mu.Unlock()
	s.scheduleBuckets(s.now())
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "counting the files of " + b.Name})
}

// ---------------------------------------------------------------- views

type bucketView struct {
	bucketEntry
	Address string `json:"address"`
	// Files and Bytes are what it held at Counted; More says that there is
	// more than was counted, and By whose own count it is, when the files
	// were not listed. Problem is why the last count failed.
	Files    *int64     `json:"files,omitempty"`
	Bytes    *int64     `json:"bytes,omitempty"`
	More     bool       `json:"more,omitempty"`
	By       string     `json:"by,omitempty"`
	Counted  *time.Time `json:"counted,omitempty"`
	Counting bool       `json:"counting,omitempty"`
	Problem  string     `json:"problem,omitempty"`
	// Usage is all of the last count.
	Usage *protocol.BucketUsage `json:"usage,omitempty"`
}

func (s *Server) bucketView(b bucketEntry, whole bool) bucketView {
	v := bucketView{bucketEntry: b, Address: buckets.Address(b.Bucket)}
	s.bucketLooks.mu.Lock()
	defer s.bucketLooks.mu.Unlock()
	l := s.bucketLooks.look(b.Bucket)
	v.Counting, v.Problem = l.running, l.err
	if u := l.usage; u != nil {
		at := l.at
		v.Files, v.Bytes, v.More, v.By, v.Counted = &u.Files, &u.Bytes, u.Next != "", u.By, &at
		if whole {
			c := *u
			c.Next = ""
			v.Usage = &c
		}
	}
	return v
}

type bucketCluster struct {
	Name   string `json:"name"`
	Online bool   `json:"online"`
	// Capable says the agent looks at buckets, Files that it reads their
	// files, and Rules that it changes their rules.
	Capable bool `json:"capable"`
	Files   bool `json:"files"`
	Rules   bool `json:"rules"`
}

type bucketsView struct {
	Clusters []bucketCluster `json:"clusters"`
	Buckets  []bucketView    `json:"buckets"`
	// Found are the S3 services that run in the clusters.
	Found []foundStore `json:"found"`
	Where string       `json:"where"`
}

func (s *Server) bucketList(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	v := bucketsView{Clusters: []bucketCluster{}, Buckets: []bucketView{}, Found: []foundStore{}, Where: s.cfg.Buckets.Where()}
	for _, ci := range s.st.Clusters() {
		if u.RoleIn(ci.Name, "") < auth.Admin {
			continue
		}
		v.Clusters = append(v.Clusters, bucketCluster{Name: ci.Name, Online: s.status(ci) == statusOnline, Capable: capable(ci, protocol.CapabilityBuckets),
			Files: capable(ci, protocol.CapabilityBucketFiles), Rules: capable(ci, protocol.CapabilityBucketRules)})
		looked := s.bucketEntries(ci.Name)
		for _, b := range looked {
			v.Buckets = append(v.Buckets, s.bucketView(b, false))
		}
		v.Found = append(v.Found, foundStores(ci, looked)...)
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) bucketOne(w http.ResponseWriter, r *http.Request) {
	if b, ok := s.theBucket(w, r); ok {
		writeJSON(w, http.StatusOK, s.bucketView(b, true))
	}
}

// ---------------------------------------------------------------- changes

const bucketFields = `{"name", "namespace", "secret", "endpoint", "publicEndpoint", "region", "bucket", "prefix", "pathStyle"}`

func bucketError(w http.ResponseWriter, err error) bool {
	var invalid *settings.InvalidError
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, buckets.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "the buckets could not be saved: "+err.Error())
	}
	return true
}

func bucketDetail(b settings.Bucket) string {
	out := buckets.Address(b) + ", Secret " + b.Namespace + "/" + b.Secret
	if b.PublicEndpoint != "" {
		out += ", links at " + b.PublicEndpoint
	}
	return out
}

func (s *Server) addBucket(w http.ResponseWriter, r *http.Request) {
	var b settings.Bucket
	if !readJSON(w, r, &b, bucketFields) {
		return
	}
	b.Cluster = r.PathValue("cluster")
	if _, ok := s.st.Cluster(b.Cluster); !ok {
		writeError(w, http.StatusNotFound, store.ErrUnknownCluster.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := s.cfg.Buckets.Add(ctx, b, userOf(r).Name)
	if !errors.As(err, new(*settings.InvalidError)) {
		s.noteSecurity(r, "add-bucket", saved.Name, bucketDetail(saved), err)
	}
	if !bucketError(w, err) {
		s.scheduleBuckets(s.now())
		writeJSON(w, http.StatusCreated, s.bucketView(bucketEntry{Bucket: saved}, false))
	}
}

// ownBucket is the bucket of a request that changes its settings.
func (s *Server) ownBucket(w http.ResponseWriter, r *http.Request) (bucketEntry, bool) {
	b, ok := s.theBucket(w, r)
	if ok && b.Derived {
		writeError(w, http.StatusConflict, errDerivedBucket.Error())
		return b, false
	}
	return b, ok
}

func (s *Server) changeBucket(w http.ResponseWriter, r *http.Request) {
	var b settings.Bucket
	if !readJSON(w, r, &b, bucketFields) {
		return
	}
	was, ok := s.ownBucket(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := s.cfg.Buckets.Change(ctx, was.Cluster, was.ID, b, userOf(r).Name)
	if err == nil || !errors.As(err, new(*settings.InvalidError)) && !errors.Is(err, buckets.ErrNotFound) {
		s.noteSecurity(r, "change-bucket", saved.Name, bucketDetail(saved), err)
	}
	if !bucketError(w, err) {
		s.scheduleBuckets(s.now())
		writeJSON(w, http.StatusOK, s.bucketView(bucketEntry{Bucket: saved, Backups: was.Backups}, false))
	}
}

func (s *Server) removeBucket(w http.ResponseWriter, r *http.Request) {
	was, ok := s.ownBucket(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	gone, err := s.cfg.Buckets.Remove(ctx, was.Cluster, was.ID)
	if !errors.Is(err, buckets.ErrNotFound) {
		s.noteSecurity(r, "remove-bucket", cmp.Or(gone.Name, was.Name), buckets.Address(was.Bucket), err)
	}
	if !bucketError(w, err) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------------------------------------------------------------- files

func (s *Server) askBucket(ctx context.Context, b settings.Bucket, req protocol.BucketRequest) (protocol.Result, error) {
	req.BucketTarget = buckets.Target(b)
	within := bucketWithin
	if req.Op == protocol.BucketMeasure {
		within = measureWithin
	}
	return s.askWithin(ctx, b.Cluster, protocol.Command{Type: protocol.CommandBucket, Bucket: &req}, within)
}

func (s *Server) bucketFiles(w http.ResponseWriter, r *http.Request) {
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBuckets, errNoBuckets) {
		return
	}
	req := protocol.BucketRequest{Op: protocol.BucketList, Dir: r.URL.Query().Get("dir"), Next: r.URL.Query().Get("next")}
	if req.Dir != "" && !strings.HasSuffix(req.Dir, "/") {
		req.Dir += "/"
	}
	res, err := s.askBucket(r.Context(), b.Bucket, req)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, r, res.Output)
}

// bucketShare makes a link to a file that works for a while, for anyone
// who has it. The link is told to the one who asked, and kept nowhere.
func (s *Server) bucketShare(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		Seconds int    `json:"seconds"`
	}
	if !readJSON(w, r, &body, `{"name": "...", "seconds": 3600}`) {
		return
	}
	if err := protocol.CheckFileName(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Seconds < protocol.MinShare || body.Seconds > protocol.MaxShare {
		writeError(w, http.StatusBadRequest, "a link works for a minute to seven days")
		return
	}
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBucketFiles, errNoBucketFiles) {
		return
	}
	res, err := s.askBucket(r.Context(), b.Bucket, protocol.BucketRequest{Op: protocol.BucketShare, Name: body.Name, Seconds: body.Seconds})
	s.noteSecurity(r, "share-file", b.Name, fmt.Sprintf("%s, for %s", body.Name, inShort(time.Duration(body.Seconds)*time.Second)), err)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeRawJSON(w, r, res.Output)
}

// ---------------------------------------------------------------- rules

type bucketRulesView struct {
	protocol.BucketRules
	// Harms says, by a rule's key, which databases' backups it deletes
	// before their time.
	Harms map[string][]string `json:"harms,omitempty"`
}

// backupsHarmed are the databases, with how many days their backups are
// kept, whose backups a rule for a bucket deletes sooner than that.
func (s *Server) backupsHarmed(b settings.Bucket, rule protocol.BucketRule) []string {
	if rule.Days <= 0 || s.cfg.Databases == nil {
		return nil
	}
	var out []string
	for _, d := range s.cfg.Databases.List("") {
		p := d.Backup
		if p.Bucket != b.Bucket || p.KeepDays <= rule.Days || !protocol.SameEndpoint(p.Endpoint, b.Endpoint) && !protocol.SameEndpoint(p.Endpoint, b.PublicEndpoint) {
			continue
		}
		dir := dbtarget.BucketDir(d)
		if strings.HasPrefix(dir, rule.Prefix) || strings.HasPrefix(rule.Prefix, dir) {
			out = append(out, fmt.Sprintf("%s (%d)", d.Name, p.KeepDays))
		}
	}
	return out
}

func (s *Server) writeRules(w http.ResponseWriter, b settings.Bucket, output string) {
	var v bucketRulesView
	if err := json.Unmarshal([]byte(output), &v.BucketRules); err != nil {
		writeError(w, http.StatusBadGateway, "the agent's answer cannot be read: "+err.Error())
		return
	}
	for _, rule := range v.Rules {
		if names := s.backupsHarmed(b, rule); rule.Enabled && len(names) > 0 {
			if v.Harms == nil {
				v.Harms = map[string][]string{}
			}
			v.Harms[rule.Key] = names
		}
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) bucketRules(w http.ResponseWriter, r *http.Request) {
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBuckets, errNoBuckets) {
		return
	}
	res, err := s.askBucket(r.Context(), b.Bucket, protocol.BucketRequest{Op: protocol.BucketRulesOp})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.writeRules(w, b.Bucket, res.Output)
}

func (s *Server) addBucketRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		protocol.BucketRule
		Version string `json:"version"`
	}
	if !readJSON(w, r, &body, `{"prefix": "...", "days": 30, "oldDays": 0, "version": "..."}`) {
		return
	}
	rule := protocol.BucketRule{Prefix: body.Prefix, Days: body.Days, OldDays: body.OldDays, Everything: body.Everything}
	if err := rule.CheckNew(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBucketRules, errNoBucketRules) {
		return
	}
	if names := s.backupsHarmed(b.Bucket, rule); len(names) > 0 {
		writeError(w, http.StatusConflict, "the rule would delete backups before their time, of these databases (with the days their backups are kept): "+strings.Join(names, ", "))
		return
	}
	res, err := s.askBucket(r.Context(), b.Bucket, protocol.BucketRequest{Op: protocol.BucketAddRule, Rule: &rule, Version: body.Version})
	s.noteSecurity(r, "add-bucket-rule", b.Name, ruleDetail(rule), err)
	if ruleError(w, err) {
		return
	}
	s.writeRules(w, b.Bucket, res.Output)
}

// ruleError answers for a change of the rules that failed; one of rules
// that others changed meanwhile is told apart, for them to be shown again.
func ruleError(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case strings.HasSuffix(err.Error(), protocol.RulesChanged):
		writeError(w, http.StatusPreconditionFailed, err.Error())
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
	return true
}

// ruleDetail says what a rule does, for the audit log.
func ruleDetail(r protocol.BucketRule) string {
	out := "files of " + r.Prefix
	if r.Prefix == "" {
		out = "all files"
	}
	if r.Days > 0 {
		out += fmt.Sprintf(" deleted after %d days", r.Days)
	}
	if r.OldDays > 0 {
		out += fmt.Sprintf(", old versions after %d", r.OldDays)
	}
	return strings.Join(append([]string{out}, r.Also...), ", ")
}

func (s *Server) removeBucketRule(w http.ResponseWriter, r *http.Request) {
	b, ok := s.theBucket(w, r)
	if !ok || !s.can(w, b.Cluster, protocol.CapabilityBucketRules, errNoBucketRules) {
		return
	}
	key := r.PathValue("key")
	res, err := s.askBucket(r.Context(), b.Bucket, protocol.BucketRequest{Op: protocol.BucketRemoveRule, Key: key, Version: r.URL.Query().Get("version")})
	detail := ""
	if v := (protocol.BucketRules{}); json.Unmarshal([]byte(res.Output), &v) == nil && v.Gone != nil {
		detail = ruleDetail(*v.Gone)
	}
	s.noteSecurity(r, "remove-bucket-rule", b.Name, detail, err)
	if ruleError(w, err) {
		return
	}
	s.writeRules(w, b.Bucket, res.Output)
}
