package protocol

import (
	"cmp"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// CapabilityBuckets marks an agent that looks at S3 buckets for the
	// server (CommandBucket): the files' names and sizes, not what is in
	// them. CapabilityBucketFiles marks one that also reads the files, to
	// download and to share them, and CapabilityBucketRules one that
	// changes the rules by which a bucket deletes old files.
	CapabilityBuckets     = "buckets"
	CapabilityBucketFiles = "bucketfiles"
	CapabilityBucketRules = "bucketrules"

	// CommandBucket does the BucketRequest of the command's Bucket and
	// returns a BucketListing, a BucketUsage, a BucketFile, a BucketPart, a
	// BucketLink or a BucketRules.
	CommandBucket = "bucket"
)

const (
	// BucketLabel is the label, with the value "true", that a Secret must
	// carry for the agent to use it as a bucket's keys.
	BucketLabel = "kartal-gozu.io/bucket"
	// BucketEndpoints is the annotation of such a Secret that says which
	// S3 services its keys may be used with: their addresses, separated by
	// spaces or commas. Who keeps the keys says where they go, not who
	// types an address in the UI.
	BucketEndpoints = "kartal-gozu.io/endpoints"
)

// BucketPlace is an S3 bucket, or a directory of one, and the Secret with
// its keys (its key ca.crt, when it has one, is trusted too).
type BucketPlace struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix,omitempty"`
	PathStyle bool   `json:"pathStyle,omitempty"`
	Secret    string `json:"secret"`
}

// BucketTarget is a bucket that admins look at.
type BucketTarget struct {
	// Namespace is where the Secret is.
	Namespace string `json:"namespace"`
	BucketPlace
	// PublicEndpoint is the service's address for people, when Endpoint is
	// one that only the cluster reaches: links to files are made for it.
	PublicEndpoint string `json:"publicEndpoint,omitempty"`
}

var (
	regionName = regexp.MustCompile(`^[a-z0-9-]{0,40}$`)
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	bucketDir  = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)
)

// checkEndpoint tells whether an S3 service's address can be one.
func checkEndpoint(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		len(s) > 300 || strings.ContainsAny(s, "$, \t\r\n") {
		return errors.New("the S3 endpoint must be an address such as https://s3.example.org")
	}
	return nil
}

// CheckBucketDir tells whether a directory of a bucket can be one that
// Kartal Gözü keeps to.
func CheckBucketDir(dir string) error {
	if !bucketDir.MatchString(dir) || strings.Contains(dir, "..") || strings.Contains(dir, "//") || strings.HasPrefix(dir, "/") {
		return fmt.Errorf("%q is not a directory of a bucket: letters, digits, . _ - and /", dir)
	}
	return nil
}

// Check tells what is wrong with a bucket, if anything.
func (b BucketPlace) Check() error {
	if err := b.checkService(); err != nil {
		return err
	}
	if err := CheckBucketDir(b.Prefix); err != nil {
		return err
	}
	if !bucketName.MatchString(b.Bucket) {
		return fmt.Errorf("%q is not a bucket's name: 3 to 63 lower-case letters, digits, dots and dashes", b.Bucket)
	}
	return nil
}

// checkService tells what is wrong with where the bucket's service is, and
// with its keys, if anything.
func (b BucketPlace) checkService() error {
	if err := checkEndpoint(b.Endpoint); err != nil {
		return err
	}
	switch {
	case !regionName.MatchString(b.Region):
		return fmt.Errorf("invalid region %q", b.Region)
	case !objectName.MatchString(b.Secret):
		return fmt.Errorf("invalid Secret name %q", b.Secret)
	}
	return nil
}

// Check tells what is wrong with a target, if anything.
func (t BucketTarget) Check() error {
	if !dnsLabel.MatchString(t.Namespace) {
		return fmt.Errorf("invalid namespace %q", t.Namespace)
	}
	if t.PublicEndpoint != "" {
		if err := checkEndpoint(t.PublicEndpoint); err != nil {
			return fmt.Errorf("the address for people: %w", err)
		}
	}
	return t.BucketPlace.Check()
}

// sameEndpoint is an S3 service's address as it is compared: a scheme and
// a host have no case, and the scheme's own port says nothing.
func sameEndpoint(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, map[string]string{"https": ":443", "http": ":80"}[scheme])
	return scheme + "://" + host + strings.TrimRight(u.Path, "/")
}

// SameEndpoint tells whether two addresses are of one S3 service.
func SameEndpoint(a, b string) bool {
	return sameEndpoint(a) != "" && sameEndpoint(a) == sameEndpoint(b)
}

// EndpointAllowed tells whether an endpoint is among those that a Secret's
// annotation BucketEndpoints lists.
func EndpointAllowed(annotation, endpoint string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(annotation, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }),
		func(x string) bool { return SameEndpoint(x, endpoint) })
}

// BucketKeys finds the access key and the secret key among a Secret's
// keys, by the names they usually have. They are not for a person to name:
// an access key is sent, and is in every link, as it is, so a secret one
// named as such would be told to whoever gets a link.
func BucketKeys(keys []string) (access, secret string, err error) {
	const want = "accessKey and secretKey (or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or MINIO_ROOT_USER and MINIO_ROOT_PASSWORD)"
	names := map[string]*string{}
	for _, k := range []string{"accesskey", "accesskeyid", "awsaccesskeyid", "s3accesskey", "rootuser"} {
		names[k] = &access
	}
	for _, k := range []string{"secretkey", "secretaccesskey", "awssecretaccesskey", "s3secretkey", "rootpassword"} {
		names[k] = &secret
	}
	plain := func(k string) string {
		return strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(k))
	}
	if !slices.ContainsFunc(keys, func(k string) bool { return names[plain(k)] != nil }) {
		// The Secret that a MinIO itself is started with. One that has other
		// keys too has them for its readers.
		names = map[string]*string{"miniorootuser": &access, "miniorootpassword": &secret}
	}
	for _, k := range keys {
		to := names[plain(k)]
		if to == nil {
			continue
		}
		if *to != "" {
			return "", "", fmt.Errorf("has both %s and %s: keep one, so that it is clear which to use", min(*to, k), max(*to, k))
		}
		*to = k
	}
	if access == "" || secret == "" {
		return "", "", errors.New("needs the keys " + want)
	}
	return access, secret, nil
}

// ---------------------------------------------------------------- requests

// The operations of a BucketRequest.
const (
	// BucketNamesOp are the buckets of the service that the keys see: it is
	// asked of a service, so the target has no bucket.
	BucketNamesOp = "names"
	// BucketList is a directory's files and directories, a page at a time.
	BucketList = "list"
	// BucketMeasure counts the files, as far as the time lets it.
	BucketMeasure = "measure"
	// BucketStat is one file; BucketRead a part of it.
	BucketStat = "stat"
	BucketRead = "read"
	// BucketShare makes a link to a file that works for a while.
	BucketShare = "share"
	// BucketRulesOp are the bucket's rules; BucketAddRule adds one that
	// deletes old files, and BucketRemoveRule takes one away.
	BucketRulesOp    = "rules"
	BucketAddRule    = "add-rule"
	BucketRemoveRule = "remove-rule"
)

// Limits of what is asked of a bucket.
const (
	// MaxBucketPage is how many files and directories a page has.
	MaxBucketPage = 500
	// MaxBucketPart is how much of a file one BucketRead gives.
	MaxBucketPart = 2 << 20
	// MinShare and MaxShare bound for how long a link works, in seconds:
	// S3 takes no more than seven days.
	MinShare = 60
	MaxShare = 7 * 24 * 60 * 60
	// MaxRuleDays bounds the age a rule deletes files at.
	MaxRuleDays = 3650
	maxFileName = 1024
)

// RulesChanged is what an agent says when a bucket's rules are not as the
// person saw them.
const RulesChanged = "the bucket's rules were changed meanwhile: look at them again"

// BucketRequest is what to do with a bucket.
type BucketRequest struct {
	BucketTarget
	Op string `json:"op"`
	// Dir is the directory to list, below the target's Prefix: empty, or
	// ending in "/". Next goes on where a page or a measuring ended.
	Dir  string `json:"dir,omitempty"`
	Next string `json:"next,omitempty"`
	// Name is a file, below the target's Prefix. A part of it is Length
	// bytes from Offset, of the file as it was when it had this ETag.
	Name   string `json:"name,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Length int64  `json:"length,omitempty"`
	ETag   string `json:"etag,omitempty"`
	// Seconds is for how long a link works.
	Seconds int `json:"seconds,omitempty"`
	// Rule is the one to add; Key the one to take away. Version is of the
	// rules as the person saw them: changed since, they are left alone.
	Rule    *BucketRule `json:"rule,omitempty"`
	Key     string      `json:"key,omitempty"`
	Version string      `json:"version,omitempty"`
}

// CheckFileName tells whether a file's name below a prefix can be one. S3
// takes any text, so all that is refused is what cannot be a name.
func CheckFileName(name string) error {
	if name == "" || len(name) > maxFileName || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return errors.New("give a file's name, of up to 1024 bytes")
	}
	return nil
}

// Check tells what is wrong with a request, if anything.
func (r BucketRequest) Check() error {
	if r.Op == BucketNamesOp {
		if !dnsLabel.MatchString(r.Namespace) {
			return fmt.Errorf("invalid namespace %q", r.Namespace)
		}
		if r.Bucket != "" || r.Prefix != "" {
			return errors.New("the names are asked of a service, not of a bucket")
		}
		return r.checkService()
	}
	if err := r.BucketTarget.Check(); err != nil {
		return err
	}
	if len(r.Next) > 4096 || len(r.ETag) > 200 || len(r.Version) > 100 || strings.ContainsAny(r.ETag, "\r\n") {
		return errors.New("the request is not one that Kartal Gözü makes")
	}
	switch r.Op {
	case BucketList:
		if r.Dir != "" && (CheckFileName(r.Dir) != nil || !strings.HasSuffix(r.Dir, "/")) {
			return errors.New("a directory ends in /")
		}
	case BucketMeasure, BucketRulesOp:
	case BucketStat:
		return CheckFileName(r.Name)
	case BucketRead:
		if r.Offset < 0 || r.Length < 1 || r.Length > MaxBucketPart || r.ETag == "" {
			return fmt.Errorf("a part of a file is 1 to %d bytes", MaxBucketPart)
		}
		return CheckFileName(r.Name)
	case BucketShare:
		if r.Seconds < MinShare || r.Seconds > MaxShare {
			return errors.New("a link works for a minute to seven days")
		}
		return CheckFileName(r.Name)
	case BucketAddRule:
		if r.Rule == nil {
			return errors.New("say which rule")
		}
		return r.Rule.CheckNew()
	case BucketRemoveRule:
		if r.Key == "" || len(r.Key) > 100 {
			return errors.New("say which rule")
		}
	default:
		return fmt.Errorf("unsupported bucket operation %q", r.Op)
	}
	return nil
}

// ---------------------------------------------------------------- answers

// BucketNames are the buckets of a service that its keys see, by name.
// Others counts those whose names no bucket of today may have, and that
// Kartal Gözü does not look at.
type BucketNames struct {
	Names  []string `json:"names"`
	Others int      `json:"others,omitempty"`
}

// CheckBucketName tells whether a bucket may be named so.
func CheckBucketName(name string) bool { return bucketName.MatchString(name) }

// BucketFile is a file of a bucket; its Name is below the target's Prefix.
type BucketFile struct {
	Name     string    `json:"name"`
	Bytes    int64     `json:"bytes"`
	Modified time.Time `json:"modified"`
	ETag     string    `json:"etag,omitempty"`
	// Class is where the service keeps it, when not where it usually does:
	// a file in an archive has to be asked back before it can be read.
	Class string `json:"class,omitempty"`
}

// BucketListing is a page of a directory; Next asks for the next one.
type BucketListing struct {
	Dirs  []string     `json:"dirs"`
	Files []BucketFile `json:"files"`
	Next  string       `json:"next,omitempty"`
}

// BucketUsage is what a bucket holds, below the target's Prefix: as much
// as was counted, when Next says where to go on.
type BucketUsage struct {
	Files int64 `json:"files"`
	Bytes int64 `json:"bytes"`
	// Dirs are the first directories with what is in each, the largest
	// first; what is in none is under "".
	Dirs []BucketDir `json:"dirs"`
	// MoreDirs says about how many were left out.
	MoreDirs int `json:"moreDirs,omitempty"`
	// Largest are the largest files, and Newest the one written last.
	Largest []BucketFile `json:"largest"`
	Newest  *BucketFile  `json:"newest,omitempty"`
	Next    string       `json:"next,omitempty"`
	// By is the service, such as MinIO, whose own count it is, and not one
	// of the files' listing: some time old, old versions in it, and with no
	// file's name nor how many files a directory has.
	By string `json:"by,omitempty"`
	// Own is the service's own count beside a listing that is not done.
	Own *BucketUsage `json:"own,omitempty"`
}

// BucketDir is what a directory holds, with what is below it.
type BucketDir struct {
	Name  string `json:"name"`
	Files int64  `json:"files"`
	Bytes int64  `json:"bytes"`
}

// Limits of what a BucketUsage names: MaxCountedDirs is what an agent says
// of what it counted in one go, and MaxUsageDirs what is kept of it all.
const (
	MaxCountedDirs  = 2000
	MaxUsageDirs    = 100
	MaxUsageLargest = 20
)

// Add adds what was counted next to what was counted before. Trim is for
// when all of it was.
func (u *BucketUsage) Add(v BucketUsage) {
	u.Files += v.Files
	u.Bytes += v.Bytes
	u.Next, u.By = v.Next, v.By
	at := map[string]int{}
	for i, d := range u.Dirs {
		at[d.Name] = i
	}
	u.MoreDirs += v.MoreDirs
	for _, d := range v.Dirs {
		if i, ok := at[d.Name]; ok {
			u.Dirs[i].Files += d.Files
			u.Dirs[i].Bytes += d.Bytes
		} else {
			u.Dirs = append(u.Dirs, d)
		}
	}
	u.Largest = append(u.Largest, v.Largest...)
	if v.Newest != nil && (u.Newest == nil || v.Newest.Modified.After(u.Newest.Modified)) {
		u.Newest = v.Newest
	}
}

// Trim sorts what a usage names, the largest first, and leaves out the
// directories after so many.
func (u *BucketUsage) Trim(dirs int) {
	slices.SortStableFunc(u.Dirs, func(a, b BucketDir) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), strings.Compare(a.Name, b.Name))
	})
	if n := len(u.Dirs); n > dirs {
		u.Dirs, u.MoreDirs = u.Dirs[:dirs:dirs], u.MoreDirs+n-dirs
	}
	slices.SortStableFunc(u.Largest, func(a, b BucketFile) int { return cmp.Compare(b.Bytes, a.Bytes) })
	if len(u.Largest) > MaxUsageLargest {
		u.Largest = u.Largest[:MaxUsageLargest:MaxUsageLargest]
	}
}

// BucketPart is a part of a file.
type BucketPart struct {
	Data []byte `json:"data"`
}

// BucketLink is a link to a file, which works for anyone until Expires.
type BucketLink struct {
	URL     string    `json:"url"`
	Expires time.Time `json:"expires"`
}

// BucketRules are the rules by which a bucket deletes files, or moves them
// to an archive, by itself.
type BucketRules struct {
	Rules []BucketRule `json:"rules"`
	// Version changes with the rules.
	Version string `json:"version"`
	// Versioned says that the bucket keeps what is deleted or overwritten:
	// a rule must say when that goes too. Nil when it does not say.
	Versioned *bool `json:"versioned,omitempty"`
	// Gone is the rule that was taken away, when one was.
	Gone *BucketRule `json:"gone,omitempty"`
}

// BucketRule is a rule of a bucket. Prefix is of the whole bucket, not
// below the target's.
type BucketRule struct {
	// Key names it for BucketRemoveRule.
	Key     string `json:"key,omitempty"`
	ID      string `json:"id,omitempty"`
	Enabled bool   `json:"enabled"`
	Prefix  string `json:"prefix"`
	// Days is the age files are deleted at, OldDays how long after it was
	// deleted or overwritten an old version of one is.
	Days    int `json:"days,omitempty"`
	OldDays int `json:"oldDays,omitempty"`
	// Only says what else a file must be like, and Also what else the rule
	// does, in words: Kartal Gözü makes no such rules, and shows them.
	Only []string `json:"only,omitempty"`
	Also []string `json:"also,omitempty"`
	// Everything says that an empty Prefix is meant.
	Everything bool `json:"everything,omitempty"`
}

// CheckNew tells whether a rule can be added.
func (r BucketRule) CheckNew() error {
	if r.Prefix == "" && !r.Everything {
		return errors.New("say which directory the rule is for: with none it would delete the whole bucket's files")
	}
	if r.Prefix != "" && CheckFileName(r.Prefix) != nil {
		return errors.New("the directory's name is too long")
	}
	// It goes into XML, which has no way to say these.
	if strings.ContainsFunc(r.Prefix, func(c rune) bool { return c < ' ' || c == 0xFFFE || c == 0xFFFF }) {
		return errors.New("the directory's name has characters that a rule cannot hold")
	}
	if r.Days < 1 || r.Days > MaxRuleDays {
		return fmt.Errorf("files are deleted after 1 to %d days", MaxRuleDays)
	}
	if r.OldDays < 0 || r.OldDays > MaxRuleDays {
		return fmt.Errorf("old versions are deleted after 1 to %d days", MaxRuleDays)
	}
	return nil
}

// Attachment is the Content-Disposition of a file that a browser is to
// save, under the last part of its name.
func Attachment(name string) string {
	base := name[strings.LastIndexByte(name, '/')+1:]
	if v := mime.FormatMediaType("attachment", map[string]string{"filename": base}); base != "" && v != "" {
		return v
	}
	return "attachment"
}
