// Package s3test is a fake S3 for tests and the demo: as much of it as the
// registry's S3 store, the backups and the bucket pages use, path-style:
// objects, ranges, listing in pages and by directory, multipart uploads,
// links signed in the URL, and a bucket's rules. It checks a body against
// the SHA-256 it was signed with, as S3 does, and a request's signature
// with Verify, when set.
package s3test

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Fake is a fake S3 with one bucket.
type Fake struct {
	*httptest.Server
	Bucket, Access, Secret string
	// Verify checks a request's signature, when set.
	Verify func(r *http.Request) bool

	mu      sync.Mutex
	Objects map[string]Object
	Uploads map[string]map[int][]byte
	sums    map[string]string
	nextID  int
	// Page is how many objects a listing gives at once; Fail how many of
	// the next requests fail with 500; Clock what time objects are written
	// at.
	Page  int
	Fail  int
	Clock func() time.Time
	// Lifecycle is the bucket's rules as they were put, empty for none;
	// Transition the setting that goes with them in a header; Versioning
	// the state of the bucket's.
	Lifecycle, Transition, Versioning string
	// NoContent says that there are no rules with 204, as Garage does,
	// and not with an error.
	NoContent bool
	// Hidden are keys that the access key may not read.
	Hidden map[string]bool
	// Unsorted says that a page of a listing is not in the order of names,
	// as some stores that speak as S3 does give it.
	Unsorted bool
	// Others are the names of the service's other buckets, which are only
	// named: nothing can be asked of them. NamesPage is how many names it
	// gives at once.
	Others    []string
	NamesPage int
	// MinIO has it say what its buckets hold where a MinIO does; Slow is
	// how long a listing takes it. Both are set before it is asked.
	MinIO bool
	Slow  func(q url.Values) time.Duration
	asked []string
}

// Object is an object of the bucket.
type Object struct {
	Data []byte
	Mod  time.Time
	// Sum is the SHA-256 the object was stored with, as metadata.
	Sum string
	// Class is its storage class, when not the usual one.
	Class string
	// Size is said in listings instead of the data's, for files that are
	// only made up.
	Size int64
}

func (o Object) size() int64 { return max(o.Size, int64(len(o.Data))) }

// ReadAt gives the object's data, and zeros up to the size it is said to have.
func (o Object) ReadAt(p []byte, off int64) (int, error) {
	n := min(int64(len(p)), o.size()-off)
	if n <= 0 {
		return 0, io.EOF
	}
	clear(p[:n])
	if off < int64(len(o.Data)) {
		copy(p[:n], o.Data[off:])
	}
	if n < int64(len(p)) {
		return int(n), io.EOF
	}
	return int(n), nil
}

func (o Object) etag() string {
	sum := md5.Sum(o.Data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// New starts a fake S3, closed when the test ends.
func New(t interface{ Cleanup(func()) }) *Fake {
	f := Start()
	t.Cleanup(f.Close)
	return f
}

// Start starts one that goes on until it is closed.
func Start() *Fake {
	f := &Fake{Bucket: "kartal", Access: "AKFAKE", Secret: "secret/fake+key", Objects: map[string]Object{}, Uploads: map[string]map[int][]byte{},
		Page: 1000, Clock: time.Now}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	return f
}

// Requests are the requests it was sent, as "METHOD path?query".
func (f *Fake) Requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.asked...)
}

// Keys are the objects' keys, sorted.
func (f *Fake) Keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.Objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Do runs fn with the fake locked, to look at or change its state.
func (f *Fake) Do(fn func(f *Fake)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *Fake) error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, msg)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	if q := r.URL.Query(); f.Slow != nil && q.Get("list-type") == "2" {
		select {
		case <-time.After(f.Slow(q)):
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, r.Method+" "+r.URL.EscapedPath()+"?"+r.URL.RawQuery)
	if f.Fail > 0 {
		f.Fail--
		f.error(w, http.StatusInternalServerError, "InternalError", "try again")
		return
	}
	if f.MinIO && r.URL.Path == "/minio/health/live" {
		return
	}
	q := r.URL.Query()
	signed := strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="+f.Access+"/")
	if link := q.Has("X-Amz-Signature"); link {
		at, _ := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
		secs, _ := strconv.Atoi(q.Get("X-Amz-Expires"))
		if f.Clock().After(at.Add(time.Duration(secs) * time.Second)) {
			f.error(w, http.StatusForbidden, "AccessDenied", "Request has expired")
			return
		}
		signed = strings.HasPrefix(q.Get("X-Amz-Credential"), f.Access+"/") && r.Method == http.MethodGet
	}
	if !signed || (f.Verify != nil && !f.Verify(r)) {
		f.error(w, http.StatusForbidden, "SignatureDoesNotMatch", "the signature does not match")
		return
	}
	if r.ContentLength < 0 {
		f.error(w, http.StatusLengthRequired, "MissingContentLength", "You must provide the Content-Length HTTP header.")
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if bucket == "" && key == "" && r.Method == http.MethodGet {
		f.names(w, q)
		return
	}
	if f.MinIO && r.URL.Path == "/minio/admin/v3/accountinfo" {
		f.account(w)
		return
	}
	if bucket != f.Bucket {
		f.error(w, http.StatusNotFound, "NoSuchBucket", "the bucket does not exist")
		return
	}
	body, _ := io.ReadAll(r.Body)
	if sha := r.Header.Get("X-Amz-Content-Sha256"); sha != "UNSIGNED-PAYLOAD" && sha != sha256Hex(body) && !q.Has("X-Amz-Signature") {
		f.error(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch", "the body is not what was signed")
		return
	}
	switch {
	case key == "" && r.Method == http.MethodHead:
		w.WriteHeader(http.StatusOK)
	case key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2":
		f.list(w, q)
	case key == "" && q.Has("lifecycle"):
		f.lifecycle(w, r, body)
	case key == "" && r.Method == http.MethodGet && q.Has("versioning"):
		status := ""
		if f.Versioning != "" {
			status = "<Status>" + f.Versioning + "</Status>"
		}
		fmt.Fprint(w, "<VersioningConfiguration>"+status+"</VersioningConfiguration>")
	case key != "" && f.Hidden[key]:
		f.error(w, http.StatusForbidden, "AccessDenied", "Access Denied")
	case r.Method == http.MethodPost && q.Has("uploads"):
		f.nextID++
		id := "up+" + strconv.Itoa(f.nextID) + "/x="
		f.Uploads[id] = map[int][]byte{}
		if f.sums == nil {
			f.sums = map[string]string{}
		}
		f.sums[id] = r.Header.Get("X-Amz-Meta-Sha256")
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", id)
	case r.Method == http.MethodPut && q.Has("uploadId"):
		parts, ok := f.Uploads[q.Get("uploadId")]
		if !ok {
			f.error(w, http.StatusNotFound, "NoSuchUpload", "no such upload")
			return
		}
		n, _ := strconv.Atoi(q.Get("partNumber"))
		parts[n] = body
		sum := md5.Sum(body)
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	case r.Method == http.MethodPost && q.Has("uploadId"):
		parts, ok := f.Uploads[q.Get("uploadId")]
		if !ok {
			f.error(w, http.StatusNotFound, "NoSuchUpload", "no such upload")
			return
		}
		var done struct {
			Parts []struct {
				Number int    `xml:"PartNumber"`
				ETag   string `xml:"ETag"`
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(body, &done); err != nil || len(done.Parts) == 0 {
			f.error(w, http.StatusBadRequest, "MalformedXML", "the list of parts cannot be read")
			return
		}
		var all []byte
		for i, p := range done.Parts {
			sum := md5.Sum(parts[p.Number])
			if p.Number != i+1 || p.ETag != `"`+hex.EncodeToString(sum[:])+`"` {
				f.error(w, http.StatusBadRequest, "InvalidPart", "a part is not the one uploaded")
				return
			}
			all = append(all, parts[p.Number]...)
		}
		delete(f.Uploads, q.Get("uploadId"))
		f.Objects[key] = Object{Data: all, Mod: f.Clock(), Sum: f.sums[q.Get("uploadId")]}
		fmt.Fprint(w, "<CompleteMultipartUploadResult><Key>"+key+"</Key></CompleteMultipartUploadResult>")
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		delete(f.Uploads, q.Get("uploadId"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		f.Objects[key] = Object{Data: body, Mod: f.Clock(), Sum: r.Header.Get("X-Amz-Meta-Sha256")}
	case r.Method == http.MethodHead || r.Method == http.MethodGet:
		o, ok := f.Objects[key]
		if !ok {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			f.error(w, http.StatusNotFound, "NoSuchKey", "the key does not exist")
			return
		}
		w.Header().Set("Last-Modified", o.Mod.UTC().Format(http.TimeFormat))
		w.Header().Set("ETag", o.etag())
		if o.Sum != "" {
			w.Header().Set("X-Amz-Meta-Sha256", o.Sum)
		}
		if o.Class != "" {
			w.Header().Set("X-Amz-Storage-Class", o.Class)
		}
		if d := q.Get("response-content-disposition"); d != "" {
			w.Header().Set("Content-Disposition", d)
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", strconv.FormatInt(o.size(), 10))
			return
		}
		http.ServeContent(w, r, "", o.Mod, io.NewSectionReader(o, 0, o.size()))
	case r.Method == http.MethodDelete:
		delete(f.Objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		f.error(w, http.StatusNotImplemented, "NotImplemented", r.Method)
	}
}

func (f *Fake) list(w http.ResponseWriter, q url.Values) {
	prefix, delimiter, after := q.Get("prefix"), q.Get("delimiter"), ""
	if token := q.Get("continuation-token"); token != "" {
		b, _ := base64.StdEncoding.DecodeString(token)
		after = string(b)
	}
	page := f.Page
	if n, err := strconv.Atoi(q.Get("max-keys")); err == nil {
		page = min(page, n)
	}
	// Files, and with a delimiter the directories they are in, in the
	// order of their names.
	var names []string
	dirs := map[string]bool{}
	for k := range f.Objects {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if delimiter != "" {
			if i := strings.Index(k[len(prefix):], delimiter); i >= 0 {
				k = k[:len(prefix)+i+len(delimiter)]
				if dirs[k] {
					continue
				}
				dirs[k] = true
			}
		}
		if k > after {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	truncated := len(names) > page
	if truncated {
		names = names[:page]
	}
	// XML cannot hold all that a name may.
	said := func(name string) string {
		if q.Get("encoding-type") == "url" {
			return url.QueryEscape(name)
		}
		var b strings.Builder
		xml.EscapeText(&b, []byte(name))
		return b.String()
	}
	var b strings.Builder
	b.WriteString("<ListBucketResult><IsTruncated>" + strconv.FormatBool(truncated) + "</IsTruncated>")
	if q.Get("encoding-type") == "url" {
		b.WriteString("<EncodingType>url</EncodingType>")
	}
	if truncated {
		// Tokens with + / = in them, as S3's are.
		b.WriteString("<NextContinuationToken>" + base64.StdEncoding.EncodeToString([]byte(names[len(names)-1])) + "</NextContinuationToken>")
	}
	if f.Unsorted {
		slices.Reverse(names)
	}
	for _, k := range names {
		if dirs[k] {
			fmt.Fprintf(&b, "<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>", said(k))
			continue
		}
		o := f.Objects[k]
		class := o.Class
		if class == "" {
			class = "STANDARD"
		}
		fmt.Fprintf(&b, "<Contents><Key>%s</Key><Size>%d</Size><LastModified>%s</LastModified><ETag>%s</ETag><StorageClass>%s</StorageClass></Contents>",
			said(k), o.size(), o.Mod.UTC().Format("2006-01-02T15:04:05.000Z"), strings.ReplaceAll(o.etag(), `"`, "&quot;"), class)
	}
	b.WriteString("</ListBucketResult>")
	w.Write([]byte(b.String()))
}

func (f *Fake) lifecycle(w http.ResponseWriter, r *http.Request, body []byte) {
	switch r.Method {
	case http.MethodGet:
		if f.Lifecycle == "" && f.NoContent {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if f.Lifecycle == "" {
			f.error(w, http.StatusNotFound, "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist")
			return
		}
		if f.Transition != "" {
			w.Header().Set("X-Amz-Transition-Default-Minimum-Object-Size", f.Transition)
		}
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+f.Lifecycle)
	case http.MethodPut:
		sum := md5.Sum(body)
		if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(sum[:]) {
			f.error(w, http.StatusBadRequest, "InvalidRequest", "Missing required header for this request: Content-MD5")
			return
		}
		var doc struct {
			XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ LifecycleConfiguration"`
			Rules   []struct {
				Status string `xml:"Status"`
			} `xml:"Rule"`
		}
		if err := xml.Unmarshal(body, &doc); err != nil || len(doc.Rules) == 0 {
			f.error(w, http.StatusBadRequest, "MalformedXML", "The XML you provided was not well-formed")
			return
		}
		f.Lifecycle, f.Transition = string(body), r.Header.Get("X-Amz-Transition-Default-Minimum-Object-Size")
	case http.MethodDelete:
		f.Lifecycle, f.Transition = "", ""
		w.WriteHeader(http.StatusNoContent)
	}
}

// account is what a MinIO tells of the buckets that the keys see, as it
// counted them: a file at the top is there beside the directories.
func (f *Fake) account(w http.ResponseWriter) {
	var size int64
	tops := map[string]int64{}
	for k, o := range f.Objects {
		top, _, _ := strings.Cut(k, "/")
		size, tops[top] = size+o.size(), tops[top]+o.size()
	}
	json.NewEncoder(w).Encode(map[string]any{"AccountName": f.Access, "Buckets": []map[string]any{
		{"name": "another", "size": 7, "objects": 1, "prefixUsage": map[string]int64{"x": 7}},
		{"name": f.Bucket, "size": size, "objects": len(f.Objects), "prefixUsage": tops, "details": map[string]bool{"versioning": false}},
	}})
}

// names is the list of the service's buckets.
func (f *Fake) names(w http.ResponseWriter, q url.Values) {
	all := append([]string{f.Bucket}, f.Others...)
	slices.Sort(all)
	from, _ := strconv.Atoi(q.Get("continuation-token"))
	to := len(all)
	if f.NamesPage > 0 {
		to = min(to, from+f.NamesPage)
	}
	fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>o</ID><DisplayName>o</DisplayName></Owner><Buckets>`)
	for _, name := range all[from:to] {
		fmt.Fprintf(w, "<Bucket><Name>%s</Name><CreationDate>2026-01-02T03:04:05.000Z</CreationDate></Bucket>", name)
	}
	fmt.Fprint(w, "</Buckets>")
	if to < len(all) {
		fmt.Fprintf(w, "<ContinuationToken>%d</ContinuationToken>", to)
	}
	fmt.Fprint(w, "</ListAllMyBucketsResult>")
}
