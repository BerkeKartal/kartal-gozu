package api

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

const (
	bucketsPath = "/api/v1/clusters/demo/buckets"
	filesBucket = `{"name":"files","namespace":"shop","secret":"files","endpoint":"https://s3.example.org","bucket":"files","pathStyle":true}`
)

var allBuckets = []string{protocol.CapabilityBuckets, protocol.CapabilityBucketFiles, protocol.CapabilityBucketRules}

// bucketAnswers is an agent whose bucket has a file and a rule.
func bucketAnswers(cmd protocol.Command) (any, error) {
	if cmd.Bucket == nil {
		return "{}", nil
	}
	if err := cmd.Bucket.Check(); err != nil {
		return nil, err
	}
	if (cmd.Bucket.Op == protocol.BucketAddRule || cmd.Bucket.Op == protocol.BucketRemoveRule) && cmd.Bucket.Version == "old" {
		return nil, errors.New(protocol.RulesChanged)
	}
	switch cmd.Bucket.Op {
	case protocol.BucketList:
		return protocol.BucketListing{Dirs: []string{cmd.Bucket.Dir + "a/"}, Files: []protocol.BucketFile{}}, nil
	case protocol.BucketMeasure:
		if cmd.Bucket.Next == "" {
			return protocol.BucketUsage{Files: 2, Bytes: 20, Dirs: []protocol.BucketDir{{Name: "a/", Files: 2, Bytes: 20}}, Next: "more"}, nil
		}
		return protocol.BucketUsage{Files: 1, Bytes: 5, Dirs: []protocol.BucketDir{{Name: "a/", Files: 1, Bytes: 5}}}, nil
	case protocol.BucketStat:
		return protocol.BucketFile{Bytes: 3, ETag: `"e"`}, nil
	case protocol.BucketRead:
		return protocol.BucketPart{Data: []byte("abc")[cmd.Bucket.Offset : cmd.Bucket.Offset+cmd.Bucket.Length]}, nil
	case protocol.BucketShare:
		return protocol.BucketLink{URL: "https://s3.example.org/files/x?X-Amz-Signature=5160"}, nil
	}
	return protocol.BucketRules{Version: "v", Rules: []protocol.BucketRule{{Key: "k1", Enabled: true, Prefix: "databases/", Days: 5}, {Key: "k2", Prefix: "", Days: 5}},
		Gone: &protocol.BucketRule{Prefix: "tmp/", Days: 9}}, nil
}

func newBucketServer(t *testing.T, on bool) *dbEnv {
	e := newDatabaseServer(t, true, append(slices.Clone(allBuckets), allDB...)...)
	e.answer(bucketAnswers)
	if on {
		e.call("PUT", "/api/v1/modules/buckets", adminTok, `{"on":true}`, 200, nil)
	}
	return e
}

func TestBucketRoutes(t *testing.T) {
	e := newBucketServer(t, false)
	routes := []struct {
		method, path, body string
		want               int
	}{
		{"POST", bucketsPath, filesBucket, 201}, {"GET", bucketsPath + "/files", "", 200}, {"PUT", bucketsPath + "/files", filesBucket, 200},
		{"GET", bucketsPath + "/files/files?dir=a", "", 200}, {"POST", bucketsPath + "/files/measure", "", 202},
		{"POST", bucketsPath + "/files/share", `{"name":"x","seconds":600}`, 200}, {"POST", bucketsPath + "/files/download", `{"name":"x"}`, 200},
		{"GET", bucketsPath + "/files/rules", "", 200}, {"POST", bucketsPath + "/files/rules", `{"prefix":"tmp/","days":3,"version":"v"}`, 200},
		{"DELETE", bucketsPath + "/files/rules/k1?version=v", "", 200}, {"DELETE", bucketsPath + "/files", "", 204},
	}
	for _, r := range append(slices.Clone(routes), struct {
		method, path, body string
		want               int
	}{"GET", "/api/v1/buckets", "", 0}) {
		if rec := do(e.s, r.method, r.path, adminTok, r.body); rec.Code != 404 || !strings.Contains(rec.Body.String(), "switched off") {
			t.Errorf("%s %s with the module off: %d %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
	e.call("PUT", "/api/v1/modules/buckets", adminTok, `{"on":true}`, 200, nil)
	for _, tok := range []string{viewerTok, operatorTok, teamAdmTok, otherTok, "wrong", ""} {
		for _, r := range routes {
			if rec := do(e.s, r.method, r.path, tok, r.body); rec.Code != 403 && rec.Code != 401 {
				t.Errorf("%s %s as %s: %d", r.method, r.path, tok, rec.Code)
			}
		}
	}
	for _, r := range routes {
		if rec := do(e.s, r.method, r.path, adminTok, r.body); rec.Code != r.want {
			t.Errorf("%s %s: %d, want %d: %s", r.method, r.path, rec.Code, r.want, rec.Body)
		}
	}
	var v bucketsView
	e.call("POST", bucketsPath, adminTok, filesBucket, 201, nil)
	e.call("GET", "/api/v1/buckets", otherTok, "", 200, &v)
	if len(v.Clusters) != 1 || len(v.Buckets) != 0 {
		t.Errorf("another cluster's admin sees %+v", v)
	}
	e.call("GET", "/api/v1/buckets", teamAdmTok, "", 200, &v)
	if len(v.Clusters) != 0 || len(v.Buckets) != 0 {
		t.Errorf("a namespace's admin sees %+v", v)
	}
	for body, why := range map[string]string{`{"name":"x","seconds":5}`: "a minute to seven days", `{"name":"x","seconds":700000}`: "a minute to seven days", `{"seconds":600}`: "file's name"} {
		if text := e.call("POST", bucketsPath+"/files/share", adminTok, body, 400, nil); !strings.Contains(text, why) {
			t.Errorf("%s: %s", body, text)
		}
	}

	// An agent does only what it is set up for.
	e.st.PutSnapshot("demo", &protocol.Snapshot{Capabilities: []string{protocol.CapabilityBuckets}}, time.Now())
	for path, want := range map[string]string{"/files/share": "KARTAL_BUCKET_FILES", "/files/download": "KARTAL_BUCKET_FILES", "/files/rules": "KARTAL_BUCKET_RULES"} {
		body := `{"name":"x","seconds":600,"prefix":"tmp/","days":3}`
		if text := e.call("POST", bucketsPath+path, adminTok, body, 409, nil); !strings.Contains(text, want) {
			t.Errorf("%s: %s", path, text)
		}
	}
	e.st.PutSnapshot("demo", &protocol.Snapshot{}, time.Now())
	if text := e.call("GET", bucketsPath+"/files/files", adminTok, "", 409, nil); !strings.Contains(text, "KARTAL_BUCKETS") {
		t.Error(text)
	}
}

// The buckets of the databases' backups are here without being added, as
// long as the databases are; databases of three namespaces here, each with its own
// Secret for the bucket.
func TestBackupBuckets(t *testing.T) {
	e := newBucketServer(t, true)
	inBackups := func(name, prefix string, days string) string {
		b := strings.NewReplacer(`"name":"shop"`, `"name":"`+name+`"`, `"namespace":"shop"`, `"namespace":"`+name+`"`, `"bucket":"backups"`, `"bucket":"backups","prefix":"`+prefix+`"`, `"keepDays":14`, `"keepDays":`+days)
		return b.Replace(shopDB)
	}
	e.call("POST", dbsPath, adminTok, inBackups("shop", "databases", "14"), 201, nil)
	e.call("POST", dbsPath, adminTok, inBackups("billing", "databases", "3"), 201, nil)
	e.call("POST", dbsPath, adminTok, inBackups("other", "elsewhere", "30"), 201, nil)
	list := func() []bucketView {
		var v bucketsView
		e.call("GET", "/api/v1/buckets", adminTok, "", 200, &v)
		return v.Buckets
	}
	l := list()
	if len(l) != 2 || !l[0].Derived || l[0].Name != "backups/databases" || !slices.Equal(l[0].Backups, []string{"shop", "billing"}) || l[1].Name != "backups/elsewhere" {
		t.Fatalf("%+v", l)
	}
	id := l[0].ID
	e.call("GET", bucketsPath+"/"+id, adminTok, "", 200, nil)
	for _, m := range []string{"PUT", "DELETE"} {
		if text := e.call(m, bucketsPath+"/"+id, adminTok, filesBucket, 409, nil); !strings.Contains(text, "backed up to it") {
			t.Error(text)
		}
	}
	// A name has a slash in it, which no bucket's own has: only IDs reach it.
	e.call("GET", bucketsPath+"/backups%2Fdatabases", adminTok, "", 404, nil)

	// Added by hand, it is there once, and still says what it is for.
	e.call("POST", bucketsPath, adminTok, `{"name":"mine","namespace":"shop","secret":"bucket","endpoint":"https://s3.example.org","publicEndpoint":"https://files.example.org","bucket":"backups","prefix":"databases","pathStyle":true}`, 201, nil)
	if l = list(); len(l) != 2 || l[0].Name != "mine" || l[0].Derived || !slices.Equal(l[0].Backups, []string{"shop", "billing"}) {
		t.Errorf("%+v", l)
	}

	// No rule deletes a backup before its time, whoever else's prefix it
	// is under; one there already is pointed out.
	rule := func(body string, want int) string {
		return e.call("POST", bucketsPath+"/mine/rules", adminTok, body, want, nil)
	}
	e.ops()
	for body, names := range map[string]string{
		`{"prefix":"databases/","days":13}`:              "shop (14)",
		`{"prefix":"data","days":2}`:                     "shop (14), billing (3)",
		`{"prefix":"databases/demo/shop/","days":1}`:     "shop (14)",
		`{"prefix":"databases/demo/shop/2026","days":1}`: "shop (14)",
		`{"everything":true,"days":29}`:                  "other (30)",
	} {
		if text := rule(body, 409); !strings.Contains(text, "delete backups before their time") || !strings.Contains(text, ": "+names+`"`) {
			t.Errorf("%s: %s", body, text)
		}
	}
	e.mu.Lock()
	for _, c := range e.asked {
		if c.Bucket != nil && c.Bucket.Op == protocol.BucketAddRule {
			t.Errorf("the agent was asked for %+v", c.Bucket.Rule)
		}
	}
	e.mu.Unlock()
	rule(`{"prefix":"databases/","days":14}`, 200)
	rule(`{"prefix":"databases/demo/shopping/","days":1}`, 200)
	rule(`{"prefix":"","days":300}`, 400)
	rule(`{"prefix":"x/","days":0}`, 400)
	// Rules that others changed since are left alone, and shown anew.
	rule(`{"prefix":"x/","days":3,"version":"old"}`, 412)
	e.call("DELETE", bucketsPath+"/mine/rules/k1?version=old", adminTok, "", 412, nil)
	var v bucketRulesView
	e.call("GET", bucketsPath+"/mine/rules", adminTok, "", 200, &v)
	if len(v.Harms) != 1 || !slices.Equal(v.Harms["k1"], []string{"shop (14)"}) {
		t.Errorf("harms: %+v", v.Harms)
	}

	// Without the databases' module, only what was added is shown; the
	// backups are kept from harm all the same.
	e.call("PUT", "/api/v1/modules/databases", adminTok, `{"on":false}`, 200, nil)
	if l = list(); len(l) != 1 || l[0].Name != "mine" || len(l[0].Backups) != 0 {
		t.Errorf("%+v", l)
	}
	rule(`{"prefix":"databases/","days":13}`, 409)
}

func TestBucketCounting(t *testing.T) {
	e := newBucketServer(t, true)
	e.call("POST", bucketsPath, adminTok, filesBucket, 201, nil)
	counted := func() bucketView {
		t.Helper()
		for range 300 {
			var v bucketView
			e.call("GET", bucketsPath+"/files", adminTok, "", 200, &v)
			if !v.Counting && (v.Counted != nil || v.Problem != "") {
				return v
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("it was not counted")
		return bucketView{}
	}
	v := counted()
	if *v.Files != 3 || *v.Bytes != 25 || v.More || v.Usage == nil || len(v.Usage.Dirs) != 1 || v.Usage.Dirs[0].Bytes != 25 || v.Usage.Largest == nil {
		t.Fatalf("%+v %+v", v, v.Usage)
	}
	rounds := func() (n int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, c := range e.asked {
			if c.Bucket != nil && c.Bucket.Op == protocol.BucketMeasure {
				n++
			}
		}
		e.asked = nil
		return n
	}
	if n := rounds(); n != 2 {
		t.Errorf("counted in %d rounds", n)
	}
	// Again after hours, or when asked.
	now := time.Now()
	e.s.scheduleBuckets(now.Add(5 * time.Hour))
	time.Sleep(20 * time.Millisecond)
	if n := rounds(); n != 0 {
		t.Errorf("counted again after 5 hours, in %d rounds", n)
	}
	e.answer(func(protocol.Command) (any, error) { return nil, errors.New("403 AccessDenied: no") })
	e.s.scheduleBuckets(now.Add(7 * time.Hour))
	time.Sleep(20 * time.Millisecond)
	// What was counted before stays, with why it could not be again.
	if v = counted(); v.Problem != "403 AccessDenied: no" || v.Files == nil || *v.Files != 3 {
		t.Errorf("%+v", v)
	}
	e.answer(bucketAnswers)
	e.call("POST", bucketsPath+"/files/measure", adminTok, "", 202, nil)
	time.Sleep(20 * time.Millisecond)
	if v = counted(); v.Problem != "" {
		t.Errorf("%+v", v)
	}
	// Another bucket under the name is counted anew.
	e.call("PUT", bucketsPath+"/files", adminTok, strings.Replace(filesBucket, `"bucket":"files"`, `"bucket":"others"`, 1), 200, &v)
	if v.Counted != nil && !v.Counting && v.Files != nil && *v.Files != 3 {
		t.Errorf("%+v", v)
	}
	counted()
	e.call("PUT", "/api/v1/modules/buckets", adminTok, `{"on":false}`, 200, nil)
	rounds()
	e.s.scheduleBuckets(now.Add(100 * time.Hour))
	time.Sleep(20 * time.Millisecond)
	if n := rounds(); n != 0 {
		t.Errorf("counted with the module off, in %d rounds", n)
	}
}

// What leaves a bucket is in the audit log; the links are not.
func TestBucketAudit(t *testing.T) {
	e := newBucketServer(t, true)
	e.call("POST", bucketsPath, adminTok, filesBucket, 201, nil)
	if text := e.call("POST", bucketsPath+"/files/share", adminTok, `{"name":"a/x.pdf","seconds":5400}`, 200, nil); !strings.Contains(text, "X-Amz-Signature=5160") {
		t.Errorf("the link: %s", text)
	}
	var d struct{ URL string }
	e.call("POST", bucketsPath+"/files/download", adminTok, `{"name":"a/x.pdf"}`, 200, &d)
	e.call("POST", bucketsPath+"/files/rules", adminTok, `{"prefix":"tmp/","days":3,"oldDays":1,"version":"v"}`, 200, nil)
	e.call("DELETE", bucketsPath+"/files/rules/k1?version=v", adminTok, "", 200, nil)
	var entries []AuditEntry
	audit := e.call("GET", "/api/v1/audit", operatorTok, "", 200, &entries)
	var did []string
	for _, x := range entries {
		if x.Cluster == "demo" {
			did = append(did, x.Action+" "+x.Object+" "+x.Detail)
		}
	}
	want := []string{"remove-bucket-rule files files of tmp/ deleted after 9 days", "add-bucket-rule files files of tmp/ deleted after 3 days, old versions after 1",
		"download-file files a/x.pdf, 3 bytes", "share-file files a/x.pdf, for 1h30m", "add-bucket files https://s3.example.org/files, Secret shop/files"}
	if !slices.Equal(did, want) {
		t.Errorf("audit: %q", did)
	}
	if strings.Contains(audit+e.logs.String(), "5160") || strings.Contains(audit+e.logs.String(), strings.TrimPrefix(d.URL, "api/v1/downloads/")) {
		t.Error("a link or a ticket is in the audit log or the server's log")
	}
	// MCP sees names and sizes.
	if text, failed := call(t, e.s, adminTok, "bucket_files", map[string]any{"cluster": "demo", "bucket": "files", "dir": "x y/"}); failed || !strings.Contains(text, "x y/a/") {
		t.Errorf("MCP: %s", text)
	}
	if text, failed := call(t, e.s, adminTok, "list_buckets", nil); failed || !strings.Contains(text, `"files"`) {
		t.Errorf("MCP: %s", text)
	}
	if text, failed := call(t, e.s, operatorTok, "list_buckets", nil); !failed {
		t.Errorf("an operator listed the buckets: %s", text)
	}
	e.call("PUT", "/api/v1/modules/buckets", adminTok, `{"on":false}`, 200, nil)
	if rec := do(e.s, "GET", "/"+d.URL, "", ""); rec.Code != 404 {
		t.Errorf("a ticket with the module off: %d", rec.Code)
	}
	if text, failed := call(t, e.s, adminTok, "list_buckets", nil); !failed || !strings.Contains(text, "switched off") {
		t.Errorf("with the module off: %s", text)
	}
}

func TestDownloadTickets(t *testing.T) {
	e := newBucketServer(t, true)
	e.call("POST", bucketsPath, adminTok, filesBucket, 201, nil)
	ticket := func() string {
		t.Helper()
		var d struct{ URL string }
		e.call("POST", bucketsPath+"/files/download", adminTok, `{"name":"x.html"}`, 200, &d)
		return "/" + d.URL
	}
	if rec := do(e.s, "GET", ticket(), "", ""); rec.Code != 200 || rec.Body.String() != "abc" || rec.Header().Get("Content-Disposition") != "attachment; filename=x.html" ||
		rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Errorf("%d %s %v", rec.Code, rec.Body, rec.Header())
	}
	u := ticket()
	if rec := do(e.s, "HEAD", u, "", ""); rec.Code != 405 {
		t.Errorf("HEAD: %d", rec.Code)
	}
	if rec := do(e.s, "GET", u, "", ""); rec.Code != 200 {
		t.Errorf("after a HEAD: %d", rec.Code)
	}
	u = ticket()
	// Its minute is over; the server's clock itself is read all the time.
	e.s.downloads.mu.Lock()
	for k, x := range e.s.downloads.tickets {
		x.until = time.Now().Add(-time.Second)
		e.s.downloads.tickets[k] = x
	}
	e.s.downloads.mu.Unlock()
	if rec := do(e.s, "GET", u, "", ""); rec.Code != 404 {
		t.Errorf("two minutes later: %d", rec.Code)
	}
	e.s.downloads.mu.Lock()
	e.s.downloads.running["demo"] = maxDownloads
	e.s.downloads.mu.Unlock()
	if text := e.call("POST", bucketsPath+"/files/download", adminTok, `{"name":"x"}`, 429, nil); !strings.Contains(text, "already") {
		t.Error(text)
	}
}
