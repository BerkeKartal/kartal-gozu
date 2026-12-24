package protocol

import (
	"strings"
	"testing"
	"time"
)

func TestEndpointAllowed(t *testing.T) {
	const list = "https://s3.example.org, http://minio.storage.svc:9000\n https://files.example.org:443/"
	for _, yes := range []string{"https://s3.example.org", "https://S3.example.org/", "https://s3.example.org:443", "http://minio.storage.svc:9000/", "https://files.example.org"} {
		if !EndpointAllowed(list, yes) {
			t.Errorf("%s is refused", yes)
		}
	}
	// The keys go to no other host, no other port, and never without TLS
	// to one that is listed with it.
	for _, no := range []string{"", "http://s3.example.org", "https://s3.example.org:8443", "https://s3.example.org.evil.example", "https://minio.storage.svc:9000",
		"http://minio.storage.svc", "https://example.org", "https://s3.example.org/other", "s3.example.org", ",", "https://"} {
		if EndpointAllowed(list, no) {
			t.Errorf("%q is allowed", no)
		}
	}
	for _, empty := range []string{"", " ", ",", "*", "true"} {
		if EndpointAllowed(empty, "https://s3.example.org") || EndpointAllowed(empty, "") {
			t.Errorf("a list of %q allows something", empty)
		}
	}
}

func TestBucketKeys(t *testing.T) {
	for _, keys := range [][3]string{{"accessKey", "secretKey", "ca.crt"}, {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "region"}, {"access-key", "secret-key", ""},
		{"rootUser", "rootPassword", "username"}, {"access_key_id", "secret_access_key", "password"},
		{"MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "MINIO_BROWSER"}} {
		if a, s, err := BucketKeys([]string{keys[2], keys[1], keys[0]}); err != nil || a != keys[0] || s != keys[1] {
			t.Errorf("%v: %q %q %v", keys, a, s, err)
		}
	}
	for _, keys := range [][]string{nil, {"accessKey"}, {"secretKey"}, {"username", "password"}, {"accessKey", "secretKey", "secret_key"}, {"accessKey", "AWS_ACCESS_KEY_ID", "secretKey"}} {
		if a, s, err := BucketKeys(keys); err == nil {
			t.Errorf("%v: %q %q", keys, a, s)
		}
	}
	// Keys for readers beside those that a MinIO is started with are the ones.
	if a, s, err := BucketKeys([]string{"MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "accessKey", "secretKey"}); err != nil || a != "accessKey" || s != "secretKey" {
		t.Errorf("%q %q %v", a, s, err)
	}
	if a, s, err := BucketKeys([]string{"MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "accessKey"}); err == nil {
		t.Errorf("one of each kind: %q %q", a, s)
	}
}

func TestBucketRequestCheck(t *testing.T) {
	good := BucketRequest{Op: BucketList, BucketTarget: BucketTarget{Namespace: "shop",
		BucketPlace: BucketPlace{Endpoint: "https://s3.example.org", Bucket: "media", Prefix: "team/a", Secret: "keys"}}}
	file := strings.Repeat("x", maxFileName)
	for name, change := range map[string]func(r *BucketRequest){
		"list":    func(*BucketRequest) {},
		"a dir":   func(r *BucketRequest) { r.Dir = "a b/ü/../c//" },
		"measure": func(r *BucketRequest) { r.Op, r.Next = BucketMeasure, "token==" },
		"stat":    func(r *BucketRequest) { r.Op, r.Name = BucketStat, file },
		"read":    func(r *BucketRequest) { r.Op, r.Name, r.Length, r.ETag = BucketRead, "x", MaxBucketPart, `"e"` },
		"share": func(r *BucketRequest) {
			r.Op, r.Name, r.Seconds, r.PublicEndpoint = BucketShare, "x", MaxShare, "https://files.example.org"
		},
		"rules": func(r *BucketRequest) { r.Op = BucketRulesOp },
		"add":   func(r *BucketRequest) { r.Op, r.Rule = BucketAddRule, &BucketRule{Prefix: "tmp/", Days: 1} },
		"add, all": func(r *BucketRequest) {
			r.Op, r.Rule = BucketAddRule, &BucketRule{Everything: true, Days: 3650, OldDays: 1}
		},
		"take away":  func(r *BucketRequest) { r.Op, r.Key = BucketRemoveRule, "k" },
		"plain http": func(r *BucketRequest) { r.Endpoint = "http://minio.storage.svc:9000" },
	} {
		r := good
		if change(&r); r.Check() != nil {
			t.Errorf("%s: %v", name, r.Check())
		}
	}
	for name, change := range map[string]func(r *BucketRequest){
		"no operation":       func(r *BucketRequest) { r.Op = "" },
		"an unknown one":     func(r *BucketRequest) { r.Op = "delete" },
		"no namespace":       func(r *BucketRequest) { r.Namespace = "" },
		"no Secret":          func(r *BucketRequest) { r.Secret = "" },
		"a Secret elsewhere": func(r *BucketRequest) { r.Secret = "../other/keys" },
		"no endpoint":        func(r *BucketRequest) { r.Endpoint = "" },
		"a file as endpoint": func(r *BucketRequest) { r.Endpoint = "file:///etc/passwd" },
		"a user in it":       func(r *BucketRequest) { r.Endpoint = "https://a:b@s3.example.org" },
		"a public one":       func(r *BucketRequest) { r.PublicEndpoint = "files.example.org" },
		"a bucket's name":    func(r *BucketRequest) { r.Bucket = "a/b" },
		"a prefix up":        func(r *BucketRequest) { r.Prefix = "a/../b" },
		"a dir with no end":  func(r *BucketRequest) { r.Dir = "a" },
		"no file":            func(r *BucketRequest) { r.Op = BucketStat },
		"a long name":        func(r *BucketRequest) { r.Op, r.Name = BucketStat, file+"x" },
		"no text":            func(r *BucketRequest) { r.Op, r.Name = BucketStat, "\xff" },
		"no ETag":            func(r *BucketRequest) { r.Op, r.Name, r.Length = BucketRead, "x", 1 },
		"a header in it":     func(r *BucketRequest) { r.Op, r.Name, r.Length, r.ETag = BucketRead, "x", 1, "a\r\nX-Y: z" },
		"too much":           func(r *BucketRequest) { r.Op, r.Name, r.Length, r.ETag = BucketRead, "x", MaxBucketPart+1, "e" },
		"from before":        func(r *BucketRequest) { r.Op, r.Name, r.Length, r.ETag, r.Offset = BucketRead, "x", 1, "e", -1 },
		"for ever":           func(r *BucketRequest) { r.Op, r.Name, r.Seconds = BucketShare, "x", MaxShare+1 },
		"for no time":        func(r *BucketRequest) { r.Op, r.Name = BucketShare, "x" },
		"no rule":            func(r *BucketRequest) { r.Op = BucketAddRule },
		"all, not meant":     func(r *BucketRequest) { r.Op, r.Rule = BucketAddRule, &BucketRule{Days: 30} },
		"at once":            func(r *BucketRequest) { r.Op, r.Rule = BucketAddRule, &BucketRule{Prefix: "a/"} },
		"not XML":            func(r *BucketRequest) { r.Op, r.Rule = BucketAddRule, &BucketRule{Prefix: "a\x01/", Days: 3} },
		"which rule":         func(r *BucketRequest) { r.Op = BucketRemoveRule },
	} {
		r := good
		if change(&r); r.Check() == nil {
			t.Errorf("%s: nothing is wrong with it", name)
		}
	}
}

func TestAttachment(t *testing.T) {
	for name, want := range map[string]string{
		"a/b/report.pdf": `attachment; filename=report.pdf`,
		"a b.csv":        `attachment; filename="a b.csv"`,
		`x"y\z.txt`:      `attachment; filename="x\"y\\z.txt"`,
		"ş.txt":          `attachment; filename*=utf-8''%C5%9F.txt`,
		"dir/":           `attachment`,
		"a\r\nX-Y: z":    `attachment; filename*=utf-8''a%0D%0AX-Y%3A%20z`,
	} {
		if got := Attachment(name); got != want {
			t.Errorf("%q: %s, want %s", name, got, want)
		}
	}
}

func TestBucketUsage(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	u := BucketUsage{Files: 2, Bytes: 30, Next: "more", Dirs: []BucketDir{{"a/", 1, 10}, {"b/", 1, 20}}, Largest: []BucketFile{{Name: "b/x", Bytes: 20}, {Name: "a/x", Bytes: 10}},
		Newest: &BucketFile{Name: "a/x", Modified: at}}
	u.Add(BucketUsage{Files: 2, Bytes: 105, Dirs: []BucketDir{{"b/", 1, 5}, {"c/", 1, 100}}, Largest: []BucketFile{{Name: "c/x", Bytes: 100}, {Name: "b/y", Bytes: 5}},
		Newest: &BucketFile{Name: "c/x", Modified: at.Add(-time.Hour)}})
	u.Trim(2)
	if u.Files != 4 || u.Bytes != 135 || u.Next != "" || len(u.Dirs) != 2 || u.Dirs[0].Name != "c/" || u.Dirs[1] != (BucketDir{"b/", 2, 25}) || u.MoreDirs != 1 ||
		u.Largest[0].Name != "c/x" || u.Largest[3].Name != "b/y" || u.Newest.Name != "a/x" {
		t.Errorf("%+v", u)
	}
}

func TestBucketNamesCheck(t *testing.T) {
	good := BucketRequest{Op: BucketNamesOp, BucketTarget: BucketTarget{Namespace: "shop", BucketPlace: BucketPlace{Endpoint: "http://minio.shop.svc:9000", Secret: "minio"}}}
	if err := good.Check(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(r *BucketRequest){
		"a bucket":     func(r *BucketRequest) { r.Bucket = "media" },
		"a directory":  func(r *BucketRequest) { r.Prefix = "a" },
		"no address":   func(r *BucketRequest) { r.Endpoint = "" },
		"a login":      func(r *BucketRequest) { r.Endpoint = "http://a:b@minio.shop.svc" },
		"no Secret":    func(r *BucketRequest) { r.Secret = "" },
		"no namespace": func(r *BucketRequest) { r.Namespace = "" },
		"a region":     func(r *BucketRequest) { r.Region = "eu/../x" },
	} {
		r := good
		change(&r)
		if r.Check() == nil {
			t.Errorf("%s passed", name)
		}
	}
}
