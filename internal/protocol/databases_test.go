package protocol

import (
	"strings"
	"testing"
)

func goodPlan() BackupPlan {
	return BackupPlan{ID: "0123456789ab", Name: "shop", Dir: "db/main/shop",
		DatabaseTarget: DatabaseTarget{Namespace: "shop", Service: "postgres", Port: 5432, Database: "shop", User: "kartal", Secret: "shop-db", PasswordKey: "password", TLS: "prefer"},
		Hour:           3, Minute: 30, TimeZone: "Europe/Istanbul", KeepDays: 14, MaxGB: 20,
		Bucket: BackupBucket{Endpoint: "https://s3.example.org", Bucket: "backups", Secret: "backup-bucket", AccessKey: "accessKey", SecretKey: "secretKey"}}
}

// What reaches a shell, a CronJob or a bucket's paths is looked at first,
// by the server and by the agent again.
func TestBackupPlanCheck(t *testing.T) {
	if err := goodPlan().Check(); err != nil {
		t.Fatalf("a good plan: %v", err)
	}
	good := map[string]func(*BackupPlan){
		"a name in another script": func(p *BackupPlan) { p.Database, p.User = "müşteri db", "çağrı" },
		"the user from the Secret": func(p *BackupPlan) { p.User, p.UserKey = "", "username" },
		"no prefix":                func(p *BackupPlan) { p.Bucket.Prefix, p.Dir = "", "main/shop" },
		"a port in the endpoint":   func(p *BackupPlan) { p.Bucket.Endpoint = "http://s3.s3.svc:7070" },
		"the longest name":         func(p *BackupPlan) { p.Name = strings.Repeat("a", 37) },
	}
	for what, change := range good {
		p := goodPlan()
		change(&p)
		if err := p.Check(); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	bad := map[string]func(*BackupPlan){
		"no ID":                         func(p *BackupPlan) { p.ID = "" },
		"a label of its own":            func(p *BackupPlan) { p.ID = "x,app=web" },
		"a name too long for a Job":     func(p *BackupPlan) { p.Name = strings.Repeat("a", 38) },
		"a name with a path":            func(p *BackupPlan) { p.Name = "a/b" },
		"no directory":                  func(p *BackupPlan) { p.Dir = "" },
		"a directory above":             func(p *BackupPlan) { p.Dir = "db/../../other" },
		"the bucket's root":             func(p *BackupPlan) { p.Dir = "/" },
		"a directory left open":         func(p *BackupPlan) { p.Dir = "db/main/shop/" },
		"25 o'clock":                    func(p *BackupPlan) { p.Hour = 25 },
		"minute 60":                     func(p *BackupPlan) { p.Minute = 60 },
		"no time zone":                  func(p *BackupPlan) { p.TimeZone = "" },
		"kept no day":                   func(p *BackupPlan) { p.KeepDays = 0 },
		"kept for ever":                 func(p *BackupPlan) { p.KeepDays = MaxKeepDays + 1 },
		"no room":                       func(p *BackupPlan) { p.MaxGB = 0 },
		"another namespace's Service":   func(p *BackupPlan) { p.Service = "postgres.other" },
		"a Service's address":           func(p *BackupPlan) { p.Service = "10.0.0.1" },
		"another namespace's path":      func(p *BackupPlan) { p.Namespace = "a/b" },
		"no port":                       func(p *BackupPlan) { p.Port = 0 },
		"a connection string":           func(p *BackupPlan) { p.Database = "host=evil dbname=x" },
		"a connection address":          func(p *BackupPlan) { p.Database = "postgres://evil/x" },
		"a variable of the kubelet's":   func(p *BackupPlan) { p.Database = "$(PGPASSWORD)" },
		"an option":                     func(p *BackupPlan) { p.Database = "--file=/x" },
		"a line of its own":             func(p *BackupPlan) { p.User = "a\nb" },
		"no user":                       func(p *BackupPlan) { p.User = "" },
		"a Secret elsewhere":            func(p *BackupPlan) { p.Secret = "../other/secrets/x" },
		"a Secret key with a path":      func(p *BackupPlan) { p.PasswordKey = "a/b" },
		"TLS as one likes":              func(p *BackupPlan) { p.TLS = "maybe" },
		"no endpoint":                   func(p *BackupPlan) { p.Bucket.Endpoint = "" },
		"a file":                        func(p *BackupPlan) { p.Bucket.Endpoint = "file:///etc/passwd" },
		"keys in the endpoint":          func(p *BackupPlan) { p.Bucket.Endpoint = "https://key:pass@s3.example.org" },
		"a query in the endpoint":       func(p *BackupPlan) { p.Bucket.Endpoint = "https://s3.example.org/?x=1" },
		"a variable in the endpoint":    func(p *BackupPlan) { p.Bucket.Endpoint = "https://$(AWS_SECRET).example.org" },
		"a bucket in another's":         func(p *BackupPlan) { p.Bucket.Bucket = "a/b" },
		"a prefix above":                func(p *BackupPlan) { p.Bucket.Prefix = "../x" },
		"no bucket Secret":              func(p *BackupPlan) { p.Bucket.Secret = "" },
		"no secret key":                 func(p *BackupPlan) { p.Bucket.SecretKey = "" },
		"a region with a space in it":   func(p *BackupPlan) { p.Bucket.Region = "us east" },
		"a region that ends the header": func(p *BackupPlan) { p.Bucket.Region = "us\r\nx" },
	}
	for what, change := range bad {
		p := goodPlan()
		change(&p)
		if p.Check() == nil {
			t.Errorf("%s: taken", what)
		}
	}
}

func TestOfDatabaseBackup(t *testing.T) {
	for name, want := range map[string]bool{"kartal-backup-shop-29963040": true, "kartal-drill-shop-tk1x2": true, "backup-1": false, "my-kartal-backup-x": false} {
		if got := (Job{Name: name}).OfDatabaseBackup(); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
