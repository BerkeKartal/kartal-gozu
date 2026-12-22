package protocol

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	// CapabilityDatabases marks an agent that looks at PostgreSQL servers
	// for the server (CommandDatabase); CapabilityConsole one that also runs
	// the statements admins type, and CapabilityBackups one that backs them
	// up (CommandBackup).
	CapabilityDatabases = "databases"
	CapabilityConsole   = "dbconsole"
	CapabilityBackups   = "dbbackup"

	// CommandDatabase does the DatabaseRequest of the command's Database
	// and returns a DatabaseOverview, a DatabaseRows or a line of text.
	CommandDatabase = "database"
	// CommandBackup does the BackupRequest of the command's Backup and
	// returns a BackupStatus or a line of text.
	CommandBackup = "db-backup"

	// BackupJobPrefix starts the names of the CronJobs that back databases
	// up and so of their Jobs, DrillJobPrefix those of the Jobs that try
	// restoring a backup.
	BackupJobPrefix = "kartal-backup-"
	DrillJobPrefix  = "kartal-drill-"
)

// DatabaseLabel is the label, with the value "true", that a Secret must
// carry for the agent to read it as a database's or a backup bucket's: who
// may change the Secret says which ones Kartal Gözü may use.
const DatabaseLabel = "kartal-gozu.io/database"

// DatabaseTarget is where a PostgreSQL server is, a Service of the cluster,
// and how to sign in to it: with the password that the key PasswordKey of
// the Secret has, in the Service's own namespace. So the password goes
// nowhere but to a Service of the namespace it is kept in.
type DatabaseTarget struct {
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
	Port      int    `json:"port"`
	Database  string `json:"database"`
	// User is who signs in; when empty, the key UserKey of the Secret says.
	User        string `json:"user,omitempty"`
	UserKey     string `json:"userKey,omitempty"`
	Secret      string `json:"secret"`
	PasswordKey string `json:"passwordKey"`
	// TLS is "prefer" (encrypted if the server can), "require" or "disable".
	TLS string `json:"tls"`
}

var (
	dnsLabel   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	objectName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	secretKey  = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)
	// pgName leaves out what has a meaning to a shell, to Kubernetes ("$(")
	// or to libpq ("=", "://") on the way to pg_dump.
	pgName       = regexp.MustCompile(`^[\pL\pN_][\pL\pN_.@+ -]{0,62}$`)
	databaseName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,35}[a-z0-9])?$`)
	regionName   = regexp.MustCompile(`^[a-z0-9-]{0,40}$`)
	bucketName   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	bucketDir    = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)
	zoneName     = regexp.MustCompile(`^[A-Za-z0-9_+/-]{1,64}$`)
)

// Check tells what is wrong with a target, if anything. The server checks
// what admins type, and the agent what the server sends.
func (t DatabaseTarget) Check() error {
	switch {
	case !dnsLabel.MatchString(t.Namespace):
		return fmt.Errorf("invalid namespace %q", t.Namespace)
	case !dnsLabel.MatchString(t.Service):
		return fmt.Errorf("invalid Service name %q", t.Service)
	case t.Port < 1 || t.Port > 65535:
		return errors.New("the port must be from 1 to 65535")
	case !pgName.MatchString(t.Database):
		return errors.New("the database's name may be up to 63 letters, digits, spaces, _ . @ + and -")
	case t.User == "" && t.UserKey == "":
		return errors.New("give the user to sign in as, or the Secret's key that says it")
	case t.User != "" && !pgName.MatchString(t.User):
		return errors.New("the user's name may be up to 63 letters, digits, spaces, _ . @ + and -")
	case t.User == "" && !secretKey.MatchString(t.UserKey):
		return fmt.Errorf("invalid Secret key %q", t.UserKey)
	case !objectName.MatchString(t.Secret):
		return fmt.Errorf("invalid Secret name %q", t.Secret)
	case !secretKey.MatchString(t.PasswordKey):
		return fmt.Errorf("invalid Secret key %q", t.PasswordKey)
	case t.TLS != "prefer" && t.TLS != "require" && t.TLS != "disable":
		return errors.New(`TLS must be "prefer", "require" or "disable"`)
	}
	return nil
}

// The operations of a DatabaseRequest.
const (
	DatabaseOverviewOp = "overview"
	// DatabaseCancel ends the statement a session runs, DatabaseTerminate
	// the session itself: PID, which began at Started.
	DatabaseCancel    = "cancel"
	DatabaseTerminate = "terminate"
	// DatabaseQuery runs one statement that reads, SQL.
	DatabaseQuery = "query"
)

// DatabaseRequest is something to do on a PostgreSQL server.
type DatabaseRequest struct {
	DatabaseTarget
	Op      string `json:"op"`
	PID     int    `json:"pid,omitempty"`
	Started string `json:"started,omitempty"`
	SQL     string `json:"sql,omitempty"`
}

// DatabaseOverview is how a PostgreSQL server is doing.
type DatabaseOverview struct {
	Version string `json:"version"`
	Major   int    `json:"major"`
	// Replica says the server follows another; ReplayLag is then how many
	// seconds behind it is, when known.
	Replica        bool     `json:"replica,omitempty"`
	ReplayLag      *float64 `json:"replayLag,omitempty"`
	Uptime         float64  `json:"uptime"`
	Encrypted      bool     `json:"encrypted"`
	MaxConnections int      `json:"maxConnections"`
	// Connections counts all of the clients' sessions, by their state.
	Connections map[string]int `json:"connections"`
	// User is who the agent signed in as; Superuser and SeesAll (a member
	// of pg_read_all_stats) say what that user may see and do, and Signals
	// that it may end others' statements.
	User      string `json:"user"`
	Superuser bool   `json:"superuser,omitempty"`
	SeesAll   bool   `json:"seesAll"`
	Signals   bool   `json:"signals"`

	Databases  []DatabaseSize      `json:"databases"`
	Sessions   []DatabaseSession   `json:"sessions"`
	Statements []DatabaseStatement `json:"statements"`
	// StatementsOff says why there are no statements: "missing" (the
	// extension pg_stat_statements is not in the database) or "unloaded"
	// (it is, and the server did not load it).
	StatementsOff string            `json:"statementsOff,omitempty"`
	Replicas      []DatabaseReplica `json:"replicas"`
	Slots         []DatabaseSlot    `json:"slots"`
	Tables        []DatabaseTable   `json:"tables"`
	// Skipped are the parts that could not be read, and why.
	Skipped []string `json:"skipped,omitempty"`
	Millis  int64    `json:"millis"`
}

// DatabaseSize is a database of the server.
type DatabaseSize struct {
	Name string `json:"name"`
	// Bytes is nil when the user may not know.
	Bytes     *int64 `json:"bytes,omitempty"`
	Sessions  int    `json:"sessions"`
	Commits   int64  `json:"commits"`
	Rollbacks int64  `json:"rollbacks"`
	// Hit and Read are blocks found in memory and read from the disk.
	Hit       int64 `json:"hit"`
	Read      int64 `json:"read"`
	Deadlocks int64 `json:"deadlocks"`
	TempBytes int64 `json:"tempBytes"`
	// XIDAge is how many transactions old its oldest one not frozen is:
	// at two billion the server stops taking writes.
	XIDAge int64 `json:"xidAge"`
}

// DatabaseSession is a client's connection. Times are in seconds.
type DatabaseSession struct {
	PID int `json:"pid"`
	// Started tells the session from a later one with the same PID.
	Started  string   `json:"started"`
	Database string   `json:"database"`
	User     string   `json:"user"`
	App      string   `json:"app,omitempty"`
	Client   string   `json:"client,omitempty"`
	State    string   `json:"state"`
	Wait     string   `json:"wait,omitempty"`
	Query    string   `json:"query,omitempty"`
	QueryAge *float64 `json:"queryAge,omitempty"`
	XactAge  *float64 `json:"xactAge,omitempty"`
	StateAge *float64 `json:"stateAge,omitempty"`
	// BlockedBy are the sessions it waits for, and WaitsFor the lock.
	BlockedBy []int  `json:"blockedBy,omitempty"`
	WaitsFor  string `json:"waitsFor,omitempty"`
}

// DatabaseStatement is a statement of pg_stat_statements, its values left
// out. Times are in milliseconds.
type DatabaseStatement struct {
	ID       string  `json:"id"`
	Query    string  `json:"query"`
	Database string  `json:"database"`
	User     string  `json:"user"`
	Calls    int64   `json:"calls"`
	Total    float64 `json:"total"`
	Mean     float64 `json:"mean"`
	Rows     int64   `json:"rows"`
	Hit      int64   `json:"hit"`
	Read     int64   `json:"read"`
}

// DatabaseReplica is a server that follows this one. Bytes is how much it
// has not replayed yet, Lag how many seconds that is, when known.
type DatabaseReplica struct {
	Name   string   `json:"name"`
	Client string   `json:"client,omitempty"`
	State  string   `json:"state"`
	Sync   string   `json:"sync"`
	Bytes  *int64   `json:"bytes,omitempty"`
	Lag    *float64 `json:"lag,omitempty"`
}

// DatabaseSlot is a replication slot: Bytes is the WAL kept for it, which
// fills the disk when nobody reads an inactive one.
type DatabaseSlot struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Active bool   `json:"active"`
	Bytes  *int64 `json:"bytes,omitempty"`
}

// DatabaseTable is one of the largest tables of the database signed in to.
type DatabaseTable struct {
	Name     string   `json:"name"`
	Bytes    int64    `json:"bytes"`
	Live     int64    `json:"live"`
	Dead     int64    `json:"dead"`
	SeqScans int64    `json:"seqScans"`
	IdxScans int64    `json:"idxScans"`
	Vacuumed *float64 `json:"vacuumed,omitempty"`
}

// DatabaseRows is what a statement returned.
type DatabaseRows struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"`
	Truncated bool        `json:"truncated,omitempty"`
	Millis    int64       `json:"millis"`
}

// ---------------------------------------------------------------- backups

// BackupPlan is a database to back up every day, and where to.
type BackupPlan struct {
	// ID is the database's, which labels what is made for it; Name names
	// the CronJob and Dir the bucket's directory the backups go in.
	ID   string `json:"id"`
	Name string `json:"name"`
	Dir  string `json:"dir"`
	DatabaseTarget
	// Hour and Minute are when, in TimeZone.
	Hour     int    `json:"hour"`
	Minute   int    `json:"minute"`
	TimeZone string `json:"timeZone"`
	KeepDays int    `json:"keepDays"`
	// MaxGB bounds the disk a backup takes on its node while it is made.
	MaxGB  int          `json:"maxGB"`
	Bucket BackupBucket `json:"bucket"`
	// Paused keeps the CronJob from running.
	Paused bool `json:"paused,omitempty"`
}

// BackupBucket is where backups go: an S3 bucket, whose keys are in a
// Secret of the database's namespace (its key ca.crt, when it has one, is
// trusted too).
type BackupBucket struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix,omitempty"`
	PathStyle bool   `json:"pathStyle,omitempty"`
	Secret    string `json:"secret"`
	// AccessKey and SecretKey are the Secret's keys that have them.
	AccessKey string `json:"accessKey"`
	SecretKey string `json:"secretKey"`
}

// Limits of a backup's plan.
const (
	MaxKeepDays  = 3650
	MaxBackupGB  = 2000
	MaxPlans     = 200
	maxNameParts = 200
)

// CheckDatabaseName tells whether a name can be a database's: it becomes
// part of the CronJob's name and of the backups' directory.
func CheckDatabaseName(name string) error {
	if !databaseName.MatchString(name) {
		return errors.New("the name may be up to 37 lower-case letters, digits and -, and starts and ends with a letter or a digit")
	}
	return nil
}

// Check tells what is wrong with a bucket, if anything.
func (b BackupBucket) Check() error {
	u, err := url.Parse(b.Endpoint)
	switch {
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		len(b.Endpoint) > 300 || strings.ContainsAny(b.Endpoint, "$ \t\r\n"):
		return errors.New("the S3 endpoint must be an address such as https://s3.example.org")
	case !regionName.MatchString(b.Region):
		return fmt.Errorf("invalid region %q", b.Region)
	case !bucketName.MatchString(b.Bucket):
		return fmt.Errorf("%q is not a bucket's name: 3 to 63 lower-case letters, digits, dots and dashes", b.Bucket)
	case !bucketDir.MatchString(b.Prefix) || strings.Contains(b.Prefix, "..") || strings.Contains(b.Prefix, "//") || strings.HasPrefix(b.Prefix, "/"):
		return fmt.Errorf("%q is not a directory of a bucket: letters, digits, . _ - and /", b.Prefix)
	case !objectName.MatchString(b.Secret):
		return fmt.Errorf("invalid Secret name %q", b.Secret)
	case !secretKey.MatchString(b.AccessKey) || !secretKey.MatchString(b.SecretKey):
		return errors.New("name the Secret's keys that have the access key and the secret key")
	}
	return nil
}

var planID = regexp.MustCompile(`^[a-f0-9]{8,32}$`)

// Check tells what is wrong with a plan, if anything.
func (p BackupPlan) Check() error {
	if !planID.MatchString(p.ID) {
		return fmt.Errorf("invalid ID %q", p.ID)
	}
	if err := CheckDatabaseName(p.Name); err != nil {
		return err
	}
	if p.Dir == "" || len(p.Dir) > maxNameParts || !bucketDir.MatchString(p.Dir) || strings.Contains(p.Dir, "..") || strings.Contains(p.Dir, "//") ||
		strings.HasPrefix(p.Dir, "/") || strings.HasSuffix(p.Dir, "/") {
		return fmt.Errorf("invalid directory %q", p.Dir)
	}
	switch {
	case p.Hour < 0 || p.Hour > 23 || p.Minute < 0 || p.Minute > 59:
		return errors.New("the time of day must be from 00:00 to 23:59")
	case !zoneName.MatchString(p.TimeZone):
		return fmt.Errorf("invalid time zone %q", p.TimeZone)
	case p.KeepDays < 1 || p.KeepDays > MaxKeepDays:
		return fmt.Errorf("backups are kept 1 to %d days", MaxKeepDays)
	case p.MaxGB < 1 || p.MaxGB > MaxBackupGB:
		return fmt.Errorf("a backup may take 1 to %d GB of a node's disk", MaxBackupGB)
	}
	if err := p.DatabaseTarget.Check(); err != nil {
		return err
	}
	return p.Bucket.Check()
}

// The operations of a BackupRequest.
const (
	// BackupSync makes the cluster's CronJobs as Plans say, and tells how
	// each of them does. It deletes none: those of no plan are told of.
	BackupSync = "sync"
	// BackupRun makes a backup of Plans[0] now; BackupDrill restores its
	// latest one into a database of its own, looks at it and drops it.
	BackupRun   = "run"
	BackupDrill = "drill"
	// BackupRemove deletes the CronJob of ID.
	BackupRemove = "remove"
)

// BackupRequest is something to do about backups.
type BackupRequest struct {
	Op    string       `json:"op"`
	Plans []BackupPlan `json:"plans,omitempty"`
	ID    string       `json:"id,omitempty"`
}

// BackupStatus is how a cluster's backups are.
type BackupStatus struct {
	Plans []BackupState `json:"plans"`
	// Orphans are CronJobs of databases the server does not have (any more).
	Orphans []BackupOrphan `json:"orphans,omitempty"`
}

// BackupState is how the backups of one plan are.
type BackupState struct {
	ID string `json:"id"`
	// Error is why its CronJob could not be made as the plan says.
	Error string `json:"error,omitempty"`
	// Runs and Drills are the last ones, newest first.
	Runs   []BackupResult `json:"runs"`
	Drills []BackupResult `json:"drills"`
}

// BackupResult is one backup, or one restore of one.
type BackupResult struct {
	Job string `json:"job"`
	// State is "running", "done" or "failed", and Detail why it failed or
	// what it waits for.
	State    string     `json:"state"`
	Detail   string     `json:"detail,omitempty"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	// Manual says somebody asked for it.
	Manual bool `json:"manual,omitempty"`
	// Key is the backup's name in the bucket and Bytes its size; Kept and
	// KeptBytes are all of the database's backups there.
	Key       string `json:"key,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Kept      int    `json:"kept,omitempty"`
	KeptBytes int64  `json:"keptBytes,omitempty"`
	// Tables and Rows are what a restore brought back.
	Tables int   `json:"tables,omitempty"`
	Rows   int64 `json:"rows,omitempty"`
}

// BackupOrphan is a CronJob of a database the server does not have.
type BackupOrphan struct {
	ID        string `json:"id"`
	Namespace string `json:"namespace"`
	CronJob   string `json:"cronJob"`
}
