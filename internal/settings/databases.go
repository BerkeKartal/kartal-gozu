package settings

import "time"

// Modules says which of the server's modules an admin switched on or off,
// by name; one not in it is as it is by default.
type Modules map[string]bool

// Database is a PostgreSQL database that admins look at and back up: a
// Service of a cluster, and where the password is. The password itself is
// never here: the cluster's agent reads the Secret.
type Database struct {
	ID      string `json:"id"`
	Cluster string `json:"cluster"`
	// Name names it in the UI, in alerts and in the bucket; it does not
	// change, as the backups are kept under it.
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	Service     string `json:"service"`
	Port        int    `json:"port"`
	Database    string `json:"database"`
	User        string `json:"user"`
	Secret      string `json:"secret"`
	PasswordKey string `json:"passwordKey"`
	TLS         string `json:"tls"`
	// Console lets admins run statements that read.
	Console bool `json:"console,omitempty"`
	// Replicas is how many servers should follow this one, and LagSeconds
	// how far behind a replica may be: past that there are alerts. Zero
	// watches neither.
	Replicas   int            `json:"replicas,omitempty"`
	LagSeconds int            `json:"lagSeconds,omitempty"`
	Backup     DatabaseBackup `json:"backup"`
	By         string         `json:"by,omitempty"`
	At         time.Time      `json:"at"`
}

// DatabaseBackup is when a database is backed up, where to, and how long
// the backups are kept.
type DatabaseBackup struct {
	Enabled bool `json:"enabled"`
	// Since is when it was switched on: a database is given a day to have
	// its first backup.
	Since    time.Time `json:"since"`
	Hour     int       `json:"hour"`
	Minute   int       `json:"minute"`
	TimeZone string    `json:"timeZone,omitempty"`
	KeepDays int       `json:"keepDays,omitempty"`
	MaxGB    int       `json:"maxGB,omitempty"`
	// DrillDays is how often the latest backup is restored to try it; 0
	// only when asked.
	DrillDays int    `json:"drillDays,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	PathStyle bool   `json:"pathStyle,omitempty"`
	// Secret, in the database's namespace, has the bucket's keys.
	Secret string `json:"secret,omitempty"`
}

// Bucket is an S3 bucket, or a directory of one, that admins look at
// through a cluster's agent. Its keys are never here: Secret, in
// Namespace, has them.
type Bucket struct {
	ID      string `json:"id"`
	Cluster string `json:"cluster"`
	// Name names it in the UI.
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Secret    string `json:"secret"`
	Endpoint  string `json:"endpoint"`
	// PublicEndpoint is the service's address for people, when Endpoint is
	// one that only the cluster reaches.
	PublicEndpoint string    `json:"publicEndpoint,omitempty"`
	Region         string    `json:"region,omitempty"`
	Bucket         string    `json:"bucket"`
	Prefix         string    `json:"prefix,omitempty"`
	PathStyle      bool      `json:"pathStyle,omitempty"`
	By             string    `json:"by,omitempty"`
	At             time.Time `json:"at"`
}

// MaxDatabases bounds the databases, of all clusters, and MaxBuckets the
// buckets.
const (
	MaxDatabases = 200
	MaxBuckets   = 200
)
