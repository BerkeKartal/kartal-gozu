package main

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/api"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/pg/pgtest"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// The demo's databases have one user, whose password is no secret.
const demoDatabaseUser, demoDatabasePassword = "kartal", "demo-database-password"

// demoDatabaseServers are the made-up PostgreSQL servers by their Service
// and namespace.
var demoDatabaseServers = map[string]*pgtest.Sample{
	"postgres.team-04": {Major: 16},
	"postgres.billing": {Major: 14, NoStatements: true},
	"postgres.legacy":  {Major: 12, NoStatements: true},
}

// databaseDialer connects an agent to the made-up servers, whatever the
// cluster's DNS would say.
func databaseDialer() func(context.Context, string, string) (net.Conn, error) {
	servers := map[string]*pgtest.Server{}
	for name, sample := range demoDatabaseServers {
		servers[name] = &pgtest.Server{User: demoDatabaseUser, Password: demoDatabasePassword, Answer: sample.Answer}
	}
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		for name, s := range servers {
			if strings.HasPrefix(addr, name+".") {
				here, there := net.Pipe()
				go s.Handle(there)
				return here, nil
			}
		}
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}}
	}
}

// demoDatabases switches the databases on and sets up three of production's:
// one that is well, one backed up by hand only, and one whose backups fail.
func demoDatabases(ctx context.Context, keeper *settings.Keeper, m *dbtarget.Manager, kube *fakekube.Server) error {
	if err := keeper.SetModule(ctx, api.ModuleDatabases, true); err != nil {
		return err
	}
	label := map[string]string{protocol.DatabaseLabel: "true"}
	backup := settings.DatabaseBackup{Enabled: true, Hour: 3, Minute: 30, TimeZone: "Europe/Istanbul", KeepDays: 14, MaxGB: 20, DrillDays: 7,
		Endpoint: "https://s3.example.org", Bucket: "backups", Prefix: "databases", PathStyle: true, Secret: "backup-bucket", AccessKey: "accessKey", SecretKey: "secretKey"}
	byHand := backup
	byHand.Enabled, byHand.DrillDays = false, 0
	for _, d := range []settings.Database{
		{Name: "shop", Namespace: "team-04", Database: "shop", Console: true, Backup: backup},
		{Name: "billing", Namespace: "billing", Database: "accounts", Backup: byHand},
		{Name: "legacy-invoices", Namespace: "legacy", Database: "accounts", Backup: backup},
	} {
		kube.PutSecret(d.Namespace, "postgres-kartal", label, map[string]string{"username": demoDatabaseUser, "password": demoDatabasePassword})
		kube.PutSecret(d.Namespace, "backup-bucket", label, map[string]string{"accessKey": "demo", "secretKey": "demo"})
		d.Cluster, d.Service, d.Port, d.Secret, d.UserKey, d.PasswordKey, d.TLS = "production", "postgres", 5432, "postgres-kartal", "username", "password", "prefer"
		if _, err := m.Add(ctx, d, "demo"); err != nil {
			return err
		}
	}
	kube.BackupTakes = 12 * time.Second
	return nil
}
