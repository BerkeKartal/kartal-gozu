package api

import (
	"net/http"
	"net/url"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
)

// The databases' tools only read: nothing of the module is changed, no
// session is ended and no statement is run through MCP.

func init() {
	mcpTools = append(mcpTools,
		tool{
			name: "list_databases", title: "List databases and their backups", role: auth.Admin, module: ModuleDatabases, readOnly: true, repeat: true,
			doc: "The PostgreSQL databases that admins set up, of the clusters you are an admin of: where each is, when it is backed up and where to, " +
				"its last good backup (lastBackup: when, how large), its last run and why it failed, whether the last good one is too old (late), " +
				"and the last restore that was tried (lastDrill). found are all the PostgreSQL servers that run in those clusters, added or not, as their pods show them: " +
				"ready pods, CPU, memory, disks, and the backups that others take and tell of in metrics (backups). No passwords: only the names of the Secrets that have them.",
			call: func(toolArgs) (string, string, any, error) { return http.MethodGet, "/api/v1/databases", nil, nil },
		},
		tool{
			name: "database_overview", title: "How a database server is doing", role: auth.Admin, module: ModuleDatabases, readOnly: true, repeat: true,
			doc: "Asks a PostgreSQL server now, through the cluster's agent: its version, the databases and their sizes, connections by state, " +
				"sessions with how long their statement and transaction have run (seconds) and which sessions block them (blockedBy), " +
				"the heaviest statements where pg_stat_statements is installed (milliseconds), replicas and how far behind they are, " +
				"replication slots and the WAL they keep, and the largest tables. The values in statements are left out ('?').",
			args: []toolArg{clusterArg(), {name: "database", typ: "string", doc: "The database's name or id, as list_databases gives it.", required: true}},
			call: func(a toolArgs) (string, string, any, error) {
				return http.MethodGet, clusterURL(a) + "/databases/" + url.PathEscape(a.str("database")) + "/overview?mask=true", nil, nil
			},
		})
}
