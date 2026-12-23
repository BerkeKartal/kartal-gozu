package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/pg"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// The agent looks at PostgreSQL servers for the server, as Services of the
// cluster are reached from inside it. It signs in with the password of a
// Secret that says it may (protocol.DatabaseLabel), only to a Service of
// that Secret's namespace, and the password goes nowhere else: not to the
// server, a log or an error.
//
// Everything it asks runs in a transaction of its own that cannot write
// and ends within seconds. Nothing is set for the session: behind a pooler
// such as PgBouncer that would stay on a connection an app gets next.

const (
	databaseTimeout = 20 * time.Second
	// databaseTx starts each look: no waiting for a lock that a migration
	// holds, and no statement that goes on after the agent gave up.
	databaseTx = "BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout = 5000; SET LOCAL lock_timeout = 1000; SET LOCAL idle_in_transaction_session_timeout = 15000"
	// consoleTx starts a statement that an admin typed.
	consoleTx = "BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout = 15000; SET LOCAL lock_timeout = 1000; SET LOCAL idle_in_transaction_session_timeout = 20000"

	maxConsoleRows  = 500
	maxConsoleBytes = 1 << 20
	maxSQL          = 20_000
	minMajor        = 10
)

var (
	errDatabasesDisabled = errors.New("looking at databases is disabled on this agent (KARTAL_DATABASES=false)")
	errConsoleDisabled   = errors.New("running statements is disabled on this agent (KARTAL_DATABASE_CONSOLE=false)")
	sessionStart         = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,9})?$`)
)

func (e *Executor) database(ctx context.Context, cmd protocol.Command) (string, error) {
	if cmd.Database == nil {
		return "", errors.New("the command says no database")
	}
	req := *cmd.Database
	if err := req.Check(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	switch req.Op {
	case protocol.DatabaseOverviewOp:
		return e.databaseOverview(ctx, req.DatabaseTarget)
	case protocol.DatabaseReplicationOp:
		return e.databaseReplication(ctx, req.DatabaseTarget)
	case protocol.DatabaseCancel, protocol.DatabaseTerminate:
		if !e.AllowWrite {
			return "", errWriteDisabled
		}
		return e.databaseSignal(ctx, req)
	case protocol.DatabaseQuery:
		if !e.AllowConsole {
			return "", errConsoleDisabled
		}
		return e.databaseQuery(ctx, req)
	}
	return "", fmt.Errorf("unsupported database operation %q", req.Op)
}

// labelledSecret is a Secret that says what it may be used for.
type labelledSecret struct {
	where       string
	annotations map[string]string
	data        map[string]string
}

// readLabelled reads a Secret that carries a label, with the value "true":
// protocol.DatabaseLabel or BucketLabel.
func (e *Executor) readLabelled(ctx context.Context, ns, name, label string) (*labelledSecret, error) {
	if !e.namespaceAllowed(ns) {
		return nil, fmt.Errorf("namespace %q is outside this agent's scope", ns)
	}
	where := "Secret " + ns + "/" + name
	var sec struct {
		Metadata struct {
			Labels      map[string]string `json:"labels"`
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	b, err := e.Kube.GetRaw(ctx, "/api/v1/namespaces/"+kube.Seg(ns)+"/secrets/"+kube.Seg(name), 2<<20)
	switch {
	case kube.IsNotFound(err):
		return nil, fmt.Errorf("%s does not exist", where)
	case kube.IsForbidden(err):
		return nil, fmt.Errorf("the agent may not read %s: give it a Role for that Secret (rbac-databases.yaml)", where)
	case err != nil:
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	if json.Unmarshal(b, &sec) != nil {
		return nil, fmt.Errorf("%s cannot be read", where)
	}
	if sec.Metadata.Labels[label] != "true" {
		return nil, fmt.Errorf("%s is not labelled %s=true: until it is, the agent does not use it", where, label)
	}
	return &labelledSecret{where: where, annotations: sec.Metadata.Annotations, data: sec.Data}, nil
}

// value is what the Secret has under a key.
func (s *labelledSecret) value(key string) (string, error) {
	v, ok := s.data[key]
	if !ok {
		return "", fmt.Errorf("%s has no key %s", s.where, key)
	}
	plain, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return "", fmt.Errorf("%s: the key %s cannot be read", s.where, key)
	}
	return string(plain), nil
}

// databasePassword reads a database's password.
func (e *Executor) databasePassword(ctx context.Context, t protocol.DatabaseTarget) (string, error) {
	s, err := e.readLabelled(ctx, t.Namespace, t.Secret, protocol.DatabaseLabel)
	if err != nil {
		return "", err
	}
	return s.value(t.PasswordKey)
}

// openDatabase signs in to a database.
func (e *Executor) openDatabase(ctx context.Context, t protocol.DatabaseTarget) (*pg.Conn, error) {
	password, err := e.databasePassword(ctx, t)
	if err != nil {
		return nil, err
	}
	c, err := pg.Connect(ctx, pg.Config{Host: t.Service + "." + t.Namespace + ".svc", Port: t.Port, User: t.User, Password: password,
		Database: t.Database, TLS: t.TLS, AppName: "kartal-gozu", Dial: e.DatabaseDial})
	if err != nil {
		if pg.IsCode(err, "28P01") && strings.TrimSpace(password) != password {
			return nil, fmt.Errorf("%w; the Secret's value starts or ends with a space or a line break, which may not be the password's", err)
		}
		return nil, fmt.Errorf("signing in to %s/%s:%d failed: %w", t.Namespace, t.Service, t.Port, err)
	}
	return c, nil
}

// look runs one statement of the agent's own in a transaction that cannot
// write.
func look(ctx context.Context, c *pg.Conn, sql string, args ...string) (*pg.Result, error) {
	if err := c.Exec(ctx, databaseTx); err != nil {
		return nil, err
	}
	res, err := c.Query(ctx, pg.Limits{}, sql, args...)
	if e := c.Exec(ctx, "ROLLBACK"); err == nil {
		err = e
	}
	return res, err
}

// Each statement starts with a comment that names it, for whoever finds it
// in the server's log (and for the servers of the tests and the demo).
const (
	// sqlLag is how many seconds behind a replica is. One that replayed all
	// it received is not behind, as long as it still receives; one that
	// does not is as old as the last transaction it has.
	sqlLag = `case when not pg_is_in_recovery() then null
  when pg_last_wal_receive_lsn() = pg_last_wal_replay_lsn() and exists (select 1 from pg_stat_wal_receiver) then 0
  else extract(epoch from clock_timestamp() - pg_last_xact_replay_timestamp()) end`

	sqlServer = `/* kartal-gozu: server */ select version(), current_setting('server_version_num'), pg_is_in_recovery(),
 extract(epoch from clock_timestamp() - pg_postmaster_start_time()), current_setting('max_connections'), current_user,
 (select rolsuper from pg_roles where rolname = current_user),
 pg_has_role(current_user, 'pg_read_all_stats', 'usage'), pg_has_role(current_user, 'pg_signal_backend', 'usage'),
 ` + sqlLag + `, host(inet_server_addr())`

	sqlReplication = `/* kartal-gozu: replication */ select pg_is_in_recovery(), ` + sqlLag + `, pg_has_role(current_user, 'pg_read_all_stats', 'usage')`

	sqlDatabases = `/* kartal-gozu: databases */ select d.datname,
 case when has_database_privilege(d.oid, 'connect') or pg_has_role(current_user, 'pg_read_all_stats', 'usage') then pg_database_size(d.oid) end,
 s.numbackends, s.xact_commit, s.xact_rollback, s.blks_hit, s.blks_read, s.deadlocks, s.temp_bytes, age(d.datfrozenxid)
 from pg_database d left join pg_stat_database s on s.datid = d.oid where not d.datistemplate order by 2 desc nulls last, 1 limit 200`

	sqlConnections = `/* kartal-gozu: connections */ select coalesce(state, 'unknown'), count(*) from pg_stat_activity
 where backend_type = 'client backend' and pid <> pg_backend_pid() group by 1`

	sqlSessions = `/* kartal-gozu: sessions */ select pid, extract(epoch from backend_start), datname, usename, application_name, host(client_addr),
 state, case when wait_event_type is not null then wait_event_type || ': ' || wait_event end, left(query, 2000),
 extract(epoch from clock_timestamp() - query_start), extract(epoch from clock_timestamp() - xact_start), extract(epoch from clock_timestamp() - state_change),
 case when wait_event_type = 'Lock' then array_to_string(pg_blocking_pids(pid), ',') end
 from pg_stat_activity where backend_type = 'client backend' and pid <> pg_backend_pid()
 order by wait_event_type = 'Lock' desc nulls last, state = 'active' desc nulls last, xact_start nulls last, state_change desc limit 200`

	sqlLocks = `/* kartal-gozu: locks */ select l.pid, l.mode, l.locktype,
 case when l.database = (select oid from pg_database where datname = current_database()) then l.relation::regclass::text end
 from pg_locks l where not l.granted limit 500`

	sqlExtension = `/* kartal-gozu: statements? */ select quote_ident(n.nspname),
 exists (select 1 from pg_attribute a join pg_class c on c.oid = a.attrelid where c.relname = 'pg_stat_statements' and c.relnamespace = n.oid and a.attname = 'total_exec_time')
 from pg_extension e join pg_namespace n on n.oid = e.extnamespace where e.extname = 'pg_stat_statements'`

	// The schema (quoted by the server) and the names of two columns, which
	// changed with version 13, are put in.
	sqlStatements = `/* kartal-gozu: statements */ select s.queryid, left(s.query, 2000), d.datname, r.rolname, s.calls, s.%[2]s, s.%[3]s, s.rows,
 s.shared_blks_hit, s.shared_blks_read from %[1]s.pg_stat_statements s left join pg_database d on d.oid = s.dbid left join pg_roles r on r.oid = s.userid
 where s.query not like '/* kartal-gozu: %%' order by s.%[2]s desc limit 30`

	sqlReplicas = `/* kartal-gozu: replicas */ select application_name, host(client_addr), state, sync_state,
 pg_wal_lsn_diff(case when pg_is_in_recovery() then pg_last_wal_receive_lsn() else pg_current_wal_lsn() end, replay_lsn),
 extract(epoch from replay_lag),
 exists (select 1 from pg_replication_slots s where s.active_pid = pg_stat_replication.pid and s.slot_type = 'logical') from pg_stat_replication order by 1, 2 limit 100`

	sqlSlots = `/* kartal-gozu: slots */ select slot_name, slot_type, active,
 pg_wal_lsn_diff(case when pg_is_in_recovery() then pg_last_wal_receive_lsn() else pg_current_wal_lsn() end, restart_lsn)
 from pg_replication_slots order by 4 desc nulls last limit 100`

	sqlTables = `/* kartal-gozu: tables */ select c.oid::regclass::text, pg_total_relation_size(c.oid), s.n_live_tup, s.n_dead_tup, s.seq_scan, coalesce(s.idx_scan, 0),
 extract(epoch from clock_timestamp() - greatest(s.last_vacuum, s.last_autovacuum))
 from (select oid from pg_class where relkind in ('r', 'm') order by relpages desc limit 20) c join pg_stat_user_tables s on s.relid = c.oid order by 2 desc`

	// Ending a statement or a session tells whose it was, for the audit log.
	sqlCancel = `/* kartal-gozu: cancel */ select pg_cancel_backend(pid), usename, datname, application_name, host(client_addr) from pg_stat_activity
 where pid = $1::text::int and extract(epoch from backend_start)::text = $2 and backend_type = 'client backend' and pid <> pg_backend_pid()`
	sqlTerminate = `/* kartal-gozu: terminate */ select pg_terminate_backend(pid), usename, datname, application_name, host(client_addr) from pg_stat_activity
 where pid = $1::text::int and extract(epoch from backend_start)::text = $2 and backend_type = 'client backend' and pid <> pg_backend_pid()`

	// sqlPowerful tells whether the user can do what a transaction that
	// cannot write does not stop: read or write the server's files, or run
	// programs on it, itself or as a role it is a member of; and whether it
	// can end others' sessions, which such a transaction does not stop
	// either.
	sqlPowerful = `/* kartal-gozu: powerful? */ select exists (select 1 from pg_roles r where (r.rolsuper
 or r.rolname in ('pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files')) and pg_has_role(current_user, r.oid, 'member')),
 pg_has_role(current_user, 'pg_signal_backend', 'member')`
)

// row reads a row's values, which are text or NULL.
type row []*string

func (r row) str(i int) string {
	if i >= len(r) || r[i] == nil {
		return ""
	}
	return *r[i]
}

func (r row) yes(i int) bool { return r.str(i) == "t" }

func (r row) num(i int) int64 {
	n, err := strconv.ParseInt(r.str(i), 10, 64)
	if err != nil {
		// A numeric, such as a difference of positions in the log.
		if f, err := strconv.ParseFloat(r.str(i), 64); err == nil && math.Abs(f) < 1<<62 {
			return int64(f)
		}
	}
	return n
}

func (r row) maybeNum(i int) *int64 {
	if r.str(i) == "" {
		return nil
	}
	n := r.num(i)
	return &n
}

func (r row) real(i int) float64 {
	f, err := strconv.ParseFloat(r.str(i), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return f
}

// maybeSecs is a length of time that may be unknown, never below zero.
func (r row) maybeSecs(i int) *float64 {
	if r.str(i) == "" {
		return nil
	}
	f := max(0, r.real(i))
	return &f
}

// replica is a row of sqlReplicas.
func (r row) replica() protocol.DatabaseReplica {
	return protocol.DatabaseReplica{Name: r.str(0), Client: r.str(1), State: r.str(2), Sync: r.str(3), Bytes: r.maybeNum(4), Lag: r.maybeSecs(5), Logical: r.yes(6)}
}

// databaseReplication tells who follows a server, in as few questions as
// it takes: it is asked every few minutes.
func (e *Executor) databaseReplication(ctx context.Context, t protocol.DatabaseTarget) (string, error) {
	c, err := e.openDatabase(ctx, t)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if _, err := serverMajor(ctx, c); err != nil {
		return "", err
	}
	res, err := look(ctx, c, sqlReplication)
	if err != nil {
		return "", err
	}
	if len(res.Rows) != 1 {
		return "", errors.New("the server says nothing of itself")
	}
	s := row(res.Rows[0])
	out := protocol.DatabaseReplication{Replica: s.yes(0), ReplayLag: s.maybeSecs(1), SeesAll: s.yes(2), Replicas: []protocol.DatabaseReplica{}}
	if res, err = look(ctx, c, sqlReplicas); err != nil {
		return "", err
	}
	for _, r := range res.Rows {
		out.Replicas = append(out.Replicas, row(r).replica())
	}
	return marshal(out)
}

func (e *Executor) databaseOverview(ctx context.Context, t protocol.DatabaseTarget) (string, error) {
	began := time.Now()
	c, err := e.openDatabase(ctx, t)
	if err != nil {
		return "", err
	}
	defer c.Close()
	out := protocol.DatabaseOverview{Encrypted: c.Encrypted(), Connections: map[string]int{}, Databases: []protocol.DatabaseSize{},
		Sessions: []protocol.DatabaseSession{}, Statements: []protocol.DatabaseStatement{}, Replicas: []protocol.DatabaseReplica{},
		Slots: []protocol.DatabaseSlot{}, Tables: []protocol.DatabaseTable{}}
	if out.Major, err = serverMajor(ctx, c); err != nil {
		return "", err
	}
	res, err := look(ctx, c, sqlServer)
	if err != nil {
		return "", err
	}
	if len(res.Rows) != 1 {
		return "", errors.New("the server says nothing of itself")
	}
	s := row(res.Rows[0])
	out.Version, out.Replica, out.Uptime = s.str(0), s.yes(2), s.real(3)
	out.MaxConnections, out.User, out.Superuser = int(s.num(4)), s.str(5), s.yes(6)
	out.SeesAll, out.Signals, out.ReplayLag, out.Address = s.yes(7), s.yes(8), s.maybeSecs(9), s.str(10)

	// A part that fails (a privilege, a lock) leaves the others.
	each := func(part, sql string, f func(row)) {
		if ctx.Err() != nil {
			out.Skipped = append(out.Skipped, part+": the server took too long")
			return
		}
		res, err := look(ctx, c, sql)
		if err != nil {
			out.Skipped = append(out.Skipped, part+": "+err.Error())
			return
		}
		for _, r := range res.Rows {
			f(row(r))
		}
	}
	each("databases", sqlDatabases, func(r row) {
		out.Databases = append(out.Databases, protocol.DatabaseSize{Name: r.str(0), Bytes: r.maybeNum(1), Sessions: int(r.num(2)), Commits: r.num(3),
			Rollbacks: r.num(4), Hit: r.num(5), Read: r.num(6), Deadlocks: r.num(7), TempBytes: r.num(8), XIDAge: r.num(9)})
	})
	each("connections", sqlConnections, func(r row) { out.Connections[r.str(0)] = int(r.num(1)) })
	at := map[int]int{}
	each("sessions", sqlSessions, func(r row) {
		x := protocol.DatabaseSession{PID: int(r.num(0)), Started: r.str(1), Database: r.str(2), User: r.str(3), App: r.str(4), Client: r.str(5),
			State: r.str(6), Wait: r.str(7), Query: pg.MaskSecrets(r.str(8)), QueryAge: r.maybeSecs(9), XactAge: r.maybeSecs(10), StateAge: r.maybeSecs(11)}
		for _, p := range strings.Split(r.str(12), ",") {
			if pid, err := strconv.Atoi(p); err == nil && !slices.Contains(x.BlockedBy, pid) {
				x.BlockedBy = append(x.BlockedBy, pid)
			}
		}
		at[x.PID] = len(out.Sessions)
		out.Sessions = append(out.Sessions, x)
	})
	each("locks", sqlLocks, func(r row) {
		if i, ok := at[int(r.num(0))]; ok {
			what := r.str(3)
			if what == "" {
				what = r.str(2)
			}
			out.Sessions[i].WaitsFor = r.str(1) + " · " + what
		}
	})
	e.databaseStatements(ctx, c, &out)
	each("replicas", sqlReplicas, func(r row) { out.Replicas = append(out.Replicas, r.replica()) })
	each("slots", sqlSlots, func(r row) {
		out.Slots = append(out.Slots, protocol.DatabaseSlot{Name: r.str(0), Type: r.str(1), Active: r.yes(2), Bytes: r.maybeNum(3)})
	})
	each("tables", sqlTables, func(r row) {
		out.Tables = append(out.Tables, protocol.DatabaseTable{Name: r.str(0), Bytes: r.num(1), Live: r.num(2), Dead: r.num(3), SeqScans: r.num(4), IdxScans: r.num(5), Vacuumed: r.maybeSecs(6)})
	})
	out.Millis = time.Since(began).Milliseconds()
	return marshal(out)
}

func (e *Executor) databaseStatements(ctx context.Context, c *pg.Conn, out *protocol.DatabaseOverview) {
	skip := func(err error) { out.Skipped = append(out.Skipped, "statements: "+err.Error()) }
	res, err := look(ctx, c, sqlExtension)
	if err != nil {
		skip(err)
		return
	}
	if len(res.Rows) == 0 {
		out.StatementsOff = "missing"
		return
	}
	ext := row(res.Rows[0])
	total, mean := "total_time", "mean_time"
	if ext.yes(1) {
		total, mean = "total_exec_time", "mean_exec_time"
	}
	res, err = look(ctx, c, fmt.Sprintf(sqlStatements, ext.str(0), total, mean))
	if pg.IsCode(err, "55000") {
		// "pg_stat_statements must be loaded via shared_preload_libraries"
		out.StatementsOff = "unloaded"
		return
	}
	if err != nil {
		skip(err)
		return
	}
	for _, x := range res.Rows {
		r := row(x)
		out.Statements = append(out.Statements, protocol.DatabaseStatement{ID: r.str(0), Query: pg.MaskSecrets(r.str(1)), Database: r.str(2), User: r.str(3),
			Calls: r.num(4), Total: r.real(5), Mean: r.real(6), Rows: r.num(7), Hit: r.num(8), Read: r.num(9)})
	}
}

// serverMajor is the server's major version, one the agent knows how to ask.
func serverMajor(ctx context.Context, c *pg.Conn) (int, error) {
	res, err := look(ctx, c, "/* kartal-gozu: version */ select current_setting('server_version_num')")
	if err != nil {
		return 0, err
	}
	n := 0
	if len(res.Rows) == 1 {
		n = int(row(res.Rows[0]).num(0)) / 10000
	}
	if n < minMajor {
		return 0, fmt.Errorf("PostgreSQL %s is older than %d, the oldest one known here", c.Param("server_version"), minMajor)
	}
	return n, nil
}

func (e *Executor) databaseSignal(ctx context.Context, req protocol.DatabaseRequest) (string, error) {
	if req.PID < 1 || !sessionStart.MatchString(req.Started) {
		return "", errors.New("say which session, by its PID and when it began")
	}
	c, err := e.openDatabase(ctx, req.DatabaseTarget)
	if err != nil {
		return "", err
	}
	defer c.Close()
	sql, done := sqlCancel, "the statement of session %d (%s) was cancelled"
	if req.Op == protocol.DatabaseTerminate {
		sql, done = sqlTerminate, "session %d (%s) was ended"
	}
	res, err := look(ctx, c, sql, strconv.Itoa(req.PID), req.Started)
	if err != nil {
		return "", err
	}
	if len(res.Rows) == 0 {
		return "", fmt.Errorf("session %d has ended already", req.PID)
	}
	r := row(res.Rows[0])
	who := r.str(1) + "@" + r.str(2)
	for _, more := range []string{r.str(3), r.str(4)} {
		if more != "" {
			who += ", " + more
		}
	}
	if !r.yes(0) {
		return "", fmt.Errorf("the server could not signal session %d (%s)", req.PID, who)
	}
	return fmt.Sprintf(done, req.PID, who), nil
}

// reads are the words a statement of the console may start with. That it
// writes nothing is the transaction's to see to; these leave out what is
// not a question at all, such as COPY, SET and DO.
var reads = []string{"select", "with", "table", "values", "show", "explain"}

// firstWord is a statement's first word, past spaces, comments and open
// parentheses.
func firstWord(sql string) string {
	for {
		sql = strings.TrimLeft(sql, " \t\r\n\f(")
		switch {
		case strings.HasPrefix(sql, "--"):
			_, rest, ok := strings.Cut(sql, "\n")
			if !ok {
				return ""
			}
			sql = rest
		case strings.HasPrefix(sql, "/*"):
			// Comments nest in PostgreSQL.
			depth, i := 1, 2
			for depth > 0 && i < len(sql) {
				switch {
				case strings.HasPrefix(sql[i:], "/*"):
					depth, i = depth+1, i+2
				case strings.HasPrefix(sql[i:], "*/"):
					depth, i = depth-1, i+2
				default:
					i++
				}
			}
			sql = sql[i:]
		default:
			i := strings.IndexFunc(sql, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '_' })
			if i < 0 {
				i = len(sql)
			}
			return strings.ToLower(sql[:i])
		}
	}
}

// databaseQuery runs a statement that an admin typed. The user it runs as
// must be no superuser, and one that can neither reach the server's files
// nor run programs on it: a transaction that cannot write stops none of
// those. Nor does it stop pg_terminate_backend, so where this agent may
// change nothing the user must not be able to end sessions; looking for the
// function's name in the statement would miss it spelled another way.
func (e *Executor) databaseQuery(ctx context.Context, req protocol.DatabaseRequest) (string, error) {
	if len(req.SQL) > maxSQL {
		return "", fmt.Errorf("a statement may be up to %d bytes", maxSQL)
	}
	if !slices.Contains(reads, firstWord(req.SQL)) {
		return "", errors.New("only statements that read can be run here: SELECT, WITH, TABLE, VALUES, SHOW and EXPLAIN")
	}
	c, err := e.openDatabase(ctx, req.DatabaseTarget)
	if err != nil {
		return "", err
	}
	defer c.Close()
	res, err := look(ctx, c, sqlPowerful)
	if err != nil {
		return "", err
	}
	if len(res.Rows) != 1 || row(res.Rows[0]).str(0) != "f" {
		return "", errors.New("the console does not run as a superuser, or as a user that can reach the server's files or run programs: " +
			"set the database up with a user of its own (the README says how)")
	}
	if !e.AllowWrite && row(res.Rows[0]).str(1) != "f" {
		return "", errors.New("this agent may change nothing (KARTAL_ALLOW_WRITE=false), and the database's user can end sessions: " +
			"take the role pg_signal_backend from it to use the console")
	}
	if err := c.Exec(ctx, consoleTx); err != nil {
		return "", err
	}
	began := time.Now()
	res, err = c.Query(ctx, pg.Limits{Rows: maxConsoleRows, Bytes: maxConsoleBytes}, req.SQL)
	took := time.Since(began).Milliseconds()
	if err != nil {
		return "", err
	}
	// Whatever the statement did to the transaction, it ends here, and the
	// connection with it.
	_ = c.Exec(ctx, "ROLLBACK")
	out := protocol.DatabaseRows{Columns: res.Columns, Rows: res.Rows, Truncated: res.Truncated, Millis: took}
	if out.Columns == nil {
		out.Columns = []string{}
	}
	if out.Rows == nil {
		out.Rows = [][]*string{}
	}
	return marshal(out)
}
