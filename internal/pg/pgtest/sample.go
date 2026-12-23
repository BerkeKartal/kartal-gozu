package pgtest

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Sample answers what the agent asks a PostgreSQL server, as one that a
// web shop keeps busy would: a session that holds others up, one that
// forgot its transaction, a replica a little behind, a slot nobody reads.
// It knows the agent's statements by the comments they start with.
type Sample struct {
	// Major is its version; 17 when zero.
	Major int
	// Superuser has the user be one, which the console refuses.
	Superuser bool
	// NoSignal has the user be one that cannot end others' sessions.
	NoSignal bool
	// NoStatements leaves pg_stat_statements out.
	NoStatements bool
	// NoReplica leaves the replica out, and Lag is how many seconds behind
	// it is; 1.42 when zero.
	NoReplica bool
	Lag       float64

	mu   sync.Mutex
	gone map[string]bool
}

// SampleSecret is a password in one of the sample's statements, which must
// not leave the cluster.
const SampleSecret = "typed-" + "into-psql-0123"

// SampleStarted is when the sample's sessions began, by PID: PostgreSQL
// says it with microseconds.
func SampleStarted(pid int) string {
	return fmt.Sprintf("17664%05d.%06d", pid*7%100000, pid*37%1000000)
}

type sampleSession struct {
	pid                                       int
	db, user, app, client, state, wait, query string
	queryAge, xactAge, stateAge               float64
	blockedBy, mode, lockOn                   string
}

var sampleSessions = []sampleSession{
	{4711, "shop", "shop_app", "orders-api", "10.1.4.12", "active", "Lock: transactionid", "UPDATE stock SET reserved = reserved + 1 WHERE sku = 'KG-1042'", 42.7, 43.1, 42.7, "4702", "ShareLock", "transactionid"},
	{4715, "shop", "shop_app", "orders-api", "10.1.4.13", "active", "Lock: tuple", "UPDATE stock SET reserved = reserved + 3 WHERE sku = 'KG-1042'", 31.2, 31.4, 31.2, "4711", "ExclusiveLock", "stock"},
	{4702, "shop", "shop_app", "orders-worker", "10.1.7.4", "idle in transaction", "Client: ClientRead", "UPDATE stock SET reserved = reserved - 1 WHERE sku = 'KG-1042'", 412.5, 415.9, 412.2, "", "", ""},
	{4688, "shop", "reporting", "metabase", "10.1.9.21", "active", "IO: DataFileRead", "SELECT date_trunc('day', created_at), sum(total) FROM orders WHERE created_at > '2026-01-01' GROUP BY 1 ORDER BY 1", 187.4, 187.4, 187.4, "", "", ""},
	{4730, "shop", "shop_app", "web", "10.1.2.7", "active", "", "SELECT * FROM products WHERE category_id = 17 ORDER BY rank LIMIT 24", 0.004, 0.004, 0.004, "", "", ""},
	{4731, "shop", "shop_app", "web", "10.1.2.8", "idle", "Client: ClientRead", "COMMIT", 1.8, -1, 1.8, "", "", ""},
	{4732, "shop", "shop_app", "web", "10.1.2.9", "idle", "Client: ClientRead", "SELECT id, name, price FROM products WHERE id = 5521", 3.3, -1, 3.3, "", "", ""},
	{4740, "accounts", "accounts_app", "accounts-api", "10.1.5.3", "idle", "Client: ClientRead", "SELECT 1", 12.6, -1, 12.6, "", "", ""},
}

func (s *Sample) sessions() []sampleSession {
	var out []sampleSession
	for _, x := range sampleSessions {
		if s.gone["terminate"+strconv.Itoa(x.pid)] {
			continue
		}
		if s.gone["cancel"+strconv.Itoa(x.pid)] && x.state == "active" {
			x.state, x.wait, x.blockedBy, x.xactAge = "idle", "Client: ClientRead", "", -1
		}
		out = append(out, x)
	}
	// Who waits for a session that is gone has been let through.
	for i := range out {
		held := false
		for _, y := range out {
			held = held || strconv.Itoa(y.pid) == out[i].blockedBy && (y.state != "idle")
		}
		if out[i].blockedBy != "" && !held {
			out[i].state, out[i].wait, out[i].blockedBy, out[i].query, out[i].xactAge = "idle", "Client: ClientRead", "", "COMMIT", -1
		}
	}
	return out
}

func num(f float64) any {
	if f < 0 {
		return nil
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func maybe(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Answer is the Server's.
func (s *Sample) Answer(sql string, args []string, simple bool) Reply {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone == nil {
		s.gone = map[string]bool{}
	}
	major := s.Major
	if major == 0 {
		major = 17
	}
	if simple {
		return Reply{Tag: strings.ToUpper(strings.SplitN(sql, " ", 2)[0])}
	}
	tag := ""
	if rest, ok := strings.CutPrefix(sql, "/* kartal-gozu: "); ok {
		tag, _, _ = strings.Cut(rest, " */")
	}
	rows := func(n int, rows ...[]any) Reply {
		cols := make([]string, n)
		for i := range cols {
			cols[i] = "c" + strconv.Itoa(i)
		}
		return Reply{Columns: cols, Rows: rows, Tag: "SELECT " + strconv.Itoa(len(rows))}
	}
	yes := func(b bool) any {
		if b {
			return "t"
		}
		return "f"
	}
	version := strconv.Itoa(major) + "0006"
	switch tag {
	case "version":
		return rows(1, []any{version})
	case "server":
		return rows(11, []any{fmt.Sprintf("PostgreSQL %d.6 on x86_64-pc-linux-musl, compiled by gcc (Alpine 14.2.0) 14.2.0, 64-bit", major), version, "f",
			"1908044.318", "200", "kartal", yes(s.Superuser), "t", yes(!s.NoSignal), nil, "10.1.6.1"})
	case "replication":
		return rows(3, []any{"f", nil, "t"})
	case "databases":
		return rows(10,
			[]any{"shop", "48318382080", "31", "981223451", "20114", "88120334521", "912003412", "3", "734003200", "184220110"},
			[]any{"accounts", "2147483648", "6", "88211034", "310", "9120334521", "12003412", "0", "0", "91220110"},
			[]any{"postgres", "7864320", "1", "120334", "12", "6120334", "4120", "0", "0", "91220110"})
	case "connections":
		n := map[string]int{"idle": 21}
		for _, x := range s.sessions() {
			n[x.state]++
		}
		r := rows(2)
		for state, c := range n {
			r.Rows = append(r.Rows, []any{state, strconv.Itoa(c)})
		}
		return r
	case "sessions":
		r := rows(13)
		for _, x := range s.sessions() {
			r.Rows = append(r.Rows, []any{strconv.Itoa(x.pid), SampleStarted(x.pid), x.db, x.user, x.app, x.client, x.state, maybe(x.wait), x.query,
				num(x.queryAge), num(x.xactAge), num(x.stateAge), maybe(x.blockedBy)})
		}
		return r
	case "locks":
		r := rows(4)
		for _, x := range s.sessions() {
			if x.blockedBy == "" {
				continue
			}
			rel := maybe(x.lockOn)
			if x.lockOn == "transactionid" {
				rel = nil
			}
			r.Rows = append(r.Rows, []any{strconv.Itoa(x.pid), x.mode, "transactionid", rel})
		}
		return r
	case "statements?":
		if s.NoStatements {
			return rows(2)
		}
		return rows(2, []any{"public", yes(major >= 13)})
	case "statements":
		if strings.Contains(sql, "total_exec_time") != (major >= 13) {
			return Reply{Error: "column s.total_time does not exist", Code: "42703"}
		}
		return rows(10,
			[]any{"-4812093311", "SELECT date_trunc($1, created_at), sum(total) FROM orders WHERE created_at > $2 GROUP BY 1 ORDER BY 1", "shop", "reporting", "1204", "48211033.2", "40042.3", "433440", "88120334", "91200341"},
			[]any{"733110923", "SELECT * FROM products WHERE category_id = $1 ORDER BY rank LIMIT $2", "shop", "shop_app", "18220341", "31220110.9", "1.71", "437288184", "912033412", "120334"},
			[]any{"99120334", "UPDATE stock SET reserved = reserved + $1 WHERE sku = $2", "shop", "shop_app", "912203", "12033110.4", "13.19", "912203", "9120334", "12033"},
			[]any{"-120391", "SELECT id, name, price FROM products WHERE id = $1", "shop", "shop_app", "98120334", "4120334.7", "0.04", "98120334", "392481336", "2203"},
			[]any{"5512093", "INSERT INTO audit (account_id, action, at) VALUES ($1, $2, now())", "accounts", "accounts_app", "4120334", "912033.1", "0.22", "4120334", "16481336", "9120"},
			[]any{"77120", "CREATE ROLE reporting LOGIN PASSWORD '" + SampleSecret + "'", "postgres", "postgres", "1", "14.2", "14.2", "0", "18", "6"})
	case "replicas":
		if s.NoReplica {
			return rows(7)
		}
		lag, behind := s.Lag, "18874368"
		if lag == 0 {
			lag = 1.42
		} else {
			behind = "2684354560"
		}
		return rows(7, []any{"shop-replica-1", "10.1.6.2", "streaming", "async", behind, num(lag), "f"})
	case "slots":
		return rows(4, []any{"old_export", "logical", "f", "21474836480"}, []any{"shop_replica_1", "physical", "t", "18874368"})
	case "tables":
		return rows(7,
			[]any{"orders", "21474836480", "88120334", "1203341", "1204", "912033412", "86400"},
			[]any{"order_lines", "17179869184", "301203341", "88120", "3", "88120334", "43200"},
			[]any{"stock", "1288490188", "412033", "2912033", "912", "18220341", nil},
			[]any{"products", "644245094", "120334", "1203", "88", "98120334", "7200"})
	case "cancel", "terminate":
		for _, x := range s.sessions() {
			if len(args) == 2 && args[0] == strconv.Itoa(x.pid) && args[1] == SampleStarted(x.pid) {
				s.gone[tag+args[0]] = true
				return rows(5, []any{"t", x.user, x.db, x.app, x.client})
			}
		}
		return rows(5)
	case "powerful?":
		return rows(2, []any{yes(s.Superuser), yes(!s.NoSignal)})
	}
	return Reply{Columns: []string{"id", "customer", "total", "shipped_at"}, Tag: "SELECT 4", Rows: [][]any{
		{"88120331", "4411", "129.90", time.Now().UTC().Add(-3 * time.Hour).Format("2006-01-02 15:04:05")},
		{"88120332", "1208", "1840.00", time.Now().UTC().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")},
		{"88120333", "9917", "45.50", nil},
		{"88120334", "4411", "12.00", nil}}}
}
