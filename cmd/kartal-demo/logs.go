package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/logship"
	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
)

// demoLogs runs a log store with the made-up pods' lines, and those of two
// servers outside the clusters: six hours of them, with an incident two
// hours ago, then more every second, sent the way kartal-logship sends
// them. It returns the store's admin API and secret.
func demoLogs(ctx context.Context, dir string, teams int, log *slog.Logger) (adminURL, secret string, stop func(), err error) {
	store, err := logstore.Open(dir, logstore.Options{FlushAfter: 5 * time.Second})
	if err != nil {
		return "", "", nil, err
	}
	secret = randomToken()
	prodToken, legacyToken := randomToken(), randomToken()
	tokens := map[string]string{prodToken: "production", legacyToken: "legacy"}
	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		store.Close()
		return "", "", nil, err
	}
	pushLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		adminLn.Close()
		store.Close()
		return "", "", nil, err
	}
	admin := &http.Server{Handler: logstore.Admin(store, secret), ReadHeaderTimeout: 10 * time.Second}
	push := &http.Server{Handler: logstore.Ingest(store, tokens, log), ReadHeaderTimeout: 10 * time.Second}
	go admin.Serve(adminLn)
	go push.Serve(pushLn)

	streams := demoStreams(teams)
	if st := store.Stats(); st.Lines == 0 {
		backfillLogs(store, streams, time.Now())
	}
	go func() {
		rnd := rand.New(rand.NewPCG(7, 11))
		client := &http.Client{Timeout: 10 * time.Second}
		senders := map[string]*logship.Sender{
			"production": {URL: "http://" + pushLn.Addr().String(), Token: prodToken, HTTP: client, UserAgent: "kartal-logship/demo"},
			"legacy":     {URL: "http://" + pushLn.Addr().String(), Token: legacyToken, HTTP: client, UserAgent: "kartal-logship/demo"},
		}
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		flush := time.NewTicker(time.Second)
		defer flush.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-flush.C:
				store.Flush(false)
			case now := <-tick.C:
				batches := map[string]*logship.Batch{}
				for _, s := range streams {
					for n := s.lines(rnd, now, false); n > 0; n-- {
						text, stderr := s.say(rnd, now)
						b := batches[s.source]
						if b == nil {
							b = &logship.Batch{Streams: map[string]*logship.Stream{}}
							batches[s.source] = b
						}
						st := b.Streams[s.key]
						if st == nil {
							st = &logship.Stream{Labels: s.labels}
							b.Streams[s.key] = st
						}
						at := now.Add(-time.Duration(rnd.IntN(900)) * time.Millisecond)
						st.Entries = append(st.Entries, logship.Entry{Time: at.UnixNano(), Text: text, Stderr: stderr})
						b.Lines++
					}
				}
				for source, b := range batches {
					if err := senders[source].Send(ctx, b); err != nil && ctx.Err() == nil {
						log.Warn("demo logs", "err", err)
					}
				}
			}
		}
	}()
	stop = func() {
		admin.Close()
		push.Close()
		store.Close()
	}
	return "http://" + adminLn.Addr().String(), secret, stop, nil
}

// demoStream is one container of a made-up pod, or one file of a server,
// and what it says.
type demoStream struct {
	source, key string
	labels      map[string]string
	kind        string
	rate        float64 // lines a second
	broken      bool
}

func demoStreams(teams int) []*demoStream {
	var out []*demoStream
	pod := func(ns, name, container, workload, node, kind string, rate float64, broken bool) {
		out = append(out, &demoStream{source: "production", key: ns + "/" + name + "/" + container, kind: kind, rate: rate, broken: broken,
			labels: map[string]string{"namespace": ns, "pod": name, "container": container, "workload": workload, "node": node}})
	}
	pod("demo", "api-7c9f-abcde", "app", "Deployment/api", "worker1", "goapi", 0.3, true)
	for i := 1; i <= teams; i++ {
		ns := fmt.Sprintf("team-%02d", i)
		for r := 1; r <= 3; r++ {
			node := []string{"cp1", "worker1"}[r%2]
			if i%2 == 0 {
				node = "worker1"
			}
			name := fmt.Sprintf("web-5d8c-%02d%d", i, r)
			pod(ns, name, "web", "Deployment/web", node, "web", 0.6, i%3 == 0 && r == 3)
			pod(ns, name, "proxy", "Deployment/web", node, "proxy", 0.4, false)
		}
		if i == 4 {
			pod(ns, "postgres-0", "postgres", "StatefulSet/postgres", "worker1", "postgres", 0.1, false)
		}
	}
	pod("traefik", "traefik-6d4b-1", "traefik", "Deployment/traefik", "worker1", "traefik", 1.2, false)
	pod("traefik", "traefik-6d4b-2", "traefik", "Deployment/traefik", "cp1", "traefik", 1.2, false)
	for _, host := range []string{"app1", "app2"} {
		out = append(out, &demoStream{source: "legacy", key: host, kind: "jboss", rate: 0.5, broken: host == "app2",
			labels: map[string]string{"host": host, "file": "/opt/jboss/server/default/log/server.log"}})
	}
	return out
}

// incident is when team-03's database went away for a quarter of an hour.
func incident(t time.Time, now time.Time) bool {
	start := now.Add(-2 * time.Hour).Truncate(time.Minute)
	return !t.Before(start) && t.Before(start.Add(15*time.Minute))
}

// lines is how many lines a stream writes in a second.
func (s *demoStream) lines(rnd *rand.Rand, t time.Time, backfill bool) int {
	rate := s.rate
	if backfill {
		rate /= 4
	}
	if s.broken {
		rate *= 1.5
	}
	if incident(t, time.Now()) && (s.labels["namespace"] == "team-03" || s.labels["namespace"] == "traefik") {
		rate *= 8
	}
	n := int(rate)
	if rnd.Float64() < rate-float64(n) {
		n++
	}
	return n
}

var (
	paths   = []string{"/api/orders", "/api/orders/%d", "/api/cart", "/api/products/%d", "/", "/static/app.js", "/healthz", "/api/login"}
	users   = []string{"ayse", "mehmet", "zeynep", "can", "elif"}
	clients = []string{"10.1.0.%d", "10.2.4.%d", "192.168.10.%d"}
)

// say is a line of a stream at a time, and whether it went to stderr.
func (s *demoStream) say(rnd *rand.Rand, t time.Time) (string, bool) {
	trouble := s.broken && rnd.Float64() < 0.35 || incident(t, time.Now()) && s.labels["namespace"] == "team-03" && rnd.Float64() < 0.6
	path := paths[rnd.IntN(len(paths))]
	if strings.Contains(path, "%d") {
		path = fmt.Sprintf(path, rnd.IntN(9000)+1000)
	}
	ms := rnd.IntN(120) + 3
	switch s.kind {
	case "web":
		switch {
		case trouble && rnd.Float64() < 0.5:
			return fmt.Sprintf("%s ERROR [http-nio-8080-exec-%d] o.a.c.c.C.[dispatcherServlet] Servlet.service() threw exception\n"+
				"org.springframework.dao.DataAccessResourceFailureException: Unable to acquire JDBC Connection\n"+
				"\tat org.springframework.jdbc.datasource.DataSourceUtils.getConnection(DataSourceUtils.java:84)\n"+
				"\tat com.example.shop.OrderRepository.find(OrderRepository.java:%d)\n"+
				"Caused by: java.net.ConnectException: Connection refused (Connection refused)\n"+
				"\t... 41 more", t.UTC().Format("2006-01-02 15:04:05.000"), rnd.IntN(20)+1, rnd.IntN(200)+20), true
		case trouble:
			return fmt.Sprintf(`{"level":"error","ts":"%s","msg":"request failed","path":%q,"status":500,"duration_ms":%d,"error":"connection refused to db:5432","user":%q}`,
				t.UTC().Format(time.RFC3339Nano), path, ms*20, users[rnd.IntN(len(users))]), false
		case rnd.Float64() < 0.08:
			return fmt.Sprintf(`{"level":"warn","ts":"%s","msg":"slow request","path":%q,"status":200,"duration_ms":%d,"user":%q}`,
				t.UTC().Format(time.RFC3339Nano), path, 1200+rnd.IntN(3000), users[rnd.IntN(len(users))]), false
		default:
			status := []int{200, 200, 200, 201, 204, 304, 404}[rnd.IntN(7)]
			return fmt.Sprintf(`{"level":"info","ts":"%s","msg":"request","method":"%s","path":%q,"status":%d,"duration_ms":%d,"user":%q}`,
				t.UTC().Format(time.RFC3339Nano), []string{"GET", "GET", "GET", "POST"}[rnd.IntN(4)], path, status, ms, users[rnd.IntN(len(users))]), false
		}
	case "proxy":
		status := 200
		if trouble {
			status = 502
		}
		return fmt.Sprintf(`%s - - [%s] "GET %s HTTP/1.1" %d %d "-" "Mozilla/5.0" rt=%.3f`, fmt.Sprintf(clients[rnd.IntN(3)], rnd.IntN(250)+1),
			t.UTC().Format("02/Jan/2006:15:04:05 -0700"), path, status, rnd.IntN(9000)+200, float64(ms)/1000), false
	case "traefik":
		status := []int{200, 200, 200, 200, 301, 404}[rnd.IntN(6)]
		ns := fmt.Sprintf("team-%02d", rnd.IntN(6)+1)
		if incident(t, time.Now()) && rnd.Float64() < 0.5 {
			ns, status = "team-03", 502
		}
		return fmt.Sprintf(`%s - - [%s] "GET %s HTTP/2.0" %d %d "-" "-" %d "%s-web-websecure@kubernetescrd" "http://10.1.3.%d:8080" %dms`,
			fmt.Sprintf(clients[rnd.IntN(3)], rnd.IntN(250)+1), t.UTC().Format("02/Jan/2006:15:04:05 -0700"), path, status, rnd.IntN(9000)+200,
			rnd.IntN(90000), ns, rnd.IntN(3)+1, ms), false
	case "postgres":
		if rnd.Float64() < 0.1 {
			return fmt.Sprintf("%s UTC [%d] LOG:  checkpoint complete: wrote %d buffers (%.1f%%); 0 WAL file(s) added, 0 removed, 1 recycled",
				t.UTC().Format("2006-01-02 15:04:05.000"), rnd.IntN(900)+100, rnd.IntN(4000), rnd.Float64()*10), true
		}
		if incident(t, time.Now()) {
			return fmt.Sprintf("%s UTC [%d] FATAL:  remaining connection slots are reserved for non-replication superuser connections",
				t.UTC().Format("2006-01-02 15:04:05.000"), rnd.IntN(900)+100), true
		}
		return fmt.Sprintf("%s UTC [%d] LOG:  duration: %d.%03d ms  statement: SELECT * FROM orders WHERE id = %d",
			t.UTC().Format("2006-01-02 15:04:05.000"), rnd.IntN(900)+100, rnd.IntN(40), rnd.IntN(1000), rnd.IntN(90000)), true
	case "goapi":
		if rnd.Float64() < 0.5 {
			return "panic: cannot reach db:5432: dial tcp 10.96.0.20:5432: connect: connection refused\n\ngoroutine 1 [running]:\n" +
				"main.connect(...)\n\t/src/db.go:41 +0x1c5\nmain.main()\n\t/src/main.go:22 +0x6b", true
		}
		return fmt.Sprintf("time=%s level=INFO msg=\"starting\" version=abc123 listen=:8080", t.UTC().Format(time.RFC3339)), false
	case "jboss":
		local := t.In(time.FixedZone("TRT", 3*3600)).Format("2006-01-02 15:04:05,000")
		switch {
		case trouble && rnd.Float64() < 0.4:
			return local + " ERROR [org.jboss.resource.connectionmanager.JBossManagedConnectionPool] Throwable while attempting to get a new connection\n" +
				"org.jboss.resource.JBossResourceException: Could not create connection; - nested throwable: (java.sql.SQLException: ORA-12541: TNS:no listener)\n" +
				"\tat org.jboss.resource.adapter.jdbc.local.LocalManagedConnectionFactory.createManagedConnection(LocalManagedConnectionFactory.java:179)\n" +
				"\t... 27 more", false
		case rnd.Float64() < 0.1:
			return local + fmt.Sprintf(" WARN  [org.jboss.ejb.plugins.LogInterceptor] TransactionRolledbackLocalException in method: public abstract void Order.save(), causedBy: id=%d", rnd.IntN(90000)), false
		default:
			return local + fmt.Sprintf(" INFO  [STDOUT] [%s] istek tamamlandi: %s %dms", users[rnd.IntN(len(users))], path, ms), false
		}
	}
	return "hello", false
}

// backfillLogs writes six hours of lines straight into the store.
func backfillLogs(store *logstore.Store, streams []*demoStream, now time.Time) {
	rnd := rand.New(rand.NewPCG(3, 5))
	from := now.Add(-6 * time.Hour)
	for _, s := range streams {
		var entries []logstore.Entry
		for t := from; t.Before(now); t = t.Add(time.Second) {
			for n := s.lines(rnd, t, true); n > 0; n-- {
				text, stderr := s.say(rnd, t)
				at := t.Add(time.Duration(rnd.IntN(1000)) * time.Millisecond)
				entries = append(entries, logstore.Entry{Time: at.UnixNano(), Level: logstore.DetectLevel(text), Stderr: stderr, Text: text})
			}
		}
		var l logstore.Labels
		for k, v := range s.labels {
			switch k {
			case "namespace":
				l.Namespace = v
			case "pod":
				l.Pod = v
			case "container":
				l.Container = v
			case "workload":
				l.Workload = v
			case "node":
				l.Node = v
			case "host":
				l.Host = v
			case "file":
				l.File = v
			}
		}
		store.Append(s.source, []logstore.Push{{Labels: l, Entries: entries}})
	}
	store.Flush(true)
}
