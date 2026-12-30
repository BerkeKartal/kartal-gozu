// Command kartal-demo runs a Kartal Gözü server together with agents that
// watch made-up clusters, so the web UI can be tried without Kubernetes:
//
//	go run ./cmd/kartal-demo
//
// and open http://127.0.0.1:8080/. The data is made up: actions answer as if
// they worked, and the usage charts start with six hours of invented history.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/accounts"
	"github.com/BerkeKartal/kartal-gozu/internal/agent"
	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/api"
	"github.com/BerkeKartal/kartal-gozu/internal/appmetrics"
	"github.com/BerkeKartal/kartal-gozu/internal/apptarget"
	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/buckets"
	"github.com/BerkeKartal/kartal-gozu/internal/collect"
	"github.com/BerkeKartal/kartal-gozu/internal/dashboard"
	"github.com/BerkeKartal/kartal-gozu/internal/datasource"
	"github.com/BerkeKartal/kartal-gozu/internal/dbtarget"
	"github.com/BerkeKartal/kartal-gozu/internal/fakees"
	"github.com/BerkeKartal/kartal-gozu/internal/fakekube"
	"github.com/BerkeKartal/kartal-gozu/internal/history"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/ldap"
	"github.com/BerkeKartal/kartal-gozu/internal/logging"
	"github.com/BerkeKartal/kartal-gozu/internal/logwatch"
	"github.com/BerkeKartal/kartal-gozu/internal/promtext"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/silence"
	"github.com/BerkeKartal/kartal-gozu/internal/sizing"
	"github.com/BerkeKartal/kartal-gozu/internal/slo"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
	"github.com/BerkeKartal/kartal-gozu/internal/suppress"
	"github.com/BerkeKartal/kartal-gozu/internal/tsdb"
	"github.com/BerkeKartal/kartal-gozu/internal/uptime"
)

// agentVersion is the version the demo's agents say they are: the last
// cluster's agent was not upgraded with the server.
func agentVersion(i, n int) string {
	if i == n-1 {
		return "demo-previous"
	}
	return "demo"
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "address to serve the UI and API on")
	adminToken := flag.String("admin-token", "", "token to sign in with; empty leaves the demo open")
	namespaces := flag.Int("namespaces", 14, "generated namespaces (3 pods each) in the \"production\" cluster; raise it to try a big cluster")
	withLDAP := flag.Bool("ldap", false, "sign in with a built-in directory: ayse (admin), mehmet (operator in the team-0* namespaces), zeynep (viewer); the password is demo")
	dataDir := flag.String("data", "", "directory of the metric store and the image registry; empty uses a temporary one, removed on exit")
	withRegistry := flag.Bool("registry", true, "run an image registry with made-up images next to the demo; docker push and pull need -admin-token or -ldap")
	flag.Parse()
	log := logging.New("warn")
	if err := run(*listen, *adminToken, max(*namespaces, 0), *withLDAP, *withRegistry, *dataDir, log); err != nil {
		log.Error("demo stopped", "err", err)
		os.Exit(1)
	}
}

type demoCluster struct {
	name string
	kube *fakekube.Server
}

func run(listen, adminToken string, namespaces int, withLDAP, withRegistry bool, dataDir string, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	clusters := []demoCluster{
		{"production", &fakekube.Server{Extra: namespaces, TellsBackups: true, Live: true, NetCheckDelay: 4 * time.Second, Network: true, SecurityScans: true}},
		// Staging runs release candidates of every other team's app.
		{"staging", &fakekube.Server{Extra: 4, NoMetrics: true, Variant: "-rc1", SecurityScans: true}},
	}
	// "lab" has no agent, to show how a cluster that never connected looks.
	st := store.New("production", "staging", "lab")
	tokens := map[string]string{}
	for i, c := range clusters {
		tokens[fmt.Sprintf("demo-agent-token-%02d", i)] = c.name
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	serverURL := "http://" + ln.Addr().String()
	hist := history.New()
	usage := sizing.New()
	// Until e-mail is set up on the Alerts page (the demo keeps it in memory),
	// the demo's problems are only shown there.
	email := alert.NewSwitchable("email")
	alerts := alert.NewManager(30*time.Second, log, email)
	// Critical problems are told sooner, as a server may be set up to.
	alerts.AfterCritical = 10 * time.Second
	keeper := settings.NewKeeper(ctx, settings.Memory{}, log)
	silences := silence.New(keeper)
	alerts.Silenced = func(a alert.Alert, now time.Time) bool {
		return silences.Covers(a.Cluster, a.Kind, a.Namespace, a.Object, now)
	}
	checks := uptime.New(keeper, alerts, log)
	if err := demoChecks(ctx, keeper); err != nil {
		return err
	}
	watches := appmetrics.New(keeper, alerts, log)
	watches.Every = 10 * time.Second
	if err := demoWatches(ctx, keeper); err != nil {
		return err
	}
	if err := demoCollect(ctx, keeper); err != nil {
		return err
	}
	traefik := newDemoTraefik(time.Now())
	db, temporary, err := demoStore(&dataDir, keeper, traefik)
	if temporary {
		defer os.RemoveAll(dataDir)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	collector := collect.New(keeper, db, dataDir, log)
	dataSources := datasource.NewManager(keeper)
	// The demo counts its log rules more often than a server does.
	logRules := logwatch.New(keeper, dataSources, alerts, log)
	logRules.Every = 20 * time.Second
	slos := slo.New(keeper, dataSources, db, alerts, log)
	slos.Every = 20 * time.Second
	cfg := api.Config{
		AgentTokens:    tokens,
		AdminToken:     adminToken,
		StaleAfter:     time.Minute,
		MaxPollWait:    20 * time.Second,
		CommandTimeout: 18 * time.Second,
		Alerts:         alerts,
		Mail:           settings.NewMail(keeper, email, nil),
		Checks:         checks,
		Watches:        watches,
		History:        hist,
		Sizing:         usage,
		Collect:        collector,
		DataSources:    dataSources,
		Dashboards:     dashboard.New(keeper),
		Silences:       silences,
		Suppressions:   suppress.New(keeper),
		AppTargets:     apptarget.New(keeper),
		Settings:       keeper,
		Databases:      dbtarget.New(keeper),
		Buckets:        buckets.New(keeper),
		// The clusters are scanned for security once they are up, then daily.
		SecurityScanEvery: 24 * time.Hour,
		LogRules:          logRules,
		SLOs:              slos,
		// The browser looks up what is newer: Kartal Gözü's commits, and the
		// vulnerabilities of the made-up clusters' Kubernetes.
		Version:        "demo",
		UpdateRepo:     "BerkeKartal/kartal-gozu",
		VersionLookups: true,
	}
	selfToken := adminToken
	if withLDAP || adminToken != "" {
		// Users admins add in the UI, signing in next to the directory.
		var fixed []auth.User
		if adminToken != "" {
			fixed = append(fixed, auth.User{Name: "admin", Role: auth.Admin})
		}
		cfg.Accounts = accounts.New(keeper, fixed)
		cfg.Login = auth.Chain{cfg.Accounts}
	}
	if withLDAP {
		login, err := demoDirectory()
		if err != nil {
			return err
		}
		// Groups of the admin panel reach directory users too.
		login.Extra = cfg.Accounts.GroupGrants
		for _, r := range login.Rules {
			cfg.DirectoryRules = append(cfg.DirectoryRules, r.Group+" => "+r.Grant.String())
		}
		cfg.Login = auth.Chain{cfg.Accounts, login}
		cfg.Directory = true
		// Signing in is needed then; the Prometheus source that is the demo
		// server itself gets a token of its own, an admin's of everything,
		// as the metrics are only theirs.
		if adminToken == "" {
			selfToken = randomToken()
			cfg.Users = map[string]auth.User{selfToken: {Name: "prometheus-source", Role: auth.Admin}}
		}
	}
	registryNote := ""
	if withRegistry {
		secret := randomToken()
		adminURL, public, stopRegistry, err := demoRegistry(ctx, filepath.Join(dataDir, "registry"), serverURL, secret, log)
		if err != nil {
			return err
		}
		defer stopRegistry()
		cfg.RegistryURL, cfg.RegistrySecret, cfg.RegistryPublic = adminURL, secret, public
		registryNote = "Its image registry: docker login " + public + "\n"
		// People with roles in its projects, for the projects' members.
		if cfg.Accounts != nil {
			if err := seedRegistryPeople(ctx, cfg.Accounts); err != nil {
				return err
			}
		}
	}
	// The pods' logs, and two servers' outside the clusters.
	logsURL, logsSecret, stopLogs, err := demoLogs(ctx, filepath.Join(dataDir, "logs"), namespaces, log)
	if err != nil {
		return err
	}
	defer stopLogs()
	cfg.LogsURL, cfg.LogsSecret = logsURL, logsSecret
	server := api.New(cfg, st, log)
	go backfill(ctx, st, hist, usage, "production")
	srv := &http.Server{
		Handler:           logging.Requests(log, server),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go srv.Serve(ln)
	go server.Watch(ctx)
	checks.Start(ctx)
	watches.Start(ctx)
	go db.Run(ctx, time.Minute, func(err error) { log.Warn("writing the metric store", "err", err) })
	collector.Start(ctx)
	// An Elasticsearch with the web apps' logs, which only the production
	// cluster's agent may reach.
	esURL, err := serveFakeES(ctx)
	if err != nil {
		return err
	}
	esAllowed, err := agent.ParseDataSourceURLs([]string{esURL})
	if err != nil {
		return err
	}
	esID, err := demoDataSources(ctx, keeper, serverURL, esURL, selfToken)
	if err != nil {
		return err
	}
	if err := demoDashboard(ctx, cfg.Dashboards, esID); err != nil {
		return err
	}
	// A web app made weak on purpose, which every agent scans wherever it is
	// told to: the demo reaches nothing outside.
	weakApp, err := serveWeakApp(ctx)
	if err != nil {
		return err
	}
	if err := demoAppTarget(ctx, cfg.AppTargets); err != nil {
		return err
	}
	if err := demoDatabases(ctx, keeper, cfg.Databases, clusters[0].kube); err != nil {
		return err
	}
	databases := databaseDialer()
	if err := demoBucketModule(ctx, keeper, cfg.Buckets, clusters[0].kube); err != nil {
		return err
	}
	bucketHTTP := newDemoBuckets(ctx).client()
	// Two log rules: team-03's app fails a share of its requests, and
	// nothing times out.
	for _, r := range []settings.LogRule{
		{Name: "Web app errors", Source: esID, Query: "log.level:ERROR", Window: 300, Above: 5},
		{Name: "Upstream timeouts", Source: esID, Query: "message:timeout", Window: 900, Severity: "critical"},
	} {
		if _, err := logRules.Add(ctx, r); err != nil {
			return err
		}
	}
	logRules.Start(ctx)
	go traefik.run(ctx, db)
	for _, o := range demoSLOs(esID) {
		if _, err := slos.Add(ctx, o); err != nil {
			return err
		}
	}
	if _, _, err := slos.MakeDashboard(ctx, cfg.Dashboards, "en", "demo", true); err != nil {
		return err
	}
	slos.Start(ctx)

	for i, c := range clusters {
		kubeURL, err := serveFake(ctx, c.kube)
		if err != nil {
			return err
		}
		kc := kube.New(kubeURL, fakekube.Token, false)
		a := &agent.Agent{
			ServerURL: serverURL,
			Token:     fmt.Sprintf("demo-agent-token-%02d", i),
			HTTP:      &http.Client{Timeout: 30 * time.Second},
			Collector: &agent.Collector{Kube: kc, Version: agentVersion(i, len(clusters)), IncludeSecrets: true, VolumeStats: true, TLSSecrets: true},
			Executor: &agent.Executor{Kube: kc, AllowWrite: true, AllowExec: true, AllowEdit: true, AllowScrape: true, DataSourceURLs: sources(c.name, esAllowed),
				// Network checks start their pods in the fake API, which makes up
				// what they find; the agent's own attempts are real.
				AllowNetCheck: true, NetCheckNamespace: "kartal-gozu", NetCheckImage: "kartal-gozu:demo",
				// The fake API holds a made-up password for the scan to find.
				AllowSecurity: true, SecurityKey: []byte(fmt.Sprintf("demo-security-key-%02d", i)),
				AllowAppScan: true, AppDial: weakApp,
				// Staging's agent is not set up for databases, nor buckets.
				AllowDatabases: i == 0, AllowConsole: i == 0, AllowBackups: i == 0, DatabaseDial: databases,
				AllowBuckets: i == 0, AllowBucketFiles: i == 0, AllowBucketRules: i == 0, BucketHTTP: bucketHTTP},
			Interval:    5 * time.Second,
			PollWait:    15 * time.Second,
			Concurrency: 2,
			Log:         log,
		}
		go a.Run(ctx)
	}

	fmt.Printf("Kartal Gözü demo is running: open %s/\n%s", serverURL, registryNote)
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// backfill invents six hours of usage history for a cluster, so the demo's
// charts have something to show from the start: its first real snapshot,
// replayed into the past on a slow wave.
func backfill(ctx context.Context, st *store.Store, hist *history.Store, usage *sizing.Store, cluster string) {
	var snap *protocol.Snapshot
	for snap == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
		if ci, ok := st.Cluster(cluster); ok {
			snap = ci.Snapshot
		}
	}
	now := time.Now()
	for m := history.Points - 1; m >= 1; m-- {
		x := float64(m)
		past := scaled(snap, 0.85+0.25*math.Sin(x/37)+0.08*math.Sin(x/5.3))
		hist.Record(cluster, past, now.Add(-time.Duration(m)*time.Minute))
		usage.Record(cluster, past, now.Add(-time.Duration(m)*time.Minute))
	}
}

// scaled copies the usage in a snapshot, CPU times f; memory moves less.
func scaled(snap *protocol.Snapshot, f float64) *protocol.Snapshot {
	scale := func(u *protocol.Resources) *protocol.Resources {
		if u == nil {
			return nil
		}
		return &protocol.Resources{CPUMilli: int64(float64(u.CPUMilli) * f), MemoryBytes: int64(float64(u.MemoryBytes) * (0.92 + 0.08*f))}
	}
	out := &protocol.Snapshot{MetricsAvailable: snap.MetricsAvailable}
	for _, n := range snap.Nodes {
		n.Usage = scale(n.Usage)
		out.Nodes = append(out.Nodes, n)
	}
	for _, p := range snap.Pods {
		p.Usage = scale(p.Usage)
		out.Pods = append(out.Pods, p)
	}
	return out
}

// demoChecks starts two small sites and sets up URL checks: one answers
// fine, one has a certificate that expires in twelve days, and one asks a
// port where nothing listens.
func demoChecks(ctx context.Context, keeper *settings.Keeper) error {
	site := http.NewServeMux()
	site.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	cert, err := fakekube.ServingCertificate([]string{"localhost", "127.0.0.1"}, 12*24*time.Hour)
	if err != nil {
		return err
	}
	secure, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		return err
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0") // closed at once: nothing will answer there
	if err != nil {
		return err
	}
	closed.Close()
	for _, ln := range []net.Listener{plain, secure} {
		srv := &http.Server{Handler: site, ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(ln)
		go func() { <-ctx.Done(); srv.Close() }()
	}
	_, err = keeper.Update(ctx, func(s *settings.Settings) error {
		for _, c := range []settings.Check{
			{Name: "Portal", URL: "http://" + plain.Addr().String() + "/healthz", Contains: "ok", Interval: 30},
			// Signed by the demo's own authority, which nothing trusts.
			{Name: "Partner API", URL: "https://" + secure.Addr().String() + "/healthz", Insecure: true, Interval: 30},
			{Name: "Payments", URL: "http://" + closed.Addr().String() + "/", Interval: 30, Timeout: 5},
		} {
			c.ID = settings.NewCheckID()
			if err := c.Normalize(); err != nil {
				return err
			}
			s.Checks = append(s.Checks, c)
		}
		return nil
	})
	return err
}

// serveFake starts a fake Kubernetes API on a random local port.
func serveFake(ctx context.Context, f *fakekube.Server) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	go func() { <-ctx.Done(); srv.Close() }()
	return "http://" + ln.Addr().String(), nil
}

// demoDirectory starts a small directory with three people, whose groups
// give them different roles in different places, and signs people in
// against it.
func demoDirectory() (ldap.Authenticator, error) {
	const (
		admins    = "CN=Kartal-Admins,OU=Groups,DC=example,DC=org"
		teamA     = "CN=Team-A,OU=Groups,DC=example,DC=org"
		watchers  = "CN=Watchers,OU=Groups,DC=example,DC=org"
		password  = "demo"
		userBase  = "DC=example,DC=org"
		upnDomain = "example.org"
	)
	dir := &ldap.Fake{Domain: upnDomain, People: map[string]ldap.FakePerson{
		"ayse":   {Password: password, DisplayName: "Ayşe", Groups: []string{admins}},
		"mehmet": {Password: password, DisplayName: "Mehmet", Groups: []string{teamA}},
		"zeynep": {Password: password, DisplayName: "Zeynep", Groups: []string{watchers}},
	}}
	url, err := dir.Start()
	if err != nil {
		return ldap.Authenticator{}, err
	}
	rules, err := ldap.ParseRules("Kartal-Admins => admin\nTeam-A => operator@production/team-0*+staging/*\nWatchers => viewer@production/*")
	if err != nil {
		return ldap.Authenticator{}, err
	}
	fmt.Println("Sign in as ayse (admin), mehmet (operator in production/team-0* and all of staging) or zeynep (viewer in production); the password is \"demo\".")
	return ldap.Authenticator{Config: ldap.Config{URL: url, UPNDomain: upnDomain, UserBase: userBase}, Rules: rules}, nil
}

// demoWatches sets up watched metrics in production: requests and errors
// per second, a queue that sometimes passes its limit, and memory.
func demoWatches(ctx context.Context, keeper *settings.Keeper) error {
	above := func(v float64) *float64 { return &v }
	_, err := keeper.Update(ctx, func(s *settings.Settings) error {
		for _, w := range []settings.Watch{
			{Name: "Requests per second", Namespace: "team-01", Metric: "http_requests_total", Rate: true},
			{Name: "Server errors per second", Namespace: "team-03", Metric: "http_requests_total", Labels: map[string]string{"code": "500"},
				Rate: true, Above: above(0.5)},
			{Name: "Queue depth", Namespace: "team-02", Metric: "app_queue_depth", Aggregate: "max", Above: above(40)},
			{Name: "Memory", Namespace: "team-01", Metric: "process_resident_memory_bytes"},
		} {
			w.ID, w.Cluster, w.Target, w.Port = settings.NewCheckID(), "production", "Deployment/web", "9100"
			if err := w.Normalize(); err != nil {
				return err
			}
			s.Watches = append(s.Watches, w)
		}
		return nil
	})
	return err
}

// demoCollect keeps every metric of three teams' web workloads in the
// metric store, read every 10 seconds; team-03's fails many requests.
func demoCollect(ctx context.Context, keeper *settings.Keeper) error {
	_, err := keeper.Update(ctx, func(s *settings.Settings) error {
		s.Collect.Interval = 10
		for _, ns := range []string{"team-01", "team-02", "team-03"} {
			t := settings.CollectTarget{ID: settings.NewCheckID(), Cluster: "production", Namespace: ns, Target: "Deployment/web", Port: "9100"}
			if err := t.Normalize(); err != nil {
				return err
			}
			s.Collect.Targets = append(s.Collect.Targets, t)
		}
		return nil
	})
	return err
}

// demoStore opens the metric store in dir, a new temporary directory when
// empty. A store with nothing in it is first filled with the hours before
// the demo, as the collected targets' pods would have answered them, so
// that Explore has history to show from the start.
func demoStore(dir *string, keeper *settings.Keeper, traefik *demoTraefik) (db *tsdb.DB, temporary bool, err error) {
	if *dir == "" {
		if *dir, err = os.MkdirTemp("", "kartal-demo-store-"); err != nil {
			return nil, false, err
		}
		temporary = true
	}
	if entries, _ := os.ReadDir(*dir); len(entries) > 0 {
		// The Traefik of a demo that goes on was started again.
		traefik.last = traefik.began
		db, err = tsdb.Open(*dir)
		return db, temporary, err
	}
	now := time.Now()
	if db, err = tsdb.OpenAt(*dir, traefik.last); err != nil {
		return nil, temporary, err
	}
	if err := traefik.fill(db, now.Add(-fakekube.HistoryFor)); err != nil {
		db.Close()
		return nil, temporary, err
	}
	targets := keeper.Get().Collect.Targets
	every := time.Duration(keeper.Get().Collect.EffectiveInterval()) * time.Second
	// Up to the collector's first rounds, which then add nothing older:
	// a gap there would look like the series stopped for a while.
	for at := now.Add(-fakekube.HistoryFor).Truncate(time.Minute); !at.After(now.Add(2 * every)); at = at.Add(every) {
		var samples []tsdb.Sample
		for _, t := range targets {
			var team int
			fmt.Sscanf(t.Namespace, "team-%d", &team)
			for r := 1; r <= 3; r++ {
				fams, _, err := promtext.Parse(strings.NewReader(fakekube.PodPage(team, r, at)), 20000)
				if err != nil {
					db.Close()
					return nil, temporary, err
				}
				samples = append(samples, collect.Samples(fams, t.Cluster, t, fmt.Sprintf("web-5d8c-%02d%d", team, r), t.Target)...)
			}
		}
		if err := db.Append(at, samples); err != nil {
			db.Close()
			return nil, temporary, err
		}
		if err := traefik.fill(db, at); err != nil {
			db.Close()
			return nil, temporary, err
		}
	}
	return db, temporary, db.Flush()
}

// serveFakeES starts the demo's Elasticsearch on a free local port.
func serveFakeES(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: &fakees.Server{}, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	return "http://" + ln.Addr().String(), nil
}

// sources are the data sources a demo cluster's agent may reach: the
// Elasticsearch, from production only.
func sources(cluster string, es []*url.URL) []*url.URL {
	if cluster == "production" {
		return es
	}
	return nil
}

// demoDataSources sets up Explore's data sources: the demo server's own
// Prometheus API, as a Prometheus elsewhere would be, and the
// Elasticsearch through the production cluster's agent. Both hold
// production's data. It gives the Elasticsearch's ID.
func demoDataSources(ctx context.Context, keeper *settings.Keeper, serverURL, esURL, token string) (string, error) {
	prom := settings.DataSource{Name: "Prometheus", Type: settings.SourcePrometheus, URL: serverURL + "/prometheus",
		Cluster: "production", Interval: 10}
	if token != "" {
		prom.Auth, prom.Token = "bearer", token
	}
	es := settings.DataSource{ID: settings.NewCheckID(), Name: "Elasticsearch (logs)", Type: settings.SourceElasticsearch, URL: esURL,
		Via: "production", Cluster: "production", Index: "logs-*"}
	prom.ID = settings.NewCheckID()
	_, err := keeper.Update(ctx, func(s *settings.Settings) error {
		for _, d := range []settings.DataSource{prom, es} {
			if err := d.Normalize(); err != nil {
				return err
			}
			s.DataSources = append(s.DataSources, d)
		}
		return nil
	})
	return es.ID, err
}

// demoDashboard saves a dashboard of the web apps that production's
// metric store has, and of their logs in the Elasticsearch esID.
func demoDashboard(ctx context.Context, m *dashboard.Manager, esID string) error {
	query := func(v ...any) []json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return []json.RawMessage{b}
	}
	level := func(v float64) *float64 { return &v }
	const rate = `sum(rate(http_requests_total{namespace=~"$ns"}[$__rate_interval]))`
	d := settings.Dashboard{
		Title:       "Web apps",
		Description: "The web apps of the team-0* namespaces in production: their traffic, errors, speed and logs.",
		Range:       "1h",
		Refresh:     30,
		Variables:   []settings.Variable{{Name: "ns", Title: "Namespace", Label: "namespace", Match: `up{cluster="production"}`, Multi: true, All: true}},
		Panels: []settings.Panel{
			{Title: "Requests", Type: "stat", W: 3, H: 3, Unit: "perSec", Queries: query(rate)},
			{Title: "Errors", Type: "stat", W: 3, H: 3, Unit: "percentUnit", Warn: level(0.05), Crit: level(0.2),
				Queries: query(`sum(rate(http_requests_total{namespace=~"$ns", code=~"5.."}[$__rate_interval])) / ` + rate)},
			{Title: "95th percentile", Type: "stat", W: 3, H: 3, Unit: "seconds", Warn: level(0.25), Crit: level(0.5),
				Queries: query(`histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{namespace=~"$ns"}[$__rate_interval])))`)},
			{Title: "Pods answering", Type: "stat", W: 3, H: 3, Queries: query(`sum(up{namespace=~"$ns"})`)},
			{Title: "Requests by namespace", Type: "graph", W: 8, H: 5, Unit: "perSec", Mode: "stacked",
				Queries: query(`sum by (namespace) (rate(http_requests_total{namespace=~"$ns"}[$__rate_interval]))`, "{{namespace}}")},
			{Title: "About", Type: "text", W: 4, H: 5, Text: "# Web apps\nEvery team runs the same **web** Deployment, collected every 10 seconds.\n" +
				"- team-03's pods crash, and fail most of their requests\n- the queue fills up now and then\n\nPick namespaces above; the panels follow. " +
				"A panel's ↗ opens it in Explore."},
			{Title: "Server errors", Type: "graph", W: 6, H: 5, Unit: "perSec",
				Queries: query(`sum by (namespace, code) (rate(http_requests_total{namespace=~"$ns", code=~"5.."}[$__rate_interval]))`, "{{namespace}} {{code}}")},
			{Title: "Memory by pod", Type: "graph", W: 6, H: 5, Unit: "bytes",
				Queries: query(`process_resident_memory_bytes{namespace=~"$ns"}`, "{{pod}}")},
			{Title: "Queue depth", Type: "table", W: 5, H: 5,
				Queries: query(`max by (namespace, pod) (app_queue_depth{namespace=~"$ns"})`)},
			{Title: "Error logs", Type: "logs", W: 7, H: 5,
				Queries: query("", "", 0, esID, map[string]any{"mode": "logs", "index": "logs-*", "query": "log.level:ERROR AND kubernetes.namespace:$ns", "lines": 100})},
		},
	}
	_, err := m.Add(ctx, d, "demo")
	return err
}

func randomToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}
