// Command kartal-logship sends log lines to kartal-logs over HTTP or HTTPS
// (KARTAL_LOGS_URL, with the source's token in KARTAL_LOGS_TOKEN or
// _FILE).
//
// On a node, as a DaemonSet (deploy/logship), it follows the logs of the
// node's pods under KARTAL_LOGSHIP_PODS_DIR (/var/log/pods), labelled with
// the namespace, pod, container, node (NODE_NAME) and the workload, which
// it asks the API server for. On a server outside the clusters, it follows
// the files KARTAL_LOGSHIP_FILES names (comma separated globs, such as
// /opt/jboss/server/default/log/server.log), labelled with the host
// (KARTAL_LOGSHIP_HOST, the host name) and the file. It can do both.
//
// Where it got to is kept in KARTAL_LOGSHIP_STATE. Files there are at its
// first start are read from their beginning (pods) or their end (files);
// KARTAL_LOGSHIP_START says "beginning" or "end" for both. The lines of a
// stack trace are joined; KARTAL_LOGSHIP_MULTILINE_START, an expression a
// message's first line matches, says otherwise. A file's own times are read
// in KARTAL_LOGSHIP_TIMEZONE when they name no zone. KARTAL_LOGSHIP_CA_FILE
// trusts a CA of one's own for HTTPS; KARTAL_LOGSHIP_INSECURE any.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	// The time zones, which Windows has none of for Go to read.
	_ "time/tzdata"

	"github.com/BerkeKartal/kartal-gozu/internal/config"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/logging"
	"github.com/BerkeKartal/kartal-gozu/internal/logship"
)

var version = "dev"

func main() {
	log := logging.New(config.String("KARTAL_LOG_LEVEL", "info"))
	if err := run(log); err != nil {
		log.Error("logship stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	target := config.String("KARTAL_LOGS_URL", "")
	if target == "" {
		return errors.New("KARTAL_LOGS_URL is needed: where kartal-logs takes lines, such as http://kartal-logs:8088")
	}
	token, err := config.Secret("KARTAL_LOGS_TOKEN")
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("KARTAL_LOGS_TOKEN (or _FILE) is needed: the source's token of kartal-logs' KARTAL_LOGS_TOKENS")
	}
	node := config.String("KARTAL_LOGSHIP_NODE", config.String("NODE_NAME", ""))
	podsDir := config.String("KARTAL_LOGSHIP_PODS_DIR", "")
	if podsDir == "" && node != "" {
		podsDir = "/var/log/pods"
	}
	files := config.List("KARTAL_LOGSHIP_FILES")
	if podsDir == "" && len(files) == 0 {
		return errors.New("nothing to follow: set NODE_NAME (on a node) or KARTAL_LOGSHIP_PODS_DIR, or KARTAL_LOGSHIP_FILES")
	}
	host := config.String("KARTAL_LOGSHIP_HOST", "")
	if host == "" {
		host, _ = os.Hostname()
	}
	start := config.String("KARTAL_LOGSHIP_START", "")
	if start != "" && start != "beginning" && start != "end" {
		return fmt.Errorf("KARTAL_LOGSHIP_START is beginning or end, not %q", start)
	}
	loc := time.Local
	if tz := config.String("KARTAL_LOGSHIP_TIMEZONE", ""); tz != "" {
		if loc, err = time.LoadLocation(tz); err != nil {
			return fmt.Errorf("KARTAL_LOGSHIP_TIMEZONE: %w", err)
		}
	}
	var join *regexp.Regexp
	if s := config.String("KARTAL_LOGSHIP_MULTILINE_START", ""); s != "" {
		if join, err = regexp.Compile(s); err != nil {
			return fmt.Errorf("KARTAL_LOGSHIP_MULTILINE_START: %w", err)
		}
	}
	insecure, err := config.Bool("KARTAL_LOGSHIP_INSECURE", false)
	if err != nil {
		return err
	}
	client, err := logship.NewHTTPClient(config.String("KARTAL_LOGSHIP_CA_FILE", ""), insecure)
	if err != nil {
		return fmt.Errorf("KARTAL_LOGSHIP_CA_FILE: %w", err)
	}
	state := config.String("KARTAL_LOGSHIP_STATE", defaultState())

	var finders []func() []logship.Source
	if podsDir != "" {
		pods := &logship.Pods{Dir: podsDir, Node: node, Exclude: map[string]bool{}}
		for _, ns := range config.List("KARTAL_LOGSHIP_EXCLUDE_NAMESPACES") {
			pods.Exclude[ns] = true
		}
		// The workloads come from the API server, when it is there.
		if kc, err := kube.InCluster(); err == nil {
			pods.Owners = &logship.Owners{Kube: kc, Node: node}
		} else {
			log.Info("no API server: lines go without their workload", "err", err)
		}
		finders = append(finders, pods.Find)
	}
	if len(files) > 0 {
		finders = append(finders, logship.Globs(files, host))
	}
	tailer := &logship.Tailer{
		Find: func() []logship.Source {
			var out []logship.Source
			for _, f := range finders {
				out = append(out, f()...)
			}
			return out
		},
		Start:   join,
		FromEnd: start == "end" || (start == "" && podsDir == ""),
		Loc:     loc,
		Now:     time.Now,
	}
	var sent atomic.Int64
	ship := &logship.Shipper{
		Tailer: tailer,
		Sender: &logship.Sender{URL: target, Token: token, HTTP: client, UserAgent: "kartal-logship/" + version},
		State:  state,
		Log:    log,
		Sent:   func(lines int) { sent.Add(int64(lines)) },
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// /healthz for the kubelet: fine while lines go, or nothing waits.
	if addr := config.String("KARTAL_LOGSHIP_LISTEN", ""); addr != "" {
		srv := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "ok %d lines sent\n", sent.Load())
		})}
		go srv.ListenAndServe()
		defer srv.Close()
	}
	log.Info("kartal-logship started", "version", version, "to", target, "node", node, "pods", podsDir, "files", strings.Join(files, ","),
		"host", host, "state", state)
	return ship.Run(ctx)
}

// defaultState is where the positions are kept, as each system has it.
func defaultState() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(config.String("ProgramData", `C:\ProgramData`), "kartal-logship", "positions.json")
	}
	return "/var/lib/kartal-logship/positions.json"
}
