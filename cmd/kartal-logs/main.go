// Command kartal-logs is Kartal Gözü's log store. It takes lines over HTTP
// or HTTPS (KARTAL_LOGS_LISTEN, :8088) from kartal-logship, on the nodes of
// the clusters and on servers outside them, each source with a token of its
// own (KARTAL_LOGS_TOKENS or _FILE: "source=token" entries, a cluster's
// source named as the cluster is); and kartal-server searches it on an API
// of its own (KARTAL_LOGS_ADMIN_LISTEN, :8089, to be reached from inside the
// cluster only) with a secret both share (KARTAL_LOGS_SECRET or _FILE).
//
// Lines are kept in KARTAL_LOGS_DATA_DIR for KARTAL_LOGS_RETENTION_DAYS (7),
// and the oldest go first once they take more than KARTAL_LOGS_MAX_GB
// (none). With KARTAL_LOGS_TLS_CERT_FILE and KARTAL_LOGS_TLS_KEY_FILE the
// push API speaks HTTPS itself, for servers that reach it past no ingress.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/config"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/logging"
	"github.com/BerkeKartal/kartal-gozu/internal/logstore"
)

var version = "dev"

func main() {
	log := logging.New(config.String("KARTAL_LOG_LEVEL", "info"))
	if err := run(log); err != nil {
		log.Error("log store stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	secret, err := config.Secret("KARTAL_LOGS_SECRET")
	if err != nil {
		return err
	}
	if len(secret) < auth.MinTokenLength {
		return fmt.Errorf("KARTAL_LOGS_SECRET must be at least %d characters; it is shared with kartal-server", auth.MinTokenLength)
	}
	raw, err := config.Secret("KARTAL_LOGS_TOKENS")
	if err != nil {
		return err
	}
	tokens, sources, err := config.AgentTokens(raw)
	if err != nil {
		return fmt.Errorf("KARTAL_LOGS_TOKENS: %w", err)
	}
	if len(sources) == 0 {
		return errors.New("KARTAL_LOGS_TOKENS is empty: give each source that sends lines a source=token entry")
	}
	days, err := config.Number("KARTAL_LOGS_RETENTION_DAYS", 7, 1, 3650)
	if err != nil {
		return err
	}
	gb, err := config.Number("KARTAL_LOGS_MAX_GB", 0, 0, 1<<20)
	if err != nil {
		return err
	}
	dir := config.String("KARTAL_LOGS_DATA_DIR", "/var/lib/kartal-logs")
	store, err := logstore.Open(dir, logstore.Options{
		Retention: time.Duration(days * float64(24*time.Hour)),
		MaxBytes:  int64(gb * (1 << 30)),
	})
	if err != nil {
		return fmt.Errorf("the store in %s: %w", dir, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Error("writing the last lines", "err", err)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		flush := time.NewTicker(time.Second)
		defer flush.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-flush.C:
				_ = guard.Do(log, "writing lines", func() {
					if err := store.Flush(false); err != nil {
						log.Error("writing lines", "err", err)
					}
				})
			}
		}
	}()
	// Old hours go, and those past are compacted, apart from the writing.
	go func() {
		every := time.NewTicker(time.Minute)
		defer every.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-every.C:
				_ = guard.Do(log, "removing and compacting segments", func() {
					if n := store.Expire(); n > 0 {
						log.Info("removed old segments", "segments", n)
					}
					if n, err := store.Compact(); err != nil {
						log.Warn("compacting segments", "done", n, "err", err)
					} else if n > 0 {
						log.Info("compacted segments", "segments", n)
					}
				})
			}
		}
	}()

	certFile, keyFile := config.String("KARTAL_LOGS_TLS_CERT_FILE", ""), config.String("KARTAL_LOGS_TLS_KEY_FILE", "")
	if (certFile == "") != (keyFile == "") {
		return errors.New("set both KARTAL_LOGS_TLS_CERT_FILE and KARTAL_LOGS_TLS_KEY_FILE, or neither")
	}
	push := &http.Server{
		Addr:              config.String("KARTAL_LOGS_LISTEN", ":8088"),
		Handler:           logstore.Ingest(store, tokens, log),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      time.Minute,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	admin := &http.Server{
		Addr:              config.String("KARTAL_LOGS_ADMIN_LISTEN", ":8089"),
		Handler:           logging.Requests(log, logstore.Admin(store, secret)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	errc := make(chan error, 2)
	go func() {
		if certFile != "" {
			errc <- push.ListenAndServeTLS(certFile, keyFile)
			return
		}
		errc <- push.ListenAndServe()
	}()
	go func() { errc <- admin.ListenAndServe() }()
	st := store.Stats()
	log.Info("kartal-logs started", "version", version, "listen", push.Addr, "tls", certFile != "", "admin", admin.Addr, "data", dir,
		"sources", sources, "retentionDays", days, "maxGB", gb, "lines", st.Lines, "segments", st.Segments)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	push.Shutdown(shutdown)
	admin.Shutdown(shutdown)
	return nil
}
