package main

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/appscan/appscantest"
	"github.com/BerkeKartal/kartal-gozu/internal/apptarget"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// serveWeakApp serves a web app made weak on purpose (appscantest.Weak)
// and returns a dialer that connects every address to it: the agents scan
// it whatever app they are told to.
func serveWeakApp(ctx context.Context) (func(context.Context, string, string) (net.Conn, error), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: &appscantest.Weak{}, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	addr := ln.Addr().String()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}, nil
}

// demoAppTarget sets up team-01's shop as an app production scans daily,
// as anyone and as one of its users, with the active checks.
func demoAppTarget(ctx context.Context, m *apptarget.Manager) error {
	_, err := m.Add(ctx, settings.AppTarget{Cluster: "production", Name: "shop", Kind: "service", Namespace: "team-01", Object: "web",
		Port: 8080, Identities: []settings.AppIdentity{{Name: "ayse", Header: "Authorization", Value: "Bearer " + appscantest.Token}},
		Active: true, PerSecond: 10, EveryHours: 24}, "demo")
	return err
}
