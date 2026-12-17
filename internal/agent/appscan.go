package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/BerkeKartal/kartal-gozu/internal/appscan"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

var (
	errAppScanDisabled = errors.New("app scans are disabled on this agent (KARTAL_APP_SCAN=false)")
	errAppScanRunning  = errors.New("an app scan is running on this agent already")
)

// appScan scans a web app (package appscan): at an address, or a Service
// or a Pod of the cluster, reached directly rather than through the API
// server's proxy, which changes headers and redirects. Only findings leave
// the cluster: secrets masked, their fingerprints keyed with SecurityKey,
// and none of the tokens it was given.
func (e *Executor) appScan(ctx context.Context, cmd protocol.Command) (string, error) {
	r := cmd.AppScan
	if r == nil {
		return "", errors.New("the command names no app to scan")
	}
	opt := appscan.Options{Paths: r.Paths, Exclude: r.Exclude, Identities: r.Identities, Active: r.Active,
		MaxRequests: r.MaxRequests, PerSecond: r.PerSecond, Key: e.SecurityKey, Dial: e.AppDial}
	scheme := "http"
	if r.HTTPS {
		scheme = "https"
	}
	switch r.Kind {
	case "url":
		opt.Base, opt.Proxy = r.URL, true
	case "service", "pod":
		if err := e.checkObject(r.Namespace, r.Name); err != nil {
			return "", err
		}
		if r.Port < 1 || r.Port > 65535 {
			return "", fmt.Errorf("invalid port %d", r.Port)
		}
		host := r.Name + "." + r.Namespace + ".svc"
		if r.Kind == "pod" {
			ip, err := e.podIP(ctx, r.Namespace, r.Name)
			if err != nil {
				return "", err
			}
			host = ip
		}
		opt.Base = (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(r.Port)), Path: "/"}).String()
		opt.Internal = true
	default:
		return "", fmt.Errorf("invalid kind of app %q: url, service or pod", r.Kind)
	}
	if err := opt.Check(); err != nil {
		return "", err
	}
	if !e.appScanning.CompareAndSwap(false, true) {
		return "", errAppScanRunning
	}
	defer e.appScanning.Store(false)
	rep, err := appscan.Scan(ctx, opt)
	if err != nil {
		return "", err
	}
	return marshal(rep)
}

// podIP is the address of a running pod.
func (e *Executor) podIP(ctx context.Context, ns, name string) (string, error) {
	var pod struct {
		Status struct {
			Phase string `json:"phase"`
			PodIP string `json:"podIP"`
		} `json:"status"`
	}
	if err := e.Kube.Get(ctx, "/api/v1/namespaces/"+kube.Seg(ns)+"/pods/"+kube.Seg(name), &pod); err != nil {
		return "", err
	}
	if pod.Status.PodIP == "" || pod.Status.Phase != "Running" {
		return "", fmt.Errorf("pod %s/%s is not running", ns, name)
	}
	return pod.Status.PodIP, nil
}
