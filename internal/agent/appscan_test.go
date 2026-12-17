package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/appscan/appscantest"
	"github.com/BerkeKartal/kartal-gozu/internal/kube"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
)

// appScanAgent is an executor that scans the weak app wherever it is
// told to connect, and an API server with one running pod and one that
// is not. dialed notes where it was told to connect.
func appScanAgent(t *testing.T, allow bool, namespaces ...string) (*Executor, *[]string) {
	t.Helper()
	app := httptest.NewServer(&appscantest.Weak{})
	t.Cleanup(app.Close)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/shop/pods/web-1":
			io.WriteString(w, `{"status":{"phase":"Running","podIP":"10.1.2.3"}}`)
		case "/api/v1/namespaces/shop/pods/web-2":
			io.WriteString(w, `{"status":{"phase":"Pending"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"kind":"Status","reason":"NotFound"}`)
		}
	}))
	t.Cleanup(api.Close)
	var mu sync.Mutex
	dialed := &[]string{}
	e := &Executor{Kube: kube.New(api.URL, "t", false), AllowAppScan: allow, SecurityKey: []byte("k"), Namespaces: namespaces,
		AppDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			*dialed = append(*dialed, addr)
			mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(app.URL, "http://"))
		}}
	return e, dialed
}

func TestAppScanCommand(t *testing.T) {
	ayse := protocol.AppIdentity{Name: "ayse", Header: "Authorization", Value: "Bearer " + appscantest.Token}
	for _, tc := range []struct {
		name string
		req  protocol.AppScanRequest
		addr string
	}{
		{"service", protocol.AppScanRequest{Kind: "service", Namespace: "shop", Name: "web", Port: 8080, Identities: []protocol.AppIdentity{ayse}, MaxRequests: 60, PerSecond: 20}, "web.shop.svc:8080"},
		{"pod", protocol.AppScanRequest{Kind: "pod", Namespace: "shop", Name: "web-1", Port: 8080, MaxRequests: 30, PerSecond: 20}, "10.1.2.3:8080"},
		{"url", protocol.AppScanRequest{Kind: "url", URL: "http://shop.example.com/", MaxRequests: 30, PerSecond: 20}, "shop.example.com:80"},
	} {
		e, dialed := appScanAgent(t, true)
		res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandAppScan, AppScan: &tc.req})
		if !res.OK {
			t.Fatalf("%s: %s", tc.name, res.Error)
		}
		var rep protocol.AppScanReport
		if err := json.Unmarshal([]byte(res.Output), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) == 0 || len(*dialed) == 0 || (*dialed)[0] != tc.addr {
			t.Errorf("%s: %d findings, connected to %v; want %s", tc.name, len(rep.Findings), *dialed, tc.addr)
		}
		// Inside the cluster plain HTTP is the ingress's business.
		noHTTPS := slices.ContainsFunc(rep.Findings, func(f protocol.AppFinding) bool { return f.Check == "app-no-https" })
		if noHTTPS != (tc.req.Kind == "url") {
			t.Errorf("%s: app-no-https found: %v", tc.name, noHTTPS)
		}
		if strings.Contains(res.Output, appscantest.Token) {
			t.Errorf("%s: the report holds the token", tc.name)
		}
	}
}

func TestAppScanRefused(t *testing.T) {
	e, _ := appScanAgent(t, false)
	res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandAppScan, AppScan: &protocol.AppScanRequest{Kind: "url", URL: "http://x/"}})
	if res.OK || !strings.Contains(res.Error, "KARTAL_APP_SCAN") {
		t.Errorf("scanned with app scans off: %+v", res)
	}
	if slices.Contains(e.Capabilities(), protocol.CapabilityAppScan) {
		t.Error("app scans offered while off")
	}
	e, dialed := appScanAgent(t, true, "web")
	if !slices.Contains(e.Capabilities(), protocol.CapabilityAppScan) {
		t.Error("app scans not offered while on")
	}
	for name, req := range map[string]protocol.AppScanRequest{
		"other namespace": {Kind: "service", Namespace: "shop", Name: "web", Port: 80},
		"bad name":        {Kind: "service", Namespace: "web", Name: "../x", Port: 80},
		"bad port":        {Kind: "service", Namespace: "web", Name: "api", Port: 70000},
		"bad kind":        {Kind: "node", Namespace: "web", Name: "api", Port: 80},
		"no command":      {},
		"bad URL":         {Kind: "url", URL: "file:///etc/passwd"},
		"header":          {Kind: "url", URL: "http://x/", Identities: []protocol.AppIdentity{{Name: "a", Header: "Host", Value: "y"}}},
	} {
		cmd := protocol.Command{Type: protocol.CommandAppScan, AppScan: &req}
		if name == "no command" {
			cmd.AppScan = nil
		}
		if res := e.Run(context.Background(), cmd); res.OK {
			t.Errorf("%s: scanned", name)
		}
	}
	e, _ = appScanAgent(t, true)
	if res := e.Run(context.Background(), protocol.Command{Type: protocol.CommandAppScan, AppScan: &protocol.AppScanRequest{Kind: "pod", Namespace: "shop", Name: "web-2", Port: 80}}); res.OK || !strings.Contains(res.Error, "not running") {
		t.Errorf("a pod that is not running: %+v", res)
	}
	if len(*dialed) > 0 {
		t.Errorf("connected for refused scans: %v", *dialed)
	}
}
