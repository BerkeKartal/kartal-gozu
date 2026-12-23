package uptime

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
)

// certificate makes one that signs itself, for a name and addresses.
func certificate(t *testing.T, name string, ips ...net.IP) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(100 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, c
}

// An address without a name, https://127.0.0.1, is only as good as a
// certificate for that address: TLS sends no server name for it, and one of
// another host went unnoticed.
func TestProbeCertificateOfAddress(t *testing.T) {
	defer func() { roots = nil }()
	for _, x := range []struct {
		ips []net.IP
		ok  bool
	}{{nil, false}, {[]net.IP{net.IPv4(127, 0, 0, 1)}, true}} {
		pair, cert := certificate(t, "web.example.org", x.ips...)
		roots = x509.NewCertPool()
		roots.AddCert(cert)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		srv.StartTLS()
		r := Probe(context.Background(), check(srv.URL))
		if r.OK != x.ok || !x.ok && !strings.HasPrefix(r.Error, "the certificate is not for this host") || r.Cert == nil {
			t.Errorf("a certificate for %v: %+v", x.ips, r)
		}
		c := check(srv.URL)
		c.Insecure = true
		if r := Probe(context.Background(), c); !r.OK {
			t.Errorf("one that need not be right: %+v", r)
		}
		srv.Close()
	}
}

// So it is of an address that only sends on to another: whoever answers
// there says where to.
func TestProbeCertificateOfARedirect(t *testing.T) {
	defer func() { roots = nil }()
	pair, cert := certificate(t, "web.example.org")
	roots = x509.NewCertPool()
	roots.AddCert(cert)
	to := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer to.Close()
	srv := httptest.NewUnstartedServer(http.RedirectHandler(to.URL, http.StatusFound))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()
	if r := Probe(context.Background(), check(srv.URL)); r.OK || !strings.HasPrefix(r.Error, "the certificate is not for this host") || r.Cert == nil {
		t.Errorf("a redirect of another's certificate: %+v", r)
	}
	c := check(srv.URL)
	c.Insecure = true
	if r := Probe(context.Background(), c); !r.OK {
		t.Errorf("one that need not be right: %+v", r)
	}
}

// A check that gets no answer once does not end the alert about its
// certificate, which still expires.
func TestTimeoutKeepsCertificate(t *testing.T) {
	alerts := alert.NewManager(0, nil)
	m := New(settings.NewKeeper(context.Background(), settings.Memory{}, nil), alerts, nil)
	c := check("https://web.example.org")
	c.ID, c.Name = "1", "Web"
	m.running[c.ID] = &runner{check: c}
	soon := &Cert{Subject: "web.example.org", NotAfter: time.Now().Add(5 * 24 * time.Hour)}
	expiring := func() bool {
		for _, a := range alerts.State().Active {
			if a.Kind == "CertificateExpiring" {
				return true
			}
		}
		return false
	}
	m.record(c, Result{Time: time.Now(), OK: true, Cert: soon})
	if !expiring() {
		t.Fatal("no alert about the certificate")
	}
	for range 2 {
		m.record(c, Result{Time: time.Now(), Error: "no answer within 10s"})
		if !expiring() {
			t.Error("a timeout ended the alert about the certificate")
		}
	}
	m.record(c, Result{Time: time.Now(), OK: true, Cert: &Cert{Subject: "web.example.org", NotAfter: time.Now().Add(90 * 24 * time.Hour)}})
	if expiring() {
		t.Error("a new certificate does not end the alert")
	}
}

// A check that fails in a way nobody thought of is one that failed, and
// the others go on.
func TestProbePanics(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := New(settings.NewKeeper(ctx, settings.Memory{}, nil), nil, nil)
	m.Probe, m.Jitter = func(context.Context, settings.Check) Result { panic("an answer of another kind") }, func(time.Duration) time.Duration { return 0 }
	m.Start(ctx)
	if _, err := m.Add(ctx, settings.Check{Name: "Web", URL: "https://web.example.org"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the check to fail", func() bool {
		l := m.List()
		return l[0].Last != nil && !l[0].Last.OK && strings.Contains(l[0].Last.Error, "an answer of another kind")
	})
	if len(m.sem) != 0 {
		t.Errorf("%d checks still run", len(m.sem))
	}
}
