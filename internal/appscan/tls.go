package appscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// insecureTLS is how the scan connects over TLS: it does not stop at a
// certificate that is wrong, it says so (hostChecks).
func insecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // checked apart
}

// hostChecks looks at how the app is reached: over HTTPS, with a good
// certificate and no old TLS, and plain HTTP sent on to HTTPS. Inside the
// cluster these are the business of the ingress before the app.
func (s *scanner) hostChecks(home *page) {
	if s.opt.Internal {
		return
	}
	if s.base.Scheme == "http" {
		s.add(finding("app-no-https", ""), "")
		return
	}
	s.certificate()
	s.oldTLS()
	// Is plain HTTP sent on to HTTPS?
	plain := *s.base
	plain.Scheme = "http"
	if port := s.base.Port(); port != "" && port != "443" {
		return // another port: plain HTTP would be another one still
	}
	plain.Host = s.base.Hostname()
	if strings.Contains(plain.Host, ":") {
		plain.Host = "[" + plain.Host + "]"
	}
	s.unscoped = true
	p, err := s.get(&plain, -1, nil)
	s.unscoped = false
	if err != nil {
		return // nothing on port 80 is as good
	}
	loc, _ := url.Parse(p.header.Get("Location"))
	if p.status >= 300 && p.status < 400 && loc != nil && loc.Scheme == "https" {
		return
	}
	if p.ok() {
		f := finding("app-http-not-redirected", "")
		f.Detail = fmt.Sprintf("http://%s/ answers %d instead of sending on to https://", s.base.Hostname(), p.status)
		s.add(f, "")
	}
}

// certificate checks the app's certificate: trusted, for its name, and
// not near its end.
func (s *scanner) certificate() {
	state, err := s.handshake(insecureTLS())
	if err != nil || len(state.PeerCertificates) == 0 {
		return
	}
	leaf := state.PeerCertificates[0]
	now := s.opt.Now()
	switch left := leaf.NotAfter.Sub(now); {
	case left <= 0:
		f := finding("app-cert-expired", "")
		f.Detail = "it ended on " + leaf.NotAfter.UTC().Format("2006-01-02")
		s.add(f, "")
	case left < 30*24*time.Hour:
		f := finding("app-cert-expiring", "")
		f.Detail = "it ends on " + leaf.NotAfter.UTC().Format("2006-01-02")
		if left >= 14*24*time.Hour {
			f.Severity = "LOW"
		}
		s.add(f, "")
	}
	host := s.base.Hostname()
	if err := leaf.VerifyHostname(host); err != nil {
		f := finding("app-cert-name", "")
		f.Detail = fmt.Sprintf("it is for %s, not %s", certNames(leaf), host)
		s.add(f, "")
	}
	inter := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: now})
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		f := finding("app-cert-untrusted", "")
		f.Detail = "no known authority issued it (" + strings.TrimSpace(leaf.Issuer.CommonName) + "); browsers warn, unless it is the company's own, set up on its computers"
		s.add(f, "")
	}
}

func certNames(c *x509.Certificate) string {
	names := c.DNSNames
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = []string{c.Subject.CommonName}
	}
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	return strings.Join(names, ", ")
}

// oldTLS tries TLS 1.0 and 1.1, which no browser uses any more: a server
// that accepts them is not kept up to date.
func (s *scanner) oldTLS() {
	cfg := insecureTLS()
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	// Every suite Go knows, the weak ones too: a server this old may offer
	// nothing but RSA key exchange or 3DES, which Go no longer offers by
	// itself, and would seem to refuse TLS 1.0 and 1.1.
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		cfg.CipherSuites = append(cfg.CipherSuites, c.ID)
	}
	state, err := s.handshake(cfg)
	if err != nil {
		return
	}
	f := finding("app-old-tls", "")
	f.Detail = "it accepts " + tls.VersionName(state.Version)
	s.add(f, "")
}

// handshake makes a TLS connection to the app, and counts it as a request.
func (s *scanner) handshake(cfg *tls.Config) (tls.ConnectionState, error) {
	if s.opt.Proxy {
		if proxy, _ := http.ProxyFromEnvironment(&http.Request{URL: s.base}); proxy != nil {
			s.skip("the certificate and the TLS versions were not checked: the app is reached through a proxy")
			return tls.ConnectionState{}, errors.New("proxied")
		}
	}
	if s.used >= s.max {
		return tls.ConnectionState{}, errBudget
	}
	s.used++
	host := s.base.Host
	if s.base.Port() == "" {
		host = net.JoinHostPort(s.base.Hostname(), "443")
	}
	cfg.ServerName = s.base.Hostname()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	dial := (&net.Dialer{}).DialContext
	if s.opt.Dial != nil {
		dial = s.opt.Dial
	}
	raw, err := dial(ctx, "tcp", host)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return conn.ConnectionState(), nil
}
