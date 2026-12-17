package appscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// probe is a file or a page apps leave open by mistake, asked for as
// anyone. An answer counts only if valid says it is what it should be: an
// app that answers every address alike would otherwise have them all.
type probe struct {
	path, check string
	valid       func(b []byte, p *page) bool
	// head asks only for the first 4 KiB, as for dumps and archives.
	head bool
	// config looks for secrets in it as in a configuration file.
	config bool
	// outside is only for apps outside the cluster.
	outside bool
	// blazor is a file a Blazor WebAssembly app publishes on purpose: its
	// settings, which the browser reads. Only secrets in it count there.
	blazor bool
	detail string
}

func has(subs ...string) func([]byte, *page) bool {
	return func(b []byte, p *page) bool {
		for _, s := range subs {
			if !bytes.Contains(b, []byte(s)) {
				return false
			}
		}
		return true
	}
}

func matches(re string) func([]byte, *page) bool {
	r := regexp.MustCompile(re)
	return func(b []byte, p *page) bool { return r.Match(b) }
}

func notHTML(v func([]byte, *page) bool) func([]byte, *page) bool {
	return func(b []byte, p *page) bool {
		t := bytes.TrimSpace(b[:min(len(b), 512)])
		return !p.html() && !bytes.HasPrefix(t, []byte("<!")) && !bytes.HasPrefix(bytes.ToLower(t), []byte("<html")) && v(b, p)
	}
}

func jsonWith(keys ...string) func([]byte, *page) bool {
	return func(b []byte, p *page) bool {
		var m map[string]json.RawMessage
		if json.Unmarshal(b, &m) != nil {
			return false
		}
		for _, k := range keys {
			if _, ok := m[k]; ok {
				return true
			}
		}
		return false
	}
}

func startsWith(magic string) func([]byte, *page) bool {
	return func(b []byte, p *page) bool { return bytes.HasPrefix(b, []byte(magic)) }
}

var envLines = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_.]{1,80}[ \t]*=`)

func envFile(b []byte, p *page) bool { return len(envLines.FindAll(b, 3)) >= 2 }

var probes = []probe{
	{path: ".env", check: "app-env-file", valid: notHTML(envFile), config: true},
	{path: ".env.local", check: "app-env-file", valid: notHTML(envFile), config: true},
	{path: ".env.production", check: "app-env-file", valid: notHTML(envFile), config: true},
	{path: ".git/HEAD", check: "app-git", valid: notHTML(matches(`^(?:ref: refs/|[0-9a-f]{40}\s*$)`)), detail: "anyone can download the code and its history"},
	{path: ".git/config", check: "app-git", valid: notHTML(has("[core]")), config: true, detail: "anyone can download the code and its history"},
	{path: ".git-credentials", check: "app-credentials-file", valid: notHTML(matches(`https?://[^:\s/]+:[^@\s]+@`)), config: true},
	{path: ".DS_Store", check: "app-ds-store", valid: startsWith("\x00\x00\x00\x01Bud1"), detail: "it names the files of the folder"},
	{path: "web.config", check: "app-config-file", valid: notHTML(has("<configuration")), config: true},
	{path: "appsettings.json", check: "app-config-file", valid: jsonWith("ConnectionStrings", "Logging", "AllowedHosts", "Kestrel"), config: true, blazor: true},
	{path: "appsettings.Development.json", check: "app-config-file", valid: jsonWith("ConnectionStrings", "Logging", "AllowedHosts", "Kestrel"), config: true, blazor: true},
	{path: "appsettings.Production.json", check: "app-config-file", valid: jsonWith("ConnectionStrings", "Logging", "AllowedHosts", "Kestrel"), config: true, blazor: true},
	{path: "application.properties", check: "app-config-file", valid: notHTML(matches(`(?m)^(?:spring|server|management|logging)\.[a-z.\-]+\s*[=:]`)), config: true},
	{path: "application.yml", check: "app-config-file", valid: notHTML(matches(`(?m)^(?:spring|server|management):\s*$`)), config: true},
	{path: "docker-compose.yml", check: "app-config-file", valid: notHTML(matches(`(?m)^services:\s*$`)), config: true},
	{path: "wp-config.php.bak", check: "app-config-file", valid: notHTML(has("DB_PASSWORD")), config: true},
	{path: "config.php.bak", check: "app-config-file", valid: notHTML(matches(`(?i)password|define\(`)), config: true},
	{path: ".npmrc", check: "app-credentials-file", valid: notHTML(has("_authToken")), config: true},
	{path: ".docker/config.json", check: "app-credentials-file", valid: jsonWith("auths"), config: true},
	{path: ".aws/credentials", check: "app-credentials-file", valid: notHTML(has("aws_access_key_id")), config: true},
	{path: "id_rsa", check: "app-credentials-file", valid: notHTML(matches(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)), config: true},
	{path: ".htpasswd", check: "app-credentials-file", valid: notHTML(matches(`(?m)^[^:\s]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)`)), detail: "password hashes, which can be guessed at"},
	{path: "backup.sql", check: "app-backup", head: true, valid: notHTML(matches(`(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump`))},
	{path: "dump.sql", check: "app-backup", head: true, valid: notHTML(matches(`(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump`))},
	{path: "db.sql", check: "app-backup", head: true, valid: notHTML(matches(`(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump`))},
	{path: "backup.zip", check: "app-backup", head: true, valid: startsWith("PK\x03\x04")},
	{path: "site.zip", check: "app-backup", head: true, valid: startsWith("PK\x03\x04")},
	{path: "backup.tar.gz", check: "app-backup", head: true, valid: startsWith("\x1f\x8b")},
	{path: "actuator", check: "app-actuator", valid: jsonWith("_links")},
	{path: "actuator/env", check: "app-actuator-env", valid: jsonWith("propertySources", "activeProfiles"), config: true},
	{path: "actuator/configprops", check: "app-actuator-env", valid: jsonWith("contexts"), config: true},
	{path: "actuator/httpexchanges", check: "app-http-trace", valid: jsonWith("exchanges")},
	{path: "actuator/httptrace", check: "app-http-trace", valid: jsonWith("traces")},
	{path: "env", check: "app-actuator-env", valid: jsonWith("profiles", "systemProperties"), config: true},
	{path: "jolokia", check: "app-admin-console", valid: has(`"agent"`, `"protocol"`), detail: "Jolokia: JMX over HTTP"},
	{path: "h2-console/", check: "app-admin-console", valid: has("H2 Console"), detail: "H2 database console"},
	{path: "console", check: "app-admin-console", valid: has("Werkzeug", "console"), detail: "Werkzeug debugger console: it runs code"},
	{path: "_cat/indices", check: "app-admin-console", valid: notHTML(matches(`(?m)^(?:green|yellow|red)\s+(?:open|close)\s`)), detail: "Elasticsearch, open to anyone"},
	{path: "elmah.axd", check: "app-error-log", valid: has("Error Log for")},
	{path: "trace.axd", check: "app-debug-page", valid: has("Application Trace"), detail: "ASP.NET trace"},
	{path: "server-status", check: "app-debug-page", valid: has("Apache Server Status"), detail: "Apache server status"},
	{path: "server-info", check: "app-debug-page", valid: has("Apache Server Information"), detail: "Apache server information"},
	{path: "nginx_status", check: "app-debug-page", valid: notHTML(has("Active connections:")), detail: "nginx status"},
	{path: "phpinfo.php", check: "app-debug-page", valid: has("phpinfo()", "PHP Version"), detail: "phpinfo()", config: true},
	{path: "info.php", check: "app-debug-page", valid: has("phpinfo()", "PHP Version"), detail: "phpinfo()", config: true},
	{path: "debug/pprof/", check: "app-debug-page", valid: has("Types of profiles available"), detail: "Go pprof: profiles and goroutines"},
	{path: "debug/vars", check: "app-debug-page", valid: jsonWith("memstats", "cmdline"), detail: "Go expvar: the command line and memory", config: true},
	{path: "_profiler/", check: "app-debug-page", valid: has("Symfony Profiler"), detail: "Symfony profiler"},
	{path: "rails/info/properties", check: "app-debug-page", valid: has("Rails version"), detail: "Rails properties"},
	{path: "swagger-ui.html", check: "app-api-description", valid: has("swagger-ui")},
	{path: "swagger-ui/index.html", check: "app-api-description", valid: has("swagger-ui")},
	{path: "swagger/index.html", check: "app-api-description", valid: has("swagger-ui")},
	{path: "graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", check: "app-graphql-introspection", valid: has(`"__schema"`)},
	{path: "metrics", check: "app-metrics-open", valid: notHTML(matches(`(?m)^# (?:HELP|TYPE) [a-zA-Z_:]`)), outside: true},
	{path: "actuator/prometheus", check: "app-metrics-open", valid: notHTML(matches(`(?m)^# (?:HELP|TYPE) [a-zA-Z_:]`)), outside: true},
}

// probe asks for the files and pages of probes, as anyone.
func (s *scanner) probe() {
	for _, pr := range probes {
		if pr.outside && s.opt.Internal {
			continue
		}
		u := s.at(pr.path)
		if !s.inScope(u) {
			continue
		}
		var extra http.Header
		if pr.head {
			extra = http.Header{"Range": {"bytes=0-4095"}}
		}
		p, err := s.get(u, -1, extra)
		if errors.Is(err, errBudget) || s.ctx.Err() != nil {
			return
		}
		if err != nil || !p.ok() || s.soft404(p) || (s.home != nil && p.sum == s.home.sum) {
			continue
		}
		b := p.body
		if pr.head {
			b = b[:min(len(b), 4096)]
		}
		if !pr.valid(b, p) {
			continue
		}
		if pr.blazor && s.blazor() {
			s.configSecrets(p)
			continue
		}
		f := finding(pr.check, s.shown(u))
		f.Detail = pr.detail
		if pr.path == "actuator" {
			f.Detail = s.actuator(p, f.Path)
		}
		s.add(f, f.Path)
		if pr.config {
			s.configSecrets(p)
		} else if !pr.head {
			s.look(p)
		}
	}
}

// blazor says the app is a Blazor WebAssembly app, by its root page: one
// that loads the framework that runs .NET in the browser.
func (s *scanner) blazor() bool {
	return s.home != nil && (bytes.Contains(s.home.body, []byte("_framework/blazor.webassembly.js")) ||
		bytes.Contains(s.home.body, []byte("_framework/blazor.web.js")))
}

// actuator tells what an Actuator's list of endpoints lays open. A memory
// dump is not downloaded to see whether it can be: making one stops the
// app for a while.
func (s *scanner) actuator(p *page, at string) string {
	var list struct {
		Links map[string]json.RawMessage `json:"_links"`
	}
	_ = json.Unmarshal(p.body, &list)
	var names []string
	for k := range list.Links {
		if k != "self" && !strings.Contains(k, "-") {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	if slices.Contains(names, "heapdump") {
		f := finding("app-heapdump", at+"/heapdump")
		f.Detail = "the Actuator names heapdump; it was not downloaded"
		s.add(f, f.Path)
	}
	if len(names) == 0 {
		return ""
	}
	return "endpoints: " + strings.Join(names[:min(len(names), 20)], ", ")
}

// configSecrets looks for secrets in an answer that is a configuration
// file: every value set to a name such as "password" counts.
func (s *scanner) configSecrets(p *page) {
	body := string(p.body[:min(len(p.body), maxSearched)])
	for _, m := range secrets.Find(body, secrets.Options{Context: secrets.Config, Ignore: s.ignore, Key: s.opt.Key, Max: 30}) {
		if m.Rule == "private-addresses" && s.opt.Internal {
			continue
		}
		f := protocol.AppFinding{Check: "app-secret", Severity: m.Severity, Title: m.Title, Path: s.shown(p.url),
			Key: m.Key, Masked: m.Masked, Fingerprint: m.Fingerprint, Line: m.Line, Excerpt: m.Excerpt}
		by := m.Rule + "\x00" + m.Fingerprint
		if m.Fingerprint == "" {
			by = m.Rule + "\x00" + f.Path
		}
		s.add(f, by)
	}
}
