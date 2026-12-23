package secrets

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// quotedRE is what quoted finds, written as a pattern, without what is
// escaped and with it.
var quotedRE = map[bool]*regexp.Regexp{
	false: quotedWith(`[^"\\\r\n]`, `[^'\\\r\n]`, `[^"\\\r\n]`),
	true: quotedWith(`[^"\\\r\n]|\\[^\r\n]`, `[^'\\\r\n]|\\[^\r\n]`,
		`[^"\\\r\n]|\\\\\\["\\]|\\\\[^"\\\r\n]|\\[^"\\\r\n]`),
}

func quotedWith(double, single, inner string) *regexp.Regexp {
	return regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_.\-$]{0,100})(?:\\?["'])?[ \t]*(?::|=>|=)[ \t]*(?:"((?:` + double + `)+)"|'((?:` + single +
		`)+)'|\\"((?:` + inner + `)+)\\")`)
}

func quotedByPattern(text string, escapes bool) []assigned {
	var out []assigned
	for p := 0; ; {
		loc := quotedRE[escapes].FindStringSubmatchIndex(text[p:])
		if loc == nil {
			return out
		}
		v := 4
		for loc[v] < 0 {
			v += 2
		}
		key, start, end := text[p+loc[2]:p+loc[3]], p+loc[v], p+loc[v+1]
		if classify(key) == "" && !strings.EqualFold(key, "key") {
			p = start
			continue
		}
		out = append(out, assigned{key: key, start: start, end: end})
		p += loc[1]
	}
}

// samePartsAndWhole checks that the patterns, run on the parts of a text
// they can match in, find what they find run on all of it, and that quoted
// finds what its pattern finds. It tells the rules found.
func samePartsAndWhole(t *testing.T, text string) []string {
	t.Helper()
	if strings.ContainsAny(text, "ſ\u212a") {
		return nil // (?i) takes them for s and k; hints are looked for in ASCII
	}
	var found []string
	for ctx := Code; ctx <= Config; ctx++ {
		opt := Options{Context: ctx, Max: 1000}
		parts, all := search(text, opt, false), search(text, opt, true)
		if !reflect.DeepEqual(parts, all) {
			t.Fatalf("context %d, text %q:\nparts %+v\nwhole %+v", ctx, text, parts, all)
		}
		found = append(found, rulesOf(all)...)
	}
	for _, escapes := range []bool{false, true} {
		q, p := quoted(text, escapes), quotedByPattern(text, escapes)
		for i := range q {
			q[i].value = "" // where it is written is what is compared
		}
		if !reflect.DeepEqual(q, p) {
			t.Fatalf("escapes %v, text %q:\nquoted  %+v\npattern %+v", escapes, text, q, p)
		}
	}
	return found
}

// samples are values every rule finds, made when the tests run.
func samples() []string {
	var emails, phones strings.Builder
	for i := range 12 {
		fmt.Fprintf(&emails, "person%d@example.org, ", i)
		fmt.Fprintf(&phones, "0532 123 45 %02d; ", i)
	}
	return []string{
		join("AKIA", "QWERTYUIOPASDFGH"),
		join("gh", "p_", repeat("aB3", 12)),
		join("github_", "pat_", repeat("x1_", 21)),
		join("gl", "pat-", repeat("x9Z_", 6)),
		join("xo", "xb-", "123456789012-", repeat("ab12", 6)),
		join("https://hooks.slack.com/services/", "T0123ABCD", "/B0123ABCD/", repeat("Xy12", 6)),
		join("https://contoso", ".webhook.office.com/webhookb2/", repeat("a1-b2@c3/", 4)),
		join("https://prod-01.westeurope", ".logic.azure.com", ":443/workflows/abc/triggers/manual/paths/invoke?api-version=1&sp=%2F&sig=", repeat("Ab1_", 8)),
		join("sk", "_live_", repeat("Ab1", 9)),
		join("SG", ".", repeat("a", 22), ".", repeat("b", 43)),
		join("np", "m_", repeat("c", 36)),
		join("Account", "Key=", repeat("Ab1+", 21), "aa=="),
		join("AI", "za", repeat("Ab1_-", 7)),
		token(`{"alg":"HS256"}`, `{"sub":"1"}`),
		token(`{"alg":"none"}`, `{"sub":"1","exp":1}`),
		"postgres://admin:S3cr3t!x@db.internal:5432/app",
		"jdbc:sqlserver://db:1433;databaseName=app;user=sa;password=Pa55w0rd!x;",
		"Server=db;Database=app;User Id=sa;Password=Pa55w0rd!x;",
		join("$2a$10$", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0"),
		"10000000146", "4111 1111 1111 1111", "GB82WEST12345698765432", "TR33 0006 1005 1978 6457 8413 26",
		emails.String(), phones.String(), "10.1.2.3", "192.168.10.20",
		`"password":"Zx!9qwerty"`, `apiKey = 'k3Y-9f8a7s6d5'`, `token: "abc123XYZ987"`,
		"\nDB_PASSWORD=Qw3rty!uiop\n", "\nspring.datasource.username=app\n", "<password>Pa55w0rd!x</password>",
		join("-----BEGIN RSA PRIV", "ATE KEY-----\n", repeat("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n", 2),
			"-----END RSA PRIV", "ATE KEY-----"),
		// Microsoft's and .NET's.
		join("Endpoint=sb://erp.servicebus.windows.net/;SharedAccessKeyName=Root;Shared", "AccessKey=", repeat("Ab1+", 10), "Ab1="),
		"https://a.blob.core.windows.net/c/b?sp=r&se=2026-12-31&sv=2022-11-02&sr=b&sig=" + repeat("Ab1%2B", 4),
		`"ClientSecret": "` + join("abc", "8Q~", repeat("x1_.", 8)) + `"`,
		join("oy2", repeat("a1b2c3", 7), "x"),
		`<machineKey validationKey="` + repeat("A1B2C3D4", 8) + `" decryptionKey="` + repeat("0F1E2D3C", 6) + `" />`,
		`<masterKey p4:requiresEncryption="true"><!-- Warning --><value>` + repeat("Ab1+", 22) + `</value></masterKey>`,
		`"Default": "Server=.\\SQLEXPRESS;Database=Erp;User Id=sa;Password=Qw3rty!9z;TrustServerCertificate=True"`,
		`"User Id=scott;Password=T1ger!x;Data Source=orcl"`, `"cache.local:6380,password=R3dis!pass,ssl=True"`,
		`<add key="SmtpPassword" value="Sm7p!pass9" />`, `[{"name":"DB_PASSWORD","value":"Qw3rty!9z","slotSetting":false}]`,
		"\n- name: DB_PASSWORD\n  value: Qw3rty!9z\n", `"Jwt": {"Key": "k3Y-9f8a7s6d5!x"}`, "\njwt:\n  key: k3Y-9f8a7s6d5!x\n",
		`<setting name="ApiKey" serializeAs="String"><value>k3Y-9f8a7s6d5</value></setting>`,
		"Endpoint=https://erp.service.signalr.net;AccessKey=" + join(repeat("Ab1+", 10), "Ab1=") + ";Version=1.0;",
		"BlobEndpoint=https://a.blob.core.windows.net/;SharedAccessSignature=sv=2022-11-02&ss=b&sp=r&sig=" + repeat("Ab1%2B", 4),
		"\r\n- name: DB_PASSWORD\r\n  value: Qw3rty!9z\r\n", "\nauth:\n  - jwt: # signing\n      key: k3Y-9f8a7s6d5!x\n",
		// Escaped, in a list, below its name, in base64, after a space.
		`"password": "Zx!9\"q\\w\u0026erty"`, `{\"password\":\"Zx!9qw\\\"erty\"}`, "\n  - DB_PASSWORD=Qw3rty!uiop\n", "\npassword: |-\n  Qw3rty!9z\n",
		"client-key-data: " + pem64("RSA PRIVATE KEY"), "\nrequirepass Qw3rty!9z\nsentinel auth-pass main Qw3rty!9z\n",
		`{"auths":{"registry.example.org":{"auth":"` + b64("shop:Qw3rty!9z") + `"}}}`, "//registry.example.org/:_authToken=Qw3rty9z\n",
		"docker run -e DB_PASSWORD=Qw3rty!9z shop\n", "postgres://admin:S3cr3t!x@${DB_HOST}:5432/app",
	}
}

// pem64 is a PEM block of a kind in base64, as a kubeconfig holds it.
func pem64(kind string) string {
	block := "-----BEGIN " + kind + "-----\n" + repeat("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n", 5) + "-----END " + kind + "-----\n"
	return base64.StdEncoding.EncodeToString([]byte(block))
}

// mutated is a sample cut short, or with a character changed: what is near
// a match, for the bounds of a pattern to be tried.
func mutated(r *rand.Rand, s string) string {
	switch r.Intn(3) {
	case 0:
		return s[:r.Intn(len(s)+1)]
	case 1:
		const chars = "a0 .:@=-_\"'\n"
		i := r.Intn(len(s))
		return s[:i] + string(chars[r.Intn(len(chars))]) + s[i+1:]
	}
	return s
}

// pieces are what random texts are made of: the hints of the patterns, what
// comes around them, and runs long enough to reach their bounds.
func pieces() []string {
	return []string{
		" ", "  ", "\t", "\n", "\r\n", ".", ",", ";", ":", "=", "=>", "==", "&", "?", "/", "-", "_", "@", "\"", "'", "\\",
		"<", ">", "#", "$", "%", "+", "{", "}", "a", "Z", "x", "0", "5", "9", "ş", "İ", "€", "\xff", "\xc5",
		"ab12", "Qx9_", repeat("a", 7), repeat("b", 20), repeat("C", 40), repeat("9", 11), repeat("1", 16),
		repeat("x", 300), repeat("y", 1100), repeat("é", 70), repeat("ş", 210),
		"4111 1111 1111 1111", "4111-1111-1111-1111", "10000000146", "TR33 0006 1005 1978 6457 8413 26",
		"GB82WEST12345698765432", "https://", "http://", "postgres://", "user", ":pass", "p@ss", "@db.example.org",
		"@host:5432", "jdbc:", "jdbc:sqlserver://h:1433;databaseName=x;", "JDBC:mysql:", "password=", "PASSWORD=",
		"pwd=", "Pwd=", "server=", "Data Source=", "host=", "HostName=", "eyJ", "eyJhbGciOiJIUzI1NiJ9", ".eyJ",
		"eyJzdWIiOiIxIn0", join("-----BEGIN PRIV", "ATE KEY-----"), join("-----END PRIV", "ATE KEY-----"),
		"$2a$10$", "$2y$12$", "AccountKey=", "SG.", "npm_", "AIza", "sk_live_", "rk_live_", "xoxb-", "xox", "ghp_",
		"github_pat_", "glpat-", "AKIA", "ASIA", "https://hooks.slack.com/services/", "T0123456", "/B0123456/",
		".webhook.office.com/webhookb2/", "https://prod-01.westeurope", ".logic.azure.com", ":443",
		"/workflows/1/triggers?api-version=1", "&sig=", "?sig=", "+90", "05", "0 5", "0532 123 45 67",
		"+905321234567", "10.", "172.16.", "172.31.", "192.168.", "10.1.2.3", "1.2.3", "name", "password",
		"DB_PASSWORD", "token", "apiKey", "user", "export ", "<password>", "</password>",
		"SharedAccessKey=", "sv=2022-11-02", "&sig=", "8Q~", "oy2", `validationKey="`, `decryptionKey="`, "<masterKey>",
		"<value>", "</value>", "Password=", "Pwd=", "User Id=", "Data Source=", ":6380,", "ssl=True", `<add key="`,
		`" value="`, `" />`, `{"name":"`, `","value":"`, "- name: ", "\n  value: ", `"Jwt": {`, `"Key": "`, "jwt:\n  ",
		"key: ", "Integrated Security=True;", "'", "='",
		"AccessKey=", "SharedAccessSignature=", "=sv=2022-11-02", "\r\n", "\r", "Endpoint=https://x.service.signalr.net;",
		"$DB_PASS", "%s", "__TOKEN__", "/run/secrets/", "4096", "  - jwt:", " # ",
		`\"`, `\\`, `\\\"`, `\\u0026`, `\u0026`, `\"password\":\"`, "''", "'\\''", "  - ", " -e ", "ENV ", "|-\n  ", "${", "@${", "{{", pemBase64,
		"requirepass ", "sentinel ", "auth-pass main ", "auth_pass ", ":_authToken=", ":_password=", `"auth":"`,
	}
}

// randomText strings pieces and samples, whole or mutated, together.
func randomText(r *rand.Rand, ps, ss []string) string {
	var b strings.Builder
	for n := 1 + r.Intn(40); n > 0; n-- {
		if r.Intn(4) == 0 {
			b.WriteString(mutated(r, ss[r.Intn(len(ss))]))
		} else {
			b.WriteString(ps[r.Intn(len(ps))])
		}
	}
	return b.String()
}

func TestPartsLikeWhole(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	ps, ss := pieces(), samples()
	n, all := 3000, !testing.Short() && !raceOn
	if !all {
		n = 300
	}
	found := map[string]int{}
	for i := range n {
		text := randomText(r, ps, ss)
		if i < len(ss) {
			// Every sample once whole, among what it is not, so that no
			// rule is left to the luck of the draw.
			text += "\n" + ss[i] + "\n" + randomText(r, ps, ss)
		}
		for _, id := range samePartsAndWhole(t, text) {
			found[id]++
		}
	}
	// Every rule was found, near what it was not, or the test tells little.
	ids := []string{"password", "secret", "user-name", "password-hash", "connection-string-password"}
	for _, ru := range rules {
		ids = append(ids, ru.id)
	}
	for _, c := range countedRules {
		ids = append(ids, c.id)
	}
	least := 5
	if !all {
		least = 1
	}
	for _, id := range ids {
		if found[id] < least {
			t.Errorf("%s found %d times", id, found[id])
		}
	}
	t.Logf("found: %v", found)
	if all {
		if text, ok := uiScripts(); ok {
			samePartsAndWhole(t, text)
		}
	}
}

func FuzzPartsLikeWhole(f *testing.F) {
	r := rand.New(rand.NewSource(2))
	ps, ss := pieces(), samples()
	for range 50 {
		f.Add(randomText(r, ps, ss))
	}
	f.Fuzz(func(t *testing.T, text string) { samePartsAndWhole(t, text) })
}

// TestHostileTexts are texts made to slow a search down: hints by the
// thousand, runs that every hint would read to their end. A search that
// went back over them for every hint would take hours; one that does not
// takes a second at most.
func TestHostileTexts(t *testing.T) {
	size := 1 << 20
	if testing.Short() || raceOn {
		size = 1 << 16
	}
	fill := func(unit string) string { return repeat(unit, size/len(unit)) }
	texts := map[string]string{
		"tokens joined by dashes": fill("eyJaaaaaaaa-"),
		"tokens in a chain":       fill("eyJaaaaaaaa."),
		"addresses":               fill("a://b:c@"),
		"e-mail addresses":        fill("a@"),
		"phone numbers":           fill("05 "),
		"digits":                  fill("1 "),
		"capitals and digits":     fill("AB12 "),
		"quoted values":           fill(`a="` + repeat("b", 250) + "="),
		"spaces before names":     repeat(" ", size/2) + fill(`="x"`)[:size/2],
		"keys never ended":        fill(join("-----BEGIN PRIV", "ATE KEY-----", "\n")),
		"connection strings":      fill("server=a;password="),
		"assignments":             fill("password=x\n"),
		"passwords in quotes":     fill("server=a;password='"),
		"keys without objects":    fill(`}key="ab" `),
		"keys under a long line":  repeat("a", size/2) + "\n" + fill("  key: x\n")[:size/2],
		"keys in YAML":            fill("a:\n  key: b\n"),
		"named values":            fill(`<add key="password" value="x"/>{"name":"token","value":"y"}`),
		"names in YAML":           fill("- name: password\n  value: x\n"),
		"quotes never closed":     fill(`password='`) + fill(`token=\"x`),
		"quotes escaped":          fill(`password="\`) + fill(`password=\"\\\`),
		"names in values":         fill(`a="b=\"c='d=\'`),
		"values below":            fill("password: |\n") + repeat("\n", size/2),
		"words in a comment":      repeat(" ", size/2) + "# " + fill("A_TOKEN=x "),
		"keys in base64":          fill(pemBase64),
		"settings with a space":   fill("requirepass x\nsentinel auth-pass "),
	}
	for name, text := range texts {
		start := time.Now()
		for ctx := Code; ctx <= Config; ctx++ {
			Find(text, Options{Context: ctx})
		}
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%s: %v", name, d)
		} else {
			t.Logf("%s: %v", name, d)
		}
	}
}

// uiScripts are the UI's own scripts, a long text of the kind a scan reads.
func uiScripts() (string, bool) {
	var sb strings.Builder
	for _, name := range []string{"app.js", "logs.js", "registry.js"} {
		data, err := os.ReadFile(filepath.Join("..", "ui", "static", name))
		if err != nil {
			return "", false
		}
		sb.Write(data)
	}
	return sb.String(), true
}

// BenchmarkScript reads the UI's scripts, as a scan reads a page's.
func BenchmarkScript(b *testing.B) {
	text, ok := uiScripts()
	if !ok {
		b.Skip("no scripts")
	}
	for _, ctx := range []Context{Code, Data} {
		b.Run([]string{"code", "data"}[ctx], func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for range b.N {
				Find(text, Options{Context: ctx})
			}
		})
	}
}
