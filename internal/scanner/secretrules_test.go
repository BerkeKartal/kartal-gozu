package scanner

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// found is what a rule finds in a file, as Trivy runs it: the rule's path
// and keywords pick the file, its pattern finds, an allow rule (by the
// whole match, or by the path) lets a find go. It answers the secrets.
func found(t *testing.T, r secretRule, path, content string) []string {
	t.Helper()
	if r.Path != "" && !regexp.MustCompile(r.Path).MatchString(path) {
		return nil
	}
	for _, a := range r.AllowRules {
		if a.Path != "" && regexp.MustCompile(a.Path).MatchString(path) {
			return nil
		}
	}
	lower := strings.ToLower(content)
	hit := false
	for _, k := range r.Keywords {
		hit = hit || strings.Contains(lower, strings.ToLower(k))
	}
	if !hit {
		return nil
	}
	re := regexp.MustCompile(r.Regex)
	g := re.SubexpIndex(r.SecretGroupName)
	var out []string
next:
	for _, m := range re.FindAllStringSubmatchIndex(content, -1) {
		whole := content[m[0]:m[1]]
		for _, a := range r.AllowRules {
			if a.Regex != "" && regexp.MustCompile(a.Regex).MatchString(whole) {
				continue next
			}
		}
		out = append(out, content[m[2*g]:m[2*g+1]])
	}
	return out
}

// findAll is what all the rules find in a file, as rule=secret.
func findAll(t *testing.T, path, content string) []string {
	var out []string
	for _, r := range secretRules {
		for _, s := range found(t, r, path, content) {
			out = append(out, strings.TrimPrefix(r.ID, "kartal-")+"="+s)
		}
	}
	sort.Strings(out)
	return out
}

func TestSecretRulesAreWellMade(t *testing.T) {
	var cfg struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(secretConfigFile(), &cfg); err != nil || len(cfg.Rules) != len(secretRules) {
		t.Fatalf("config %v %d", err, len(cfg.Rules))
	}
	ids := map[string]bool{}
	for _, r := range secretRules {
		if ids[r.ID] || !strings.HasPrefix(r.ID, "kartal-") || r.Category != SecretCategory || Rank(r.Severity) < 1 || r.Title == "" || len(r.Keywords) == 0 {
			t.Fatalf("rule %+v", r)
		}
		ids[r.ID] = true
		re := regexp.MustCompile(r.Regex)
		if re.SubexpIndex(r.SecretGroupName) < 0 {
			t.Fatalf("%s has no group %q", r.ID, r.SecretGroupName)
		}
		regexp.MustCompile(r.Path)
		for _, a := range r.AllowRules {
			regexp.MustCompile(a.Regex)
			regexp.MustCompile(a.Path)
		}
		// Each keyword is in what each match holds, or Trivy would skip
		// files the pattern finds in.
		for _, k := range r.Keywords {
			if k != strings.ToLower(k) && k != "<add" {
				t.Fatalf("%s: keyword %q is not lower case", r.ID, k)
			}
		}
	}
	// For trying them with Trivy itself.
	if out := os.Getenv("KARTAL_SECRET_CONFIG_OUT"); out != "" {
		if err := os.WriteFile(out, secretConfigFile(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecretRules(t *testing.T) {
	pw, smtp, key := "Sql"+"Pa55w0rd!x", "Smtp"+"S3cretValue", "9F3C1B2A"+"7D4E5F60718293A4B5C6D7E8F9012345"
	for _, c := range []struct {
		path, content string
		want          []string
	}{
		{"app/appsettings.json", `{
  "ConnectionStrings": {"Default": "Server=db,1433;Database=Shop;User Id=shop;Password=` + pw + `;TrustServerCertificate=True",
    "Other": "Data Source=db;Initial Catalog=x;Integrated Security=true", "Templated": "Server=db;Password=${DB_PASSWORD}", "Octo": "Server=db;Pwd=#{Pwd}#"},
  "Smtp": {"Host": "mail.example.org", "Password": "` + smtp + `", "TokenLifetime": "00:30:00", "PasswordHasher": "Argon2Hasher"},
  "Jwt": {"Key": "${JWT_KEY}", "Issuer": "shop", "SigningKey": "#{SigningKey}#"},
  "ApiKey": "__API_KEY__", "TokenEndpoint": "https://login.example.org/token", "ClientSecret": "abc123def456ghi",
  "Labels": {"password": "Parolanız", "forgotPassword": "Forgot your password?", "PasswordLength": "12"}
}`, []string{"connection-string-password=" + pw, "json-secret=" + smtp, "json-secret=abc123def456ghi"}},
		{"app/web.config", `<configuration><appSettings>
  <add key="PaymentApiSecret" value="pay_` + smtp + `" />
  <add key="Theme" value="dark" />
  <add key="ApiToken" value="#{ApiToken}#" />
</appSettings>
<connectionStrings><add name="Db" connectionString="Server=db;Database=x;User ID=sa;Password=` + pw + `" /></connectionStrings>
<system.web><machineKey validationKey="` + key + key + `" decryptionKey="` + key + `" validation="HMACSHA256" /></system.web>
</configuration>`, []string{"app-setting-secret=pay_" + smtp, "connection-string-password=" + pw, "machine-key=" + key, "machine-key=" + key + key}},
		{"app/.env", "DB_PASSWORD=" + pw + "\nAPP_NAME=shop\nREDIS_TOKEN=$REDIS_TOKEN\nexport API_KEY=\"k3y-" + smtp + "\"\nSESSION_SECRET=\nDEBUG_TOKEN=true\n",
			[]string{"env-secret=\"k3y-" + smtp + "\"", "env-secret=" + pw}},
		{"BOOT-INF/classes/application.properties", "spring.datasource.url=jdbc:sqlserver://db;databaseName=x\nspring.datasource.password=" + pw + "\nspring.mail.password=${MAIL_PASSWORD}\n",
			[]string{"env-secret=" + pw}},
		{"etc/app/config.yaml", "db:\n  host: db\n  password: \"" + pw + "\"\n  token: \"{{ .Values.token }}\"\n", []string{"env-secret=\"" + pw + "\""}},
		// What packages bring is theirs.
		{"app/node_modules/some-lib/test/config.json", `{"password": "` + smtp + `"}`, nil},
		{"usr/lib/python3/site-packages/x/settings.ini", "password = " + pw, nil},
		// Code is not configuration.
		{"app/Program.cs", `var cs = "Server=db;Password=` + pw + `";`, nil},
	} {
		if got := findAll(t, c.path, c.content); strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s:\n got %q\nwant %q", c.path, got, c.want)
		}
	}
}

func TestExcerpt(t *testing.T) {
	if got := excerpt("  short ***** line  ", 160); got != "short ***** line" {
		t.Fatalf("short %q", got)
	}
	long := strings.Repeat("a", 300) + "Password=*****;" + strings.Repeat("b", 300)
	got := excerpt(long, 60)
	if !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, "…") || !strings.Contains(got, "Password=*****") || len([]rune(got)) != 62 {
		t.Fatalf("long %q", got)
	}
	if got := excerpt("*****"+strings.Repeat("c", 100), 20); strings.HasPrefix(got, "…") || !strings.HasPrefix(got, "*****") {
		t.Fatalf("at the start %q", got)
	}
	if got := excerpt(strings.Repeat("é", 100), 10); got != strings.Repeat("é", 10)+"…" {
		t.Fatalf("runes %q", got)
	}
}

func TestScanWithoutSecrets(t *testing.T) {
	_, c, logPath := fake(t, Config{NoSecrets: true})
	res, err := c.Scan(context.Background(), Request{Image: image})
	if err != nil {
		t.Fatal(err)
	}
	// The report is what Trivy wrote; the scan only says it did not look.
	if res.Report.SecretsScanned {
		t.Fatal("secrets were looked for")
	}
	for _, cl := range calls(t, logPath) {
		if cl.Args[0] != "image" || cl.Args[len(cl.Args)-1] != image {
			continue
		}
		args := strings.Join(cl.Args, " ")
		if !strings.Contains(args, "--scanners vuln ") || strings.Contains(args, "secret") {
			t.Fatalf("args %s", args)
		}
	}
}

func TestLayerStep(t *testing.T) {
	for in, want := range map[string]string{
		"":                                    "",
		"/bin/sh -c apk add --no-cache curl":  "RUN apk add --no-cache curl",
		"RUN /bin/sh -c rm /tmp/x # buildkit": "RUN /bin/sh -c rm /tmp/x",
		"/bin/sh -c #(nop)  ENV A=b":          "ENV A=b",
		"COPY dir:" + strings.Repeat("ab", 32) + " in /app/ ": "COPY … in /app/",
	} {
		if got := layerStep(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Too many secrets keep the most severe, wherever Trivy reported them.
func TestTooManySecrets(t *testing.T) {
	type sec struct {
		RuleID, Severity, Match string
		StartLine               int
	}
	type result struct {
		Target  string `json:"Target"`
		Secrets []sec  `json:"Secrets"`
	}
	var many []sec
	for i := range maxSecrets + 5 {
		many = append(many, sec{RuleID: "generic", Severity: "LOW", Match: "token=*****", StartLine: i + 1})
	}
	raw, _ := json.Marshal(map[string]any{"Results": []result{{Target: "/a/many.txt", Secrets: many},
		{Target: "/z/last.env", Secrets: []sec{{RuleID: "aws-secret-access-key", Severity: "CRITICAL", Match: "AWS_SECRET_ACCESS_KEY=*****", StartLine: 1}}}}})
	rep, err := Trim(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Secrets) != maxSecrets || rep.SecretsOmitted != 6 || rep.Secrets[0].Rule != "aws-secret-access-key" || rep.Secrets[0].Target != "/z/last.env" {
		t.Fatalf("%d secrets, %d omitted, first %+v", len(rep.Secrets), rep.SecretsOmitted, rep.Secrets[0])
	}
}

// A line is shown unless something on it still looks like a secret: user
// names and the addresses of a private network are none.
func TestShownMatch(t *testing.T) {
	for _, line := range []string{
		`ConnectionStrings__Default=Server=10.20.30.40;Database=shop;User Id=shop;Password=**********`,
		`{"user": "shop", "password": "**********"}`,
	} {
		if got := shownMatch("generic", line); got != line {
			t.Errorf("%q: %q", line, got)
		}
	}
	tok := "ghp_" + strings.Repeat("a1B2", 9)
	for _, line := range []string{`password=***** token=` + tok, `password=***** other_password=` + "Hq7Lm3" + "Np9Rt2"} {
		if got := shownMatch("generic", line); got != "" {
			t.Errorf("%q: %q", line, got)
		}
	}
}

// A step of the build shows no secret it was run with.
func TestLayerStepHidesSecrets(t *testing.T) {
	pw := "Sup3r" + "S3cret9"
	for _, in := range []string{
		"/bin/sh -c echo DB_PASSWORD=" + pw + " > /app/.env",
		"/bin/sh -c curl -fsSL https://ci:" + pw + "@git.example.org/x.tgz | tar xz",
		"RUN /bin/sh -c ./configure --db-password=" + pw + " # buildkit",
	} {
		if got := layerStep(in); strings.Contains(got, pw) || got != "RUN …" {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := layerStep("/bin/sh -c useradd -u 1000 app && mkdir /data"); got != "RUN useradd -u 1000 app && mkdir /data" {
		t.Errorf("%q", got)
	}
}

// Settings about secrets, and values no secret looks like, are no secret
// in a properties or YAML file either.
func TestSettingsAboutSecrets(t *testing.T) {
	pw := "Sql" + "Pa55w0rd!x"
	yaml := `spring:
  security:
    oauth2:
      client:
        provider:
          keycloak:
            token-uri: https://login.example.org/realms/shop/protocol/openid-connect/token
jwt:
  secret-key-file: /etc/app/jwt.key
  token-ttl: 3600s
  password-encoder: bcrypt
  token-header: Authorization
k8s:
  secretName: shop-db
db:
  password: "` + pw + `"
`
	if got := findAll(t, "BOOT-INF/classes/application.yaml", yaml); strings.Join(got, " ") != "env-secret=\""+pw+"\"" {
		t.Errorf("%q", got)
	}
	props := "app.token.url=https://login.example.org/token\napp.secret.dir=/run/secrets\napp.password=" + pw + "\n"
	if got := findAll(t, "app/application.properties", props); strings.Join(got, " ") != "env-secret="+pw {
		t.Errorf("%q", got)
	}
}

// A password that ends like a number is one all the same.
func TestPasswordsEndingInNumbers(t *testing.T) {
	pw := "Kartal" + ":2024"
	for _, c := range []struct{ path, content string }{
		{"app/.env", "DB_PASSWORD=" + pw + "\n"},
		{"app/application.yaml", "db:\n  password: " + pw + "\n"},
	} {
		if got := findAll(t, c.path, c.content); strings.Join(got, " ") != "env-secret="+pw {
			t.Errorf("%s: %q", c.path, got)
		}
	}
}

// The operating system's nsswitch.conf, in nearly every image, holds no
// secret; an app's .conf file with a password still does.
func TestSystemFiles(t *testing.T) {
	nss := "passwd:         files\ngroup:          files\nshadow:         files\ngshadow:        files\n\nhosts:          files dns\n"
	for _, path := range []string{"etc/nsswitch.conf", "/etc/nsswitch.conf", "etc/authselect/nsswitch.conf"} {
		if got := findAll(t, path, nss); len(got) != 0 {
			t.Errorf("%s: %v", path, got)
		}
	}
	pw := "Sql" + "Pa55w0rd!x"
	if got := findAll(t, "etc/shop/app.conf", "db_password = "+pw+"\n"); strings.Join(got, " ") != "env-secret="+pw {
		t.Errorf("app.conf: %v", got)
	}
}

// A dependency's version is no secret, and neither are the keys Next.js
// makes for its preview mode; a secret next to them still is.
func TestDatabaseAndRealmFiles(t *testing.T) {
	pw, pw2, pw3, client := "Sql"+"Pa55w0rd!x", "Zt4Wq"+"8Mn2Kp6", "Rb5Yc"+"7Vn3Ld", "cl1ent-"+"S3cretValue"
	realm := `{"realm": "shop", "clients": [{"clientId": "api", "secret": "` + client + `"}],
  "users": [
    {"username": "ann", "credentials": [
        {
          "type": "password",
          "value": "` + pw + `",
          "temporary": false
        }]},
    {"username": "bob", "credentials": [{"type": "password", "value": "${BOB_PASSWORD}"}]},
    {"username": "cem", "credentials": [{"temporary": false, "type": "password", "userLabel": "My password", "value": "` + pw2 + `"}]},
    {"username": "dan", "credentials": [{"value": "` + pw3 + `", "temporary": true, "type": "password"}]},
    {"username": "eda", "credentials": [{"value": "${EDA_PASSWORD}", "type": "password"}]}]}`
	for _, c := range []struct {
		path, content string
		want          []string
	}{
		{"opt/keycloak/data/import/shop-realm.json", realm,
			[]string{"json-secret=" + client, "keycloak-password-first=" + pw3, "keycloak-password=" + pw, "keycloak-password=" + pw2}},
		{"docker-entrypoint-initdb.d/10-roles.sql", "CREATE ROLE app LOGIN PASSWORD '" + pw + "';\nCREATE ROLE ro LOGIN PASSWORD '${RO_PASSWORD}';\n",
			[]string{"sql-password=" + pw}},
		{"docker-entrypoint-initdb.d/20-users.sh", "mysql <<'SQL'\nCREATE USER 'app'@'%'\n  IDENTIFIED WITH mysql_native_password BY '" + pw + "';\nSQL\n",
			[]string{"sql-password=" + pw}},
		{"docker-entrypoint-initdb.d/21-users.sql", "CREATE USER 'ro'@'%' IDENTIFIED BY 'Ro\\'" + pw2 + "';\n",
			[]string{"sql-password=Ro\\'" + pw2}},
		// psql's variables: the password comes from the environment.
		{"docker-entrypoint-initdb.d/30-psql.sh", "psql -v app_password=\"$APP_PASSWORD\" <<'SQL'\nCREATE ROLE app LOGIN PASSWORD :'app_password';\nSQL\n", nil},
		{"usr/lib/node_modules/pg/test/setup.sql", "CREATE USER test PASSWORD '" + pw + "';\n", nil},
	} {
		if got := findAll(t, c.path, c.content); strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s:\n got %q\nwant %q", c.path, got, c.want)
		}
	}
}

func TestFrameworkFiles(t *testing.T) {
	pw := "Sql" + "Pa55w0rd!x"
	pkg := `{"dependencies": {"otp-password-input": "^2.0.1", "react-otp-password": "~1.4", "password-validator": "5.3.0",
  "secret-handshake": "1.x", "token-kit": "2.0.0-rc.1"}, "config": {"smtpPassword": "` + pw + `"}}`
	if got := findAll(t, "app/package.json", pkg); strings.Join(got, " ") != "json-secret="+pw {
		t.Errorf("package.json: %v", got)
	}
	hex := strings.Repeat("ab12", 16)
	prerender := `{"version":4,"preview":{"previewModeId":"` + hex + `","previewModeSigningKey":"` + hex + `","previewModeEncryptionKey":"` + hex + `"}}`
	if got := findAll(t, "app/.next/prerender-manifest.json", prerender); len(got) != 0 {
		t.Errorf("prerender-manifest.json: %v", got)
	}
	middleware := `{"middleware":{"/":{"env":{"__NEXT_BUILD_ID":"x1","__NEXT_PREVIEW_MODE_SIGNING_KEY":"` + hex + `","NEXTAUTH_SECRET":"` + pw + `"}}}}`
	if got := findAll(t, "app/.next/server/middleware-manifest.json", middleware); strings.Join(got, " ") != "json-secret="+pw {
		t.Errorf("middleware-manifest.json: %v", got)
	}
	if got := findAll(t, "app/pubspec.yaml", "dependencies:\n  otp_password_input: ^1.0.0\n  secret_box: ~2.1.3\n"); len(got) != 0 {
		t.Errorf("pubspec.yaml: %v", got)
	}
}

// No part of a secret is left bare on the line a report shows: a value is
// found whole, whatever it holds and however it is quoted.
func TestSecretsAreMaskedWhole(t *testing.T) {
	const rest = "kalan99" // how each value ends
	for _, c := range []struct{ path, content string }{
		{"app/.env", "DB_PASSWORD=Kartal#2024" + rest},
		{"app/.env", `DB_PASSWORD="Kartal 2024 ` + rest + `"`},
		{"app/.env", `DB_PASSWORD="abcdef\"` + rest + `" # old`},
		{"app/.env", `DB_PASSWORD='abcdef''` + rest + `'`},
		{"app/.env", `DB_PASSWORD='it'\''s ` + rest + `'`},
		{"app/.env", `DB_PASSWORD=abcd'` + rest},
		{"app/.env", `DB_PASSWORD="abcdef` + rest},
		{"etc/app.yaml", "db:\n  password: abcd efgh " + rest + "\n  host: db"},
		{"app/appsettings.json", `{"SmtpPassword": "abcdef\"` + rest + `", "Host": "mail"}`},
		{"app/appsettings.json", `{"SmtpPassword": "abcdef\\` + rest + `", "Host": "mail"}`},
		{"app/appsettings.json", `{"Db": "Server=db;Database=a;User Id=sa;Password=Ab1x{` + rest + `};Encrypt=True"}`},
		{"app/appsettings.json", `{"Db": "Server=db;Database=a;User Id=sa;Password=Ab1x y>` + rest + `;Encrypt=True"}`},
	} {
		got := findAll(t, c.path, c.content)
		if len(got) == 0 {
			t.Errorf("%s: nothing found in %q", c.path, c.content)
			continue
		}
		// As Trivy does: every find masked, the rest of its line shown.
		line := c.content
		for _, g := range got {
			_, secret, _ := strings.Cut(g, "=")
			line = strings.ReplaceAll(line, secret, strings.Repeat("*", len(secret)))
		}
		if strings.Contains(line, rest) {
			t.Errorf("%q is shown as %q", c.content, line)
		}
	}
	// What stands for a value kept elsewhere is none, nor a word with a
	// comment after it.
	for _, v := range []string{"!vault |", "!secret db_password", "*db-password", "arn:aws:secretsmanager:eu-west-1:1:secret:db", "op://shop/db/password",
		"`cat /run/secrets/db`", "@Microsoft.KeyVault(SecretUri=https://shop.vault.example.org/secrets/db)", "true # asked for", `"none",`} {
		if got := findAll(t, "etc/app.yaml", "db:\n  password: "+v+"\n"); len(got) != 0 {
			t.Errorf("%q: %q", v, got)
		}
	}
}

// What a rule left of a secret after its part of it is not shown, in the
// reports kept from before either.
func TestHideRests(t *testing.T) {
	for _, c := range []struct{ rule, line, want string }{
		{"kartal-env-secret", "DB_PASSWORD=******#2024x", "DB_PASSWORD=*********…"},
		{"kartal-env-secret", `DB_PASSWORD="****** 2024 gizli"`, `DB_PASSWORD="*********…`},
		{"kartal-env-secret", `DB_PASSWORD="******"`, `DB_PASSWORD="******"`},
		{"kartal-env-secret", "DB_PASSWORD=******", "DB_PASSWORD=******"},
		{"kartal-json-secret", `{"smtpPassword": "*********"kalan99", "a": 1}`, `{"smtpPassword": "************…`},
		{"kartal-json-secret", `{"smtpPassword": "*********", "host": "mail"}`, `{"smtpPassword": "*********", "host": "mail"}`},
		{"kartal-connection-string-password", `"Server=db;Password=****{kalan99};Encrypt=True"`, `"Server=db;Password=*******…;Encrypt=True"`},
		{"kartal-connection-string-password", `"Server=db;Password=****;Encrypt=True"`, `"Server=db;Password=****;Encrypt=True"`},
		{"generic", "https://ci:*****@git.example.org/x?token=*****&y=1", "https://ci:*****@git.example.org/x?token=*****&y=1"},
		{"generic", "a=***** b=*****kalan99", "a=***** b=********…"},
		{"generic", "nothing masked", "nothing masked"},
	} {
		s := []Secret{{Rule: c.rule, Match: c.line}}
		HideRests(s)
		if s[0].Match != c.want {
			t.Errorf("%s: %q is %q, want %q", c.rule, c.line, s[0].Match, c.want)
		}
		if HideRests(s); s[0].Match != c.want {
			t.Errorf("%s: %q is %q the second time", c.rule, c.line, s[0].Match)
		}
	}
}
