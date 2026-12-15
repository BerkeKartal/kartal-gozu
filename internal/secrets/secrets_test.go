package secrets

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The secrets below are made when the tests run, never written whole in
// the source: a repository's own secret scanning would take them for real.
func join(parts ...string) string { return strings.Join(parts, "") }

func repeat(s string, n int) string { return strings.Repeat(s, n) }

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func token(header, payload string) string {
	return b64(header) + "." + b64(payload) + "." + b64("signature-bytes")
}

func rulesOf(ms []Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Rule)
	}
	return out
}

func find(t *testing.T, ms []Match, rule string) Match {
	t.Helper()
	for _, m := range ms {
		if m.Rule == rule {
			return m
		}
	}
	t.Fatalf("no %s among %v", rule, rulesOf(ms))
	return Match{}
}

func none(t *testing.T, ms []Match, rule string) {
	t.Helper()
	for _, m := range ms {
		if m.Rule == rule {
			t.Fatalf("unexpected %s: %+v", rule, m)
		}
	}
}

// noRaw checks that no value found is repeated whole in what a match shows.
func noRaw(t *testing.T, ms []Match, raws ...string) {
	t.Helper()
	for _, m := range ms {
		for _, raw := range raws {
			if len(raw) >= 6 && (strings.Contains(m.Masked, raw) || strings.Contains(m.Excerpt, raw)) {
				t.Fatalf("%s shows %q whole: masked %q, excerpt %q", m.Rule, raw, m.Masked, m.Excerpt)
			}
		}
	}
}

func TestProviderTokens(t *testing.T) {
	aws := join("AKIA", "QWERTYUIOPASDFGH")
	gh := join("gh", "p_", repeat("aB3", 12))
	gl := join("gl", "pat-", repeat("x9Z_", 6))
	slack := join("xo", "xb-", "123456789012-", repeat("ab12", 6))
	stripe := join("sk", "_live_", repeat("Ab1", 9))
	sg := join("SG", ".", repeat("a", 22), ".", repeat("b", 43))
	npm := join("np", "m_", repeat("c", 36))
	text := fmt.Sprintf("const a=%q;\nconst b=%q;\nexport GL=%s\nslack %s\nstripe=%q\nmail=%s npm=%s\n", aws, gh, gl, slack, stripe, sg, npm)
	ms := Find(text, Options{Context: Code})
	for _, r := range []string{"aws-access-key", "github-token", "gitlab-token", "slack-token", "stripe-key", "sendgrid-key", "npm-token"} {
		find(t, ms, r)
	}
	if m := find(t, ms, "stripe-key"); m.Severity != Critical || m.Line != 5 {
		t.Fatalf("stripe: %+v", m)
	}
	noRaw(t, ms, aws, gh, gl, slack, stripe, sg, npm)
	// The example key of AWS's own documentation is no secret.
	if ms := Find(join("AKIA", "IOSFODNN7EXAMPLE"), Options{}); len(ms) != 0 {
		t.Fatalf("example key: %v", rulesOf(ms))
	}
}

func TestPrivateKey(t *testing.T) {
	begin, end := join("-----BEGIN RSA PRIV", "ATE KEY-----"), join("-----END RSA PRIV", "ATE KEY-----")
	body := repeat("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n", 4)
	ms := Find("key:\n"+begin+"\n"+body+end+"\n", Options{Context: Config})
	m := find(t, ms, "private-key")
	if m.Severity != Critical || !strings.HasPrefix(m.Masked, begin) || m.Line != 2 {
		t.Fatalf("%+v", m)
	}
	noRaw(t, ms, "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun")
	// A crypto library's markers, with code between them, are no key.
	lib := `var h="` + join("-----BEGIN PRIV", "ATE KEY-----") + `";function p(x){return x.split("\n")}var t="` + join("-----END PRIV", "ATE KEY-----") + `";`
	if ms := Find(lib, Options{Context: Code}); len(ms) != 0 {
		t.Fatalf("library: %v", rulesOf(ms))
	}
}

func TestJWT(t *testing.T) {
	now = func() time.Time { return time.Unix(2_000_000_000, 0) }
	defer func() { now = time.Now }()
	live := token(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"42","exp":2100000000}`)
	expired := token(`{"alg":"RS256"}`, `{"sub":"42","exp":1000000000}`)
	unsigned := b64(`{"alg":"none"}`) + "." + b64(`{"sub":"admin","role":"x"}`) + "."
	ms := Find("a="+live+"\nb="+expired+"\nc="+unsigned+"\n", Options{Context: Code})
	var sev []string
	for _, m := range ms {
		if m.Rule == "jwt" {
			sev = append(sev, m.Severity+":"+m.Title)
		}
	}
	want := "HIGH:Unsigned JSON Web Token (alg none),MEDIUM:JSON Web Token,LOW:Expired JSON Web Token"
	if strings.Join(sev, ",") != want {
		t.Fatalf("got %v", sev)
	}
	// What the scanner sent comes back in answers: no finding.
	if ms := Find(`{"token":"`+live+`"}`, Options{Context: Data, Ignore: []string{"Bearer " + live}}); len(ms) != 0 {
		t.Fatalf("own token: %v", rulesOf(ms))
	}
	// Base64 that is not a token's header.
	if ms := Find("eyJub3QganNvbg.eyJzdWIiOiIxIn0.x", Options{}); len(ms) != 0 {
		t.Fatalf("not a token: %v", rulesOf(ms))
	}
}

func TestPasswordsInAddresses(t *testing.T) {
	text := join("DATABASE_URL=postgres://app:", "S3cr3t!x", "@db.internal:5432/app\n") +
		join("url: jdbc:sqlserver://db:1433;databaseName=erp;user=sa;password=", "Pa55word", "\n") +
		join(`"Default": "Server=db;Database=x;User Id=sa;Password=`, "Q1w2e3r4", `;"`, "\n") +
		"TEMPLATE=https://user:${PASS}@host/\n" +
		// Redis takes a password without a user.
		join("REDIS_URL=redis://:", "Kp9xV2mQ", "@redis:6379/0\n")
	ms := Find(text, Options{Context: Config})
	if m := find(t, ms, "url-password"); m.Key != "postgres://app" || m.Line != 1 {
		t.Fatalf("%+v", m)
	}
	find(t, ms, "jdbc-password")
	find(t, ms, "connection-string-password")
	if n := len(ms); n != 4 || ms[3].Rule != "url-password" || ms[3].Key != "redis://" || ms[3].Line != 5 {
		t.Fatalf("want 4, got %+v", ms)
	}
	noRaw(t, ms, "S3cr3t!x", "Pa55word", "Q1w2e3r4", "Kp9xV2mQ")
}

// Options that set a name among other words: JAVA_OPTS, a command line.
func TestOptions(t *testing.T) {
	pw, tok := join("Hq7Lm3", "Np9Rt2"), join("Zx8Cv6", "Bn4Mm2Lk")
	text := "JAVA_OPTS=-Xmx512m -Dspring.datasource.password=" + pw + " -Dfile.encoding=UTF-8\n" +
		"ARGS=--verbose --api-token=" + tok + " --password-file=/run/secrets/pw --db-password=${DB_PASSWORD}\n"
	ms := Find(text, Options{Context: Config})
	var got []string
	for _, m := range ms {
		got = append(got, m.Rule+" "+m.Key)
	}
	if fmt.Sprint(got) != "[password spring.datasource.password secret api-token]" {
		t.Fatalf("%q", got)
	}
	noRaw(t, ms, pw, tok)
	// Code says --x=y in its own ways: it is left to the rules of code.
	if ms := Find(`run("--api-token=`+tok+`")`, Options{Context: Code}); len(ms) != 0 {
		t.Fatalf("code: %v", rulesOf(ms))
	}
}

func TestConfigFiles(t *testing.T) {
	env := "# settings\nDB_PASSWORD=hunter2x\nAPI_TOKEN=abcd1234efgh5678\nDB_USER=app\nPASSWORD_MIN_LENGTH=8\n" +
		"SECRET_NAME=foo\nREDIS_PASSWORD=${REDIS_PASSWORD}\nMASKED_SECRET=******\nexport OTHER_PASS='q!w2e3'  # quoted\n"
	ms := Find(env, Options{Context: Config})
	got := map[string]string{}
	for _, m := range ms {
		got[m.Key] = m.Rule
	}
	want := map[string]string{"DB_PASSWORD": "password", "API_TOKEN": "secret", "DB_USER": "user-name", "OTHER_PASS": "password"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	noRaw(t, ms, "hunter2x", "abcd1234efgh5678", "q!w2e3")
	if m := find(t, ms, "user-name"); m.Masked != "app" || m.Severity != Low {
		t.Fatalf("user: %+v", m)
	}

	props := "spring.datasource.username=erp\nspring.datasource.password=s3cr3t\nserver.ssl.key-store-password=changeit\n"
	ms = Find(props, Options{Context: Config})
	if n := len(ms); n != 3 {
		t.Fatalf("properties: %v", rulesOf(ms))
	}

	yaml := "datasource:\n  username: app\n  password: 'Qwe!2345'\n  passwordPolicy: strict\n"
	ms = Find(yaml, Options{Context: Config})
	if m := find(t, ms, "password"); m.Line != 3 || m.Key != "password" {
		t.Fatalf("yaml: %+v", m)
	}

	xml := "<datasource>\n<user-name>appuser</user-name>\n<password>Gizli.123</password>\n</datasource>"
	ms = Find(xml, Options{Context: Config})
	find(t, ms, "password")
	find(t, ms, "user-name")
	noRaw(t, ms, "Gizli.123")
}

func TestCodeIsTakenStrictly(t *testing.T) {
	js := `a={type:"password",placeholder:"Şifre",password:"Şifre",label:"Password",autoComplete:"new-password",` +
		`credentials:"same-origin",passwordPolicy:"min8",token:"accessToken",msg:"Parola alanı zorunludur",` +
		`apiKey:"` + join("k9F2mQ7x", "L4pZ8wR1") + `",adminPassword:"` + join("P@ss", "w0rd!") + `",` +
		`version:"1.2.3",color:"#ffffff",path:"/api/v1/token",csrfToken:"` + join("a1b2c3", "d4e5f6g7") + `"}`
	ms := Find(js, Options{Context: Code})
	got := map[string]string{}
	for _, m := range ms {
		got[m.Key] = m.Rule
	}
	want := map[string]string{"apiKey": "secret", "adminPassword": "password"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// User names and personal data are not looked for in code.
	if ms := Find(`u={username:"ali",tc:"10000000146"}`, Options{Context: Code}); len(ms) != 0 {
		t.Fatalf("code: %v", rulesOf(ms))
	}
}

func TestDataAnswers(t *testing.T) {
	hash := join("$2a$10$", repeat("N9qo8uLOickgx2ZMRZoMye", 2), "IjZAgcfl7p92ldGxad68LJZdL17lhWy")[:60]
	body := `{"users":[{"username":"ali","password":"` + hash + `","tc":"10000000146","card":"4111 1111 1111 1111"},` +
		`{"username":"veli","passwordHash":"5f4dcc3b5aa765d61d8327deb882cf99"}]}`
	ms := Find(body, Options{Context: Data})
	n := 0
	for _, m := range ms {
		if m.Rule == "password-hash" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("want two password hashes, got %v", rulesOf(ms))
	}
	none(t, ms, "user-name")
	if m := find(t, ms, "national-id"); m.Severity != High || strings.Contains(m.Masked, "10000000146") {
		t.Fatalf("%+v", m)
	}
	if m := find(t, ms, "card-number"); m.Masked != "4111…11 (16)" {
		t.Fatalf("%+v", m)
	}
	// Numbers that fail their check digits are no identity or card numbers.
	if ms := Find(`{"id":"10000000147","n":"4111111111111112"}`, Options{Context: Data}); len(ms) != 0 {
		t.Fatalf("bad check digits: %v", rulesOf(ms))
	}
}

// validIBAN makes an IBAN with the check digits that make it valid.
func validIBAN(country, bban string) string {
	num := ""
	for _, r := range bban + country + "00" {
		if r >= 'A' && r <= 'Z' {
			num += fmt.Sprint(int(r-'A') + 10)
		} else {
			num += string(r)
		}
	}
	n, _ := new(big.Int).SetString(num, 10)
	check := 98 - new(big.Int).Mod(n, big.NewInt(97)).Int64()
	return fmt.Sprintf("%s%02d%s", country, check, bban)
}

func TestPersonalData(t *testing.T) {
	ib := validIBAN("TR", "0006100519786457841326")
	var b strings.Builder
	fmt.Fprintf(&b, `{"iban":%q,"people":[`, ib)
	for i := range 12 {
		fmt.Fprintf(&b, `{"mail":"person%d@example.org","phone":"0532 123 45 %02d"},`, i, i)
	}
	b.WriteString(`{}]}`)
	ms := Find(b.String(), Options{Context: Data})
	find(t, ms, "iban")
	if m := find(t, ms, "email-addresses"); m.Count != 12 || !strings.HasPrefix(m.Masked, "p…@example.org") || !strings.HasSuffix(m.Masked, "(+7)") {
		t.Fatalf("%+v", m)
	}
	if m := find(t, ms, "phone-numbers"); m.Count != 12 {
		t.Fatalf("%+v", m)
	}
	// A few addresses on a page are a contact, not a list.
	if ms := Find(`{"a":"x@example.org","b":"y@example.org"}`, Options{Context: Data}); len(ms) != 0 {
		t.Fatalf("few: %v", rulesOf(ms))
	}
}

func TestPrivateAddresses(t *testing.T) {
	text := "upstream 10.1.2.3:8080; backup 192.168.1.10 and 10.1.2.3 again; lib 1.10.0.1.5; public 172.32.0.1; bad 10.1.2.300"
	ms := Find(text, Options{Context: Code})
	m := find(t, ms, "private-addresses")
	if m.Count != 2 || m.Masked != "10.1.2.3, 192.168.1.10" || m.Severity != Low {
		t.Fatalf("%+v", m)
	}
}

func TestDuplicatesAreCounted(t *testing.T) {
	ms := Find("A_PASSWORD=Same.Pass1\nB_PASSWORD=Same.Pass1\n", Options{Context: Config})
	if len(ms) != 1 || ms[0].Count != 2 || ms[0].Line != 1 {
		t.Fatalf("%+v", ms)
	}
}

// A value read twice (whole from its line and quoted) is found once.
func TestReadOnce(t *testing.T) {
	ms := Find(`DB_PASSWORD="Qw3rty!uiop"`+"\n", Options{Context: Config})
	if len(ms) != 1 || ms[0].Count != 1 {
		t.Fatalf("%+v", ms)
	}
}

// Excerpts mask every value found on their line, personal data too once
// there is enough of it to be a finding.
func TestExcerptMasksNeighbours(t *testing.T) {
	var b strings.Builder
	for i := range 12 {
		fmt.Fprintf(&b, "person%d@example.org\n", i)
	}
	pw := join("Zx!9", "qwerty")
	b.WriteString(`{"owner":"boss@example.org","password":"` + pw + `"}` + "\n")
	ms := Find(b.String(), Options{Context: Data})
	m := find(t, ms, "password")
	if strings.Contains(m.Excerpt, "boss@") || !strings.Contains(m.Excerpt, "b…@example.org") {
		t.Fatalf("excerpt %q", m.Excerpt)
	}
	noRaw(t, ms, pw)
}

// BenchmarkManyValues shows that the time grows with the text, not with
// the square of what is found in it.
func BenchmarkManyValues(b *testing.B) {
	var sb strings.Builder
	for i := range 40000 {
		fmt.Fprintf(&sb, "K%d_PASSWORD=v%dX!q\n", i, i)
	}
	text := sb.String()
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for range b.N {
		if ms := Find(text, Options{Context: Config}); len(ms) != 100 {
			b.Fatalf("got %d", len(ms))
		}
	}
}

func TestExcerpt(t *testing.T) {
	long := repeat("x", 300)
	ms := Find(long+` "password":"`+join("Zx!9", "qwerty")+`" `+long, Options{Context: Data})
	m := find(t, ms, "password")
	if !strings.HasPrefix(m.Excerpt, "…") || !strings.HasSuffix(m.Excerpt, "…") || !strings.Contains(m.Excerpt, m.Masked) || len(m.Excerpt) > 200 {
		t.Fatalf("excerpt %q", m.Excerpt)
	}
	// Characters of several bytes are not cut in two.
	ms = Find(repeat("ş", 200)+` "password":"`+join("Zx!9", "qwerty")+`"`, Options{Context: Data})
	if m := find(t, ms, "password"); !strings.Contains(m.Excerpt, m.Masked) || strings.ContainsRune(m.Excerpt, '�') {
		t.Fatalf("excerpt %q", m.Excerpt)
	}
}

func TestMask(t *testing.T) {
	for in, want := range map[string]string{"abcdefghijklmnop": "abcd…(16)", "abcdefgh": "ab…(8)", "abc": "…(3)", "şifre123": "şi…(8)"} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q) = %q, want %q", in, got, want)
		}
	}
	// The start of the SHA-256 of "a", ca978112ca1bbdca…
	if Fingerprint("a") != "ca978112ca1b" {
		t.Fatalf("fingerprint %q", Fingerprint("a"))
	}
}

func TestMax(t *testing.T) {
	var b strings.Builder
	for i := range 50 {
		fmt.Fprintf(&b, "K%d_PASSWORD=value%dX!\n", i, i)
	}
	if ms := Find(b.String(), Options{Context: Config, Max: 10}); len(ms) != 10 {
		t.Fatalf("got %d", len(ms))
	}
}

func TestClassify(t *testing.T) {
	for key, want := range map[string]string{
		"password": "password", "DB_PASS": "password", "dbPassword": "password", "key-store-password": "password",
		"spring.datasource.password": "password", "ŞİFRE": "password", "passwordPolicy": "", "password_min_length": "",
		"bypass": "", "client_secret": "secret", "apiKey": "secret", "GITLAB_TOKEN": "secret", "refreshToken": "secret",
		"csrfToken": "", "nextPageToken": "", "tokenUrl": "", "secretName": "", "user_name": "user", "DB_USER": "user",
		"userAgent": "", "login": "user", "lastLogin": "",
	} {
		if got := classify(key); got != want {
			t.Errorf("classify(%q) = %q, want %q", key, got, want)
		}
	}
}

func FuzzFind(f *testing.F) {
	f.Add("DB_PASSWORD=abc123!\n", 2)
	f.Add(`{"password":"P@ssw0rd!","mail":"a@b.co"}`, 1)
	f.Add("10.0.0.1 "+join("gh", "p_", repeat("a", 36)), 0)
	f.Fuzz(func(t *testing.T, text string, ctx int) {
		for _, m := range Find(text, Options{Context: Context(((ctx % 3) + 3) % 3)}) {
			if m.Line < 1 || m.Count < 1 || m.Fingerprint == "" || Rank(m.Severity) == 0 {
				t.Fatalf("bad match %+v", m)
			}
		}
	})
}

func TestKeyedFingerprints(t *testing.T) {
	key := []byte("a key")
	once, again := FingerprintWith(key, "a"), FingerprintWith(key, "a")
	if once == Fingerprint("a") || once != again || FingerprintWith([]byte("another"), "a") == once ||
		FingerprintWith(nil, "a") != Fingerprint("a") {
		t.Fatal("keyed fingerprints")
	}
	pw := join("Qw3rty", "!9z")
	m := find(t, Find("DB_PASSWORD="+pw, Options{Context: Config, Key: key}), "password")
	if m.Fingerprint != FingerprintWith(key, pw) {
		t.Fatalf("%+v", m)
	}
	if NameKind("DB_PASSWORD") != "password" || NameKind("apiKey") != "secret" || NameKind("DB_USER") != "user" || NameKind("timeout") != "" {
		t.Fatal("NameKind")
	}
}

// Argo CD Image Updater's credentials name where they are; a value that is
// a name given whole, such as a Secret's, names it; one that only holds a
// name is a secret all the same.
func TestReferences(t *testing.T) {
	for _, s := range []string{
		"registries:\n- name: main\n  prefix: registry.example.org\n  credentials: pullsecret:argocd/regcred\n",
		"registries:\n- name: main\n  credentials: env:REGISTRY_CREDS\n",
		"registries:\n- name: main\n  credentials: ext:/scripts/auth.sh\n",
	} {
		if ms := Find(s, Options{Context: Config}); len(ms) != 0 {
			t.Errorf("%q: %+v", s, ms)
		}
	}
	name := func(v string) bool { return v == "kartal-server-settings" }
	text := "KARTAL_SETTINGS_SECRET=kartal-server-settings\nJWT_SECRET=kartal-server-settings-" + "2024\n"
	ms := Find(text, Options{Context: Config, Name: name})
	if len(ms) != 1 || ms[0].Key != "JWT_SECRET" {
		t.Errorf("%+v", ms)
	}
	if ms := Find(text, Options{Context: Config}); len(ms) != 2 {
		t.Errorf("without names: %+v", ms)
	}
	// A password the same as a Secret's name is a weak one, not a name.
	name = func(v string) bool { return v == "postgres" || v == "shop-tls" }
	for _, s := range []string{"POSTGRES_PASSWORD=postgres\n", "auth:\n  password: postgres\n"} {
		if ms := Find(s, Options{Context: Config, Name: name}); len(ms) != 1 || ms[0].Rule != "password" {
			t.Errorf("%q: %+v", s, ms)
		}
	}
	for _, s := range []string{"TLS_SECRET=shop-tls\n", "existingSecret: postgres\n"} {
		if ms := Find(s, Options{Context: Config, Name: name}); len(ms) != 0 {
			t.Errorf("%q: %+v", s, ms)
		}
	}
}

func TestSQLPasswords(t *testing.T) {
	pw := "Hq7Lm3" + "Np9Rt2"
	for _, s := range []string{
		"CREATE ROLE app LOGIN PASSWORD '" + pw + "';\n",
		"create user app with encrypted password '" + pw + "';\n",
		"ALTER ROLE app\n  WITH LOGIN\n  PASSWORD '" + pw + "';\n",
		"CREATE USER 'app'@'%' IDENTIFIED BY '" + pw + "';\n",
		"ALTER USER 'app'@'%' IDENTIFIED WITH mysql_native_password BY '" + pw + "';\n",
		"CREATE USER 'app'@'%' IDENTIFIED BY 'Hq7\\'Lm3" + "Np9Rt2';\n",
		"\\set app_password '" + pw + "'\nCREATE ROLE app LOGIN PASSWORD :'app_password';\n",
	} {
		ms := Find(s, Options{Context: Config})
		if len(ms) != 1 || ms[0].Rule != "password" {
			t.Errorf("%q: %+v", s, ms)
		}
	}
	for _, s := range []string{
		"CREATE ROLE app LOGIN PASSWORD '${APP_PASSWORD}';\n",
		"CREATE ROLE app LOGIN PASSWORD :'app_password';\n",
		"ALTER ROLE app PASSWORD NULL;\n",
		"\\set schema 'shop'\n",
		"echo \"Type the password 'twice'\"\n",
	} {
		if ms := Find(s, Options{Context: Config}); len(ms) != 0 {
			t.Errorf("%q: %+v", s, ms)
		}
	}
	// SCRAM and md5 hashes are hashes.
	ms := Find("ALTER ROLE app PASSWORD 'SCRAM-SHA-256$4096:c2FsdHNhbHQ=$"+"a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U=:"+"c2Vyc2Vyc2Vyc2Vyc2Vyc2Vyc2Vyc2Vyc2Vyc2Vyc2U=';\n", Options{Context: Config})
	if len(ms) != 1 || ms[0].Rule != "password-hash" {
		t.Errorf("hash: %+v", ms)
	}
}

func TestKeycloakCredentials(t *testing.T) {
	realm := `{"realm": "shop", "users": [
  {"username": "ann", "credentials": [{"type": "password", "value": "ann_` + `dev", "temporary": false}]},
  {"username": "bob", "credentials": [{
                "value": "Hq7Lm3` + `Np9Rt2",
                "type": "password"}]},
  {"username": "cem", "credentials": [{"type": "password", "value": "${CEM_PASSWORD}"}]},
  {"username": "eda", "credentials": [{"type": "password", "value": "Kd8\"Pq2` + `Wz5Xr7"}]},
  {"username": "fay", "credentials": [{"temporary": false, "type": "password", "userLabel": "My password", "value": "Zt4Wq` + `8Mn2Kp6"}]},
  {"username": "gul", "credentials": [{"value": "Rb5Yc` + `7Vn3Ld", "temporary": true, "type": "password"}]},
  {"username": "dan", "credentials": [{"type": "otp", "value": "Kd8Pq2` + `Wz5Xr7"}]}
]}`
	var ms []Match
	for _, m := range Find(realm, Options{Context: Config}) {
		if m.Rule != "user-name" {
			ms = append(ms, m)
		}
	}
	var lines []int
	for _, m := range ms {
		if m.Rule != "password" {
			t.Errorf("%+v", m)
		}
		lines = append(lines, m.Line)
	}
	if fmt.Sprint(lines) != "[2 4 7 8 9]" {
		t.Errorf("lines %v: %+v", lines, ms)
	}
	if ms := Find(realm, Options{Context: Code}); len(ms) != 0 {
		t.Errorf("code: %+v", ms)
	}
}

func TestPsqlVariables(t *testing.T) {
	script := "psql -v ON_ERROR_STOP=1 -v app_password=\"$APP_PASSWORD\" <<'SQL'\n" +
		"CREATE ROLE app LOGIN PASSWORD :'app_password';\n" +
		"ALTER ROLE owner PASSWORD\t:'owner_password';\nSQL\n"
	if ms := Find(script, Options{Context: Config}); len(ms) != 0 {
		t.Errorf("%+v", ms)
	}
	// What only looks like one is still read: a password that is no name,
	// a colon with a space after it, code.
	for _, c := range []struct {
		text string
		ctx  Context
	}{
		{"password :'Hq7Lm3!" + "Np9Rt2'\n", Config},
		{"password: 'hq7_lm3" + "np9rt2'\n", Config},
		{"const c = {password :'Hq7Lm3" + "Np9Rt2x'};\n", Code},
	} {
		if ms := Find(c.text, Options{Context: c.ctx}); len(ms) != 1 {
			t.Errorf("%q: %+v", c.text, ms)
		}
	}
}
