package scanner

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/secrets"
)

// Trivy looks for secrets in an image's files with rules of its own: keys
// of clouds and services (AWS, GitHub, Slack and the like), private keys,
// tokens. What it lacks are the passwords that configuration files hold,
// those of .NET apps above all: a connection string's Password=, an
// appsettings.json's "SmtpPassword", a web.config's appSettings and its
// machineKey. The rules here add them, for any app that keeps such files in
// its image (Java's application.properties, a .env, YAML too).
//
// Trivy reads its secret configuration as YAML, of which JSON is a part, so
// the rules are written with encoding/json, which quotes their patterns
// right, rather than by hand.

// secretRule is one of Trivy's custom secret rules. Trivy runs Regex on
// the files whose path matches Path and that hold one of Keywords (in any
// case), and masks the SecretGroupName group of each match, or all of it.
// A match an allow rule's Regex finds in, or in a file its Path matches, is
// left out.
type secretRule struct {
	ID              string      `json:"id"`
	Category        string      `json:"category"`
	Title           string      `json:"title"`
	Severity        string      `json:"severity"`
	Path            string      `json:"path,omitempty"`
	Keywords        []string    `json:"keywords"`
	Regex           string      `json:"regex"`
	SecretGroupName string      `json:"secret-group-name,omitempty"`
	AllowRules      []allowRule `json:"allow-rules,omitempty"`
}

type allowRule struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Regex       string `json:"regex,omitempty"`
	Path        string `json:"path,omitempty"`
}

// secretConfig is the file Trivy is given (--secret-config). Its own rules
// stay on.
type secretConfig struct {
	Rules []secretRule `json:"rules"`
}

// SecretCategory is the category of the rules Kartal Gözü adds.
const SecretCategory = "Kartal"

// standIn is how a value that is filled in later starts: ${X}, $(X), $X,
// #{X}# (Octopus), {{ x }} (templates), __X__ (token replacement), %X%,
// <your-password>, [X], or what is masked already; or that is kept
// elsewhere: !vault (Ansible), !secret, !Ref, a command in backticks, and
// the names of secrets in AWS, 1Password and Azure Key Vault.
const standIn = `(?:\$\{|\$\(|\$[A-Za-z_]|#\{|\{\{|__[A-Za-z]|%[A-Za-z_(]|<[A-Za-z]|\[[A-Za-z_]|\*{3,}|` +
	`!(?:vault|secret|include|env|ENV|Ref|GetAtt|Sub)\b|\x60|arn:aws|op://|@Microsoft\.KeyVault\()`

// What follows is a value whole, however it is written: a part of a secret
// that a rule leaves out of its group is a part Trivy does not mask.
const (
	// jsonValue is in double quotes, what it holds escaped by backslashes.
	jsonValue = `(?:[^"\\\s]|\\\S)`
	// lineValue is the value of a line of an environment, properties or
	// YAML file: in quotes, or up to the end of the line (a space and what
	// follows may be more of it, or a comment: that is masked as well).
	lineValue = `(?:"(?:[^"\\\s]|\\\S|""){4,}(?:[^"\\\r\n]|\\[^\r\n]|"")*"\S*|'(?:[^'\s]|''){4,}(?:[^'\r\n]|'')*'\S*|` +
		`[^\s"'#]\S{3,}(?:[^\r\n]*\S)?|["'][^\s"'][^\r\n]{2,}\S)`
)

// secretName is what names a secret in a key: DB_PASSWORD, SmtpPwd,
// ClientSecret, ApiKey, access_key, PrivateKey, SigningKey, AuthToken.
const secretName = `(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|signing_?key|token)`

// thirdParty leaves out what packages bring along, their examples and
// tests most of all, which hold secrets made up on purpose.
var thirdParty = allowRule{ID: "kartal-third-party", Description: "files of third-party packages",
	Path: `(?i)(?:^|/)(?:node_modules|bower_components|vendor|site-packages|dist-packages|\.nuget/packages|go/pkg/mod|usr/share/(?:doc|man|locale))/`}

// systemFiles leaves out the operating system's own settings that read like
// secrets and are none: nsswitch.conf's "passwd: files" says where accounts
// are looked up, and nearly every image has it.
var systemFiles = allowRule{ID: "kartal-system-files", Description: "the operating system's settings",
	Path: `(?:^|/)nsswitch\.conf$`}

// configFiles are files that configure an app.
const configFiles = `(?i)(?:\.(?:json|config|xml|ya?ml|ini|env|properties|conf|cfg|toml|txt)|(?:^|/)\.env[^/]*)$`

var secretRules = []secretRule{
	{
		ID: "kartal-connection-string-password", Category: SecretCategory, Severity: High,
		Title: "Password in a connection string",
		Path:  configFiles, Keywords: []string{"password", "pwd"},
		// Password=…; or Pwd=…, as ADO.NET, ODBC and JDBC write them.
		Regex:           `(?i)(?:^|[;"'\s{])(?:password|pwd)\s*=\s*(?P<secret>[^;"'\s<>{}][^;"\s<]+(?:[^;"\r\n<]*[^;"'\s<])?)`,
		SecretGroupName: "secret",
		AllowRules: []allowRule{thirdParty, systemFiles,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: `(?i)(?:password|pwd)\s*=\s*` + standIn}},
	},
	{
		ID: "kartal-json-secret", Category: SecretCategory, Severity: High,
		Title: "Secret in a JSON configuration",
		Path:  `(?i)\.json$`, Keywords: []string{"password", "passwd", "pwd", "secret", "key", "token"},
		// "SmtpPassword": "…", "ClientSecret": "…", "ApiKey": "…", as an
		// appsettings.json has them.
		Regex:           `(?i)"(?P<key>[A-Za-z0-9_.:\-]*` + secretName + `[A-Za-z0-9_.:\-]*)"\s*:\s*"(?P<secret>` + jsonValue + `{6,})"`,
		SecretGroupName: "secret",
		AllowRules: []allowRule{thirdParty,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: `:\s*"` + standIn},
			// TokenEndpoint, PasswordHasher, ApiKeyHeader, TokenLifetime:
			// names of settings about secrets, not secrets.
			{ID: "kartal-about-a-secret", Description: "a setting about secrets",
				Regex: `(?i)(?:endpoint|url|uri|path|file|dir|name|type|length|lifetime|expir[a-z]*|timeout|header|format|policy|provider|mode|scheme|` +
					`issuer|audience|claim|cookie|location|store|validat[a-z]*|requir[a-z]*|enabled|field|param[a-z]*|hash(?:er)?|algorithm|` +
					`prefix|suffix|regex|pattern|label|placeholder|hint|description|title|text|message|error|id)"\s*:`},
			// The keys Next.js makes at each build for its preview mode, in
			// .next's manifests: its server needs them, so no image of it
			// can leave them out.
			{ID: "kartal-framework-key", Description: "a key a framework makes itself",
				Regex: `"(?:previewMode(?:Signing|Encryption)Key|__NEXT_PREVIEW_MODE_[A-Z_]+)"\s*:`},
			// Numbers, versions ("otp-password-input": "^2.0.1"
			// in a package.json), durations, booleans, words (as a
			// translation has: "password": "Parolanız"), addresses without
			// credentials, and paths.
			{ID: "kartal-not-a-secret", Description: "a value no secret looks like",
				Regex: `:\s*"(?:[0-9:.]+|` + semver + `|true|false|\p{L}+|(?:https?|wss?)://[^"@]*|/[^"]*|\.\.?/[^"]*|~/[^"]*|[A-Za-z]:\\[^"]*)"`},
		},
	},
	{
		ID: "kartal-app-setting-secret", Category: SecretCategory, Severity: High,
		Title: "Secret in an app setting",
		Path:  `(?i)\.config$`, Keywords: []string{"<add"},
		// <add key="PaymentApiSecret" value="…" />, as a web.config or an
		// app.config has them.
		Regex:           `(?i)<add\s+key\s*=\s*"(?P<key>[^"]*` + secretName + `[^"]*)"\s+value\s*=\s*"(?P<secret>[^"]{4,})"`,
		SecretGroupName: "secret",
		AllowRules: []allowRule{thirdParty,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: `(?i)value\s*=\s*"` + standIn}},
	},
	{
		ID: "kartal-machine-key", Category: SecretCategory, Severity: Critical,
		Title: "ASP.NET machine key",
		Path:  `(?i)\.config$`, Keywords: []string{"machinekey"},
		// Who has it can forge the app's sign-in cookies and its view
		// state, which runs code on the server.
		Regex:           `(?i)\b(?:validationKey|decryptionKey)\s*=\s*"(?P<secret>[0-9A-F]{32,})"`,
		SecretGroupName: "secret",
		AllowRules:      []allowRule{thirdParty},
	},
	{
		ID: "kartal-env-secret", Category: SecretCategory, Severity: High,
		Title: "Secret in an environment or properties file",
		Path:  `(?i)(?:(?:^|/)\.env(?:\.[^/]*)?|\.(?:env|properties|ini|conf|cfg|ya?ml|toml))$`,
		// key always: secretName's words all hold one of these.
		Keywords: []string{"password", "passwd", "pwd", "secret", "key", "token"},
		// DB_PASSWORD=…, spring.datasource.password=…, smtp_password: …
		Regex:           `(?im)^[ \t]*(?:export[ \t]+)?(?P<key>[A-Za-z0-9_.\-]*` + secretName + `[A-Za-z0-9_.\-]*)[ \t]*[=:][ \t]*(?P<secret>` + lineValue + `)`,
		SecretGroupName: "secret",
		// Each starts where the line does, so that what follows the name is
		// the value whole: Kartal:2024 is a password, though :2024 alone
		// would be a number.
		AllowRules: []allowRule{thirdParty, systemFiles,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: envName + `[ \t]*[=:][ \t]*["']?` + standIn},
			// token-uri, DB_PASSWORD_FILE, password-encoder, secretName:
			// names of settings about secrets, not secrets.
			{ID: "kartal-about-a-secret", Description: "a setting about secrets", Regex: envName + `(?:` + aboutSecret + `)[ \t]*[=:]`},
			{ID: "kartal-not-a-secret", Description: "a value no secret looks like",
				Regex: envName + `[ \t]*[=:][ \t]*["']?(?:[0-9:.]+|` + semver + `|true|false|null|none|yes|no)["']?[,;]*[ \t]*(?:[#;].*)?$`},
			// password: *name of YAML, a value written elsewhere in the file.
			{ID: "kartal-yaml-alias", Description: "a value written elsewhere", Regex: envName + `[ \t]*:[ \t]*\*[A-Za-z0-9_.\-]+[ \t]*(?:#.*)?$`}},
	},
	{
		ID: "kartal-keycloak-password", Category: SecretCategory, Severity: High,
		Title: "User's password in a Keycloak realm",
		Path:  `(?i)\.json$`, Keywords: []string{"password"},
		// "credentials": [{"type": "password", "value": "…"}] of a realm
		// Keycloak imports when it starts, other fields of the credential
		// between the two too (a realm sorted by key).
		Regex:           `"type"\s*:\s*"password"` + credentialFields + `\s*,\s*"value"\s*:\s*"(?P<secret>(?:[^"\\]|\\.){1,256})"`,
		SecretGroupName: "secret",
		AllowRules: []allowRule{thirdParty,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: `"value"\s*:\s*"` + standIn}},
	},
	{
		ID: "kartal-keycloak-password-first", Category: SecretCategory, Severity: High,
		Title: "User's password in a Keycloak realm",
		Path:  `(?i)\.json$`, Keywords: []string{"password"},
		// [{"value": "…", "type": "password"}]: the same with the value first.
		Regex:           `"value"\s*:\s*"(?P<secret>(?:[^"\\]|\\.){1,256})"` + credentialFields + `\s*,\s*"type"\s*:\s*"password"`,
		SecretGroupName: "secret",
		AllowRules: []allowRule{thirdParty,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: `"value"\s*:\s*"` + standIn}},
	},
	{
		ID: "kartal-sql-password", Category: SecretCategory, Severity: High,
		Title: "Password in a database script",
		Path:  `(?i)\.(?:sql|psql|sh)$`, Keywords: []string{"password", "identified"},
		// CREATE ROLE app LOGIN PASSWORD '…' (PostgreSQL), CREATE USER
		// 'app'@'%' IDENTIFIED BY '…' (MySQL), as an init script has them;
		// a quote is doubled in the password, or escaped (MySQL).
		Regex: `(?i)\b(?:create|alter)\s+(?:role|user|login)\b[^;]{0,200}?\b(?:password|identified(?:\s+with\s+[a-z0-9_]+)?\s+by)\s+` +
			`'(?P<secret>(?:[^'\\\r\n]|''|\\[^\r\n]){1,256})'`,
		SecretGroupName: "secret",
		AllowRules: []allowRule{thirdParty,
			{ID: "kartal-stand-in", Description: "a value filled in later", Regex: `(?i)(?:password|by)\s+'` + standIn}},
	},
}

// credentialFields are up to three fields of a Keycloak credential with a
// plain value ("temporary": false, "userLabel": "…").
const credentialFields = `(?:\s*,\s*"[A-Za-z]{1,40}"\s*:\s*(?:true|false|null|-?\d{1,20}|"[^"\\]{0,100}")){0,3}`

// semver is a version or a range of them, as a package.json or a
// pubspec.yaml gives a dependency: ^2.0.1, ~1.4, 3.x, 1.0.0-rc.1.
const semver = `[\^~]?v?[0-9]+(?:\.(?:[0-9]+|x|\*)){1,3}(?:-[0-9A-Za-z.\-]+)?`

// envName is how a line of an environment or properties file starts, up to
// the end of its name.
const envName = `(?i)^[ \t]*(?:export[ \t]+)?[A-Za-z0-9_.\-]*`

// aboutSecret ends the names of settings about secrets: where one is, how
// long it lasts, how it is checked or asked for.
const aboutSecret = `endpoint|url|uri|path|file|dir|name|type|length|lifetime|expir[a-z]*|timeout|ttl|validity|duration|header|` +
	`format|policy|provider|mode|scheme|issuer|audience|claim|cookie|location|store|validat[a-z]*|requir[a-z]*|enabled|field|` +
	`param[a-z]*|hash(?:er)?|encoder|algorithm|prefix|suffix|regex|pattern|label|placeholder|hint|description|title|text|message|error`

// secretConfigFile is the secret configuration Trivy is given.
func secretConfigFile() []byte {
	b, err := json.MarshalIndent(secretConfig{Rules: secretRules}, "", "  ")
	if err != nil {
		panic(err) // the rules are fixed
	}
	return b
}

// maxSecrets is how many secrets a report keeps at most.
const maxSecrets = 1000

// maxMatch is about how long a line a secret was found on is kept.
const maxMatch = 160

// excerpt cuts a line a secret was found on, which Trivy masked with
// asterisks, to about limit characters around the first of them.
func excerpt(line string, limit int) string {
	line = strings.TrimSpace(line)
	if utf8.RuneCountInString(line) <= limit {
		return line
	}
	r := []rune(line)
	at := 0
	for i, c := range r {
		if c == '*' {
			at = i
			break
		}
	}
	from := max(0, at-limit/3)
	to := min(len(r), from+limit)
	from = max(0, to-limit)
	out := string(r[from:to])
	if from > 0 {
		out = "…" + out
	}
	if to < len(r) {
		out += "…"
	}
	return out
}

// HideRests masks what a rule left of a secret after the part it found:
// DB_PASSWORD=******#2024 shows how the password ends. Rules that did so
// left reports that are still kept; it is for them, and for Trivy's own.
func HideRests(secrets []Secret) {
	for i := range secrets {
		secrets[i].Match = hideRest(secrets[i].Rule, secrets[i].Match)
	}
}

var masked = regexp.MustCompile(`\*{3,}`)

func hideRest(rule, line string) string {
	const more = "***…"
	for at := 0; ; {
		loc := masked.FindStringIndex(line[at:])
		if loc == nil {
			return line
		}
		end := at + loc[1]
		rest := line[end:]
		if rule == "kartal-env-secret" {
			// The value goes to the end of its line.
			if strings.Trim(rest, "\"'…,; \t") == "" {
				return line
			}
			return line[:end] + more
		}
		switch r, size := utf8.DecodeRuneInString(rest); {
		case rest == "" || unicode.IsSpace(r) || strings.ContainsRune(";,&@|<>)}]\\…", r):
			at = end
		case r == '"' || r == '\'' || r == '`':
			// What closes a value has nothing of it after it.
			if n, _ := utf8.DecodeRuneInString(rest[size:]); unicode.IsLetter(n) || unicode.IsDigit(n) || n == '_' {
				return line[:end] + more
			}
			at = end
		default:
			n := strings.IndexFunc(rest, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(";\"'`<", r) })
			if n < 0 {
				return line[:end] + more
			}
			line, at = line[:end]+more+rest[n:], end+len(more)
		}
	}
}

// shownMatch is the line a secret was found on as a report shows it: cut
// around the secret, and not at all where anything on it still looks like
// a secret. Trivy masks every secret its rules find on a line; another one
// that none of them knows would stay as it is.
func shownMatch(rule, line string) string {
	line = hideRest(rule, line)
	if holdsSecret(line) {
		return ""
	}
	return excerpt(line, maxMatch)
}

// notSecrets are package secrets' rules that find what is no secret: user
// names, and the addresses of a network or of people.
var notSecrets = map[string]bool{"user-name": true, "private-addresses": true, "email-addresses": true, "phone-numbers": true}

// holdsSecret tells a text in which something looks like a secret, read as
// it is and word by word: a NAME=value among other words (echo
// DB_PASSWORD=… > .env) is found on a line of its own.
func holdsSecret(text string) bool {
	words := strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(";&|\"'`", r) })
	for _, s := range []string{text, strings.Join(words, "\n")} {
		for _, m := range secrets.Find(s, secrets.Options{Context: secrets.Config}) {
			if !notSecrets[m.Rule] {
				return true
			}
		}
	}
	return false
}

var layerHash = regexp.MustCompile(`\b(?:dir|file):[0-9a-f]{64}`)

// layerStep is the step of an image's build that made a layer, as people
// wrote it: "COPY … in /app/" rather than Docker's
// "/bin/sh -c #(nop) COPY dir:f9e0…(64 hex) in /app/ ". A step run with a
// secret (RUN echo DB_PASSWORD=… > .env) is told by its instruction alone.
func layerStep(createdBy string) string {
	s := strings.TrimSpace(createdBy)
	switch {
	case strings.HasPrefix(s, "/bin/sh -c #(nop) "):
		s = strings.TrimSpace(strings.TrimPrefix(s, "/bin/sh -c #(nop) "))
	case strings.HasPrefix(s, "/bin/sh -c "):
		s = "RUN " + strings.TrimPrefix(s, "/bin/sh -c ")
	}
	s = strings.TrimSpace(strings.TrimSuffix(layerHash.ReplaceAllString(s, "…"), "# buildkit"))
	if holdsSecret(s) {
		instruction, _, _ := strings.Cut(s, " ")
		return instruction + " …"
	}
	return excerpt(s, 200)
}

// SortSecrets orders secrets the most severe first, then by file and line.
func SortSecrets(secrets []Secret) {
	sort.SliceStable(secrets, func(i, j int) bool {
		a, b := secrets[i], secrets[j]
		if ra, rb := Rank(a.Severity), Rank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Line < b.Line
	})
}
