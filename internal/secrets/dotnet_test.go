package secrets

import (
	"fmt"
	"strings"
	"testing"
)

// keysOf maps the keys of what was found to their rules.
func keysOf(ms []Match) map[string]string {
	got := map[string]string{}
	for _, m := range ms {
		got[m.Key] = m.Rule
	}
	return got
}

func TestConnectionStrings(t *testing.T) {
	pw, ora, pg, redis := join("Qw3rty", "!9z"), join("T1ger", "!x"), join("Pg", "!pass9"), join("R3dis", "!pass")
	appsettings := `{
  "ConnectionStrings": {
    "Default": "Server=.\\SQLEXPRESS;Database=Erp;User Id=sa;Password=` + pw + `;TrustServerCertificate=True",
    "Oracle": "User Id=scott;Password=` + ora + `;Data Source=orcl",
    "Reports": "Host=db;Port=5432;Username=app;Password=` + pg + `",
    "Redis": "cache.local:6380,password=` + redis + `,ssl=True,abortConnect=False",
    "Windows": "Server=db;Database=Erp;Integrated Security=True",
    "Template": "Server=db;User Id=sa;Password=${DB_PASSWORD}"
  }
}`
	want := map[string]string{
		`Server=.\\SQLEXPRESS, User Id=sa`: "connection-string-password",
		"Data Source=orcl, User Id=scott":  "connection-string-password",
		"Host=db, Username=app":            "connection-string-password",
		"cache.local:6380":                 "connection-string-password",
	}
	for _, ctx := range []Context{Code, Data, Config} {
		ms := Find(appsettings, Options{Context: ctx})
		if got := keysOf(ms); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("context %d: got %v, want %v", ctx, got, want)
		}
		noRaw(t, ms, pw, ora, pg, redis)
	}

	// ODBC, MySQL, a password in quotes that holds the separator.
	odbc := "Driver={ODBC Driver 18 for SQL Server};Server=db;UID=sa;PWD=" + join("Od8c", "!pw") + ";"
	mysql := "Server=db;Uid=root;Pwd=" + join("My5ql", "!pw") + ";Database=erp"
	quotedPw := "Server=db;User Id=sa;Password='" + join("p;ss", "!9q") + "';Database=x"
	for text, value := range map[string]string{odbc: join("Od8c", "!pw"), mysql: join("My5ql", "!pw"), quotedPw: join("p;ss", "!9q")} {
		ms := Find(`"`+text+`"`, Options{Context: Data})
		m := find(t, ms, "connection-string-password")
		if m.value != value || m.Masked != Mask(value) {
			t.Fatalf("%s: %+v", text, m)
		}
	}

	// Code that sets a password and a timeout is no connection string; a
	// form's password field is no password.
	for _, code := range []string{
		`var x = "a"; password = getPw(); timeout = 5;`,
		`<input type="password" name="password" autocomplete="current-password">`,
		`if(password=="x"){server=1}`,
		`url = "https://x/?user=a&pwd=b"`,
	} {
		if ms := Find(code, Options{Context: Code}); len(ms) != 0 {
			t.Errorf("%s: %v", code, rulesOf(ms))
		}
	}
}

func TestWebConfig(t *testing.T) {
	smtp, erp := join("Sm7p", "!pass9"), join("Er9", "!pass")
	vkey, dkey := repeat("A1B2C3D4", 8), repeat("0F1E2D3C", 6)
	config := `<?xml version="1.0"?>
<configuration>
  <appSettings>
    <add key="SmtpPassword" value="` + smtp + `" />
    <add key="PageSize" value="20" />
    <add key="ApiKey" value="{your-api-key}" />
  </appSettings>
  <connectionStrings>
    <add name="Erp" connectionString="Data Source=db;Initial Catalog=Erp;User ID=erp;Password=` + erp + `" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <machineKey validationKey="` + vkey + `" decryptionKey="` + dkey + `" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>`
	ms := Find(config, Options{Context: Config})
	got := map[string]int{}
	for _, m := range ms {
		got[m.Rule]++
	}
	if fmt.Sprint(got) != fmt.Sprint(map[string]int{"aspnet-machine-key": 2, "connection-string-password": 1, "password": 1}) {
		t.Fatalf("got %v", got)
	}
	if m := find(t, ms, "password"); m.Key != "SmtpPassword" {
		t.Fatalf("%+v", m)
	}
	if m := find(t, ms, "connection-string-password"); m.Key != "Data Source=db, User ID=erp" {
		t.Fatalf("%+v", m)
	}
	if m := find(t, ms, "aspnet-machine-key"); m.Severity != Critical {
		t.Fatalf("%+v", m)
	}
	noRaw(t, ms, smtp, erp, vkey, dkey)

	// The keys ASP.NET makes itself are none written down.
	if ms := Find(`<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />`,
		Options{Context: Config}); len(ms) != 0 {
		t.Fatalf("auto: %v", rulesOf(ms))
	}

	// A settings file of .NET Framework.
	key := join("k3Y-9f8a", "7s6d5")
	ms = Find(`<setting name="ApiKey" serializeAs="String">`+"\n  <value>"+key+"</value>\n</setting>", Options{Context: Config})
	if got := keysOf(ms); fmt.Sprint(got) != "map[ApiKey:secret]" {
		t.Fatalf("settings: %v", got)
	}
	noRaw(t, ms, key)
}

func TestMicrosoftKeys(t *testing.T) {
	sbKey := join(repeat("Ab1+", 10), "Ab1=")
	sb := join("Endpoint=sb://erp.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;Shared", "AccessKey=", sbKey)
	sig := join("Ab1%2B", "Cd2%3D", repeat("x", 10))
	sas := "https://erp.blob.core.windows.net/c/b.pdf?sp=r&st=2026-01-01T00:00:00Z&se=2026-12-31T00:00:00Z&spr=https&sv=2022-11-02&sr=b&sig=" + sig
	client := join("abc", "8Q~", repeat("x1_.", 8))
	nuget := join("oy2", repeat("a1b2c3", 7), "x")
	text := sb + "\n" + sas + "\n" + `"ClientSecret": "` + client + `"` + "\n" + `nuget setapikey ` + nuget + "\n"
	ms := Find(text, Options{Context: Code})
	for _, r := range []string{"azure-shared-access-key", "azure-sas-token", "azure-client-secret", "nuget-api-key"} {
		find(t, ms, r)
	}
	if m := find(t, ms, "azure-shared-access-key"); m.Severity != Critical || m.Line != 1 {
		t.Fatalf("%+v", m)
	}
	noRaw(t, ms, sbKey, sig, client, nuget)
	// The name of a key, without the key, is none.
	if ms := Find("SharedAccessKeyName=RootManageSharedAccessKey;EntityPath=q", Options{Context: Config}); len(ms) != 0 {
		t.Fatalf("name: %v", rulesOf(ms))
	}

	// SignalR's and Communication Services' keys, a SAS in a storage
	// connection string.
	signalr, acs := join(repeat("Ab1+", 10), "Ab1="), join(repeat("Ab1/", 21), "Ab==")
	storageSig := join("Xy9", repeat("z", 20), "%3D")
	for text, want := range map[string]string{
		"Endpoint=https://erp.service.signalr.net;AccessKey=" + signalr + ";Version=1.0;":                                      "azure-access-key",
		"endpoint=https://erp.communication.azure.com/;accesskey=" + acs:                                                       "azure-access-key",
		"BlobEndpoint=https://a.blob.core.windows.net/;SharedAccessSignature=sv=2022-11-02&ss=b&srt=co&sp=r&sig=" + storageSig: "azure-sas-token",
	} {
		ms := Find(`"`+text+`"`, Options{Context: Config})
		if got := rulesOf(ms); fmt.Sprint(got) != "["+want+"]" {
			t.Fatalf("%s: got %v", text, got)
		}
		noRaw(t, ms, signalr, acs, storageSig)
	}
	// AWS's secret key is AWS's, whatever it is called; a Logic App's
	// address is no SAS of storage, though it has sv= and sig= too.
	ms = Find("AWS_SECRET_ACCESSKEY="+join("wJalrXUtnFEMI/K7MDENG/bPxRfiCY", "EXAMPLEKEY12"), Options{Context: Config})
	if got := rulesOf(ms); fmt.Sprint(got) != "[secret]" {
		t.Fatalf("aws: %v", got)
	}
	ms = Find("https://prod-01.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers&sv=1.0&sig="+
		join("AbCdEf", repeat("x", 30)), Options{Context: Config})
	if got := rulesOf(ms); fmt.Sprint(got) != "[power-automate-url]" {
		t.Fatalf("logic app: %v", got)
	}

	master := repeat("Ab1+", 22)
	keyring := `<?xml version="1.0" encoding="utf-8"?>
<key id="a5e5" version="1">
  <descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <validation algorithm="HMACSHA256" />
      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.asp.net/2015/03/dataProtection">
        <!-- Warning: the key below is in an unencrypted form. -->
        <value>` + master + `</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>`
	ms = Find(keyring, Options{Context: Config})
	if m := find(t, ms, "aspnet-data-protection-key"); m.Severity != Critical {
		t.Fatalf("%+v", m)
	}
	noRaw(t, ms, master)
}

func TestNamedValues(t *testing.T) {
	pw, key := join("Qw3rty", "!9z"), join("k3Y-9f8a", "7s6d5!x")
	// Azure App Service's settings, and a pod's environment, in JSON.
	azure := `[{"name":"DB_PASSWORD","value":"` + pw + `","slotSetting":false},{"name":"LOG_LEVEL","value":"Information","slotSetting":false}]`
	pod := `{"env":[{"name":"API_TOKEN","value":"` + key + `"},{"name":"MODE","value":"prod"}]}`
	for text, want := range map[string]string{azure: "map[DB_PASSWORD:password]", pod: "map[API_TOKEN:secret]"} {
		ms := Find(text, Options{Context: Data})
		if got := keysOf(ms); fmt.Sprint(got) != want {
			t.Fatalf("%s: got %v", text, got)
		}
		noRaw(t, ms, pw, key)
	}

	// A pod's environment in YAML.
	yaml := "        env:\n        - name: DB_PASSWORD\n          value: \"" + pw + "\"\n        - name: DB_USER\n          value: app\n" +
		"        - name: TZ\n          value: Europe/Istanbul\n"
	// Written on Windows too, with \r\n.
	for _, text := range []string{yaml, strings.ReplaceAll(yaml, "\n", "\r\n")} {
		ms := Find(text, Options{Context: Config})
		if got := keysOf(ms); fmt.Sprint(got) != "map[DB_PASSWORD:password DB_USER:user-name]" {
			t.Fatalf("yaml %q: %v", text, got)
		}
		if m := find(t, ms, "password"); m.value != pw {
			t.Fatalf("%q", m.value)
		}
		noRaw(t, ms, pw)
	}
}

func TestStandInsAndCounts(t *testing.T) {
	// What stands for a secret, or counts tokens, is none.
	for _, text := range []string{
		"DB_PASSWORD=$POSTGRES_PASSWORD", "password: $1", `password = "%s"`, "Password=%DB_PASSWORD%",
		"password: $env:DB_PASSWORD", "api_key: __API_KEY__", `token: "{}"`,
		"max_tokens: 4096", "num_tokens: 256", "tokens: 100k", "refresh_token: 7d",
		"privateKey: /etc/ssl/private/key.pem", "password: /run/secrets/db", `ClientSecret: C:\certs\secret.txt`,
		"signing_key: ./certs/key.pem", `<add key="CertificatePassword" value="~/certs/pw"/>`,
		`"Server=db;User Id=sa;Password=%s;"`, `"Server=db;User Id=sa;Password={};"`, "postgres://app:$DB_PASS@db/erp",
	} {
		if ms := Find(text, Options{Context: Config}); len(ms) != 0 {
			t.Errorf("%s: %v", text, rulesOf(ms))
		}
	}
	// A password of digits alone is one, and a long number set as a token
	// may be one.
	for text, want := range map[string]string{
		"password: 123456": "[password]", "token: 12345678": "[secret]", "password: /x9!kd": "[password]",
	} {
		if got := rulesOf(Find(text, Options{Context: Config})); fmt.Sprint(got) != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}

func TestKeysOfObjects(t *testing.T) {
	key := join("k3Y-9f8a", "7s6d5!x")
	// appsettings.json's Jwt:Key, and the same in YAML and in the
	// environment, where .NET writes : as __.
	for text, want := range map[string]string{
		`{"Jwt": {"Key": "` + key + `", "Issuer": "erp"}, "Translations": {"Key": "welcome-title"}}`: "map[Jwt:Key:secret]",
		"jwt:\n  key: " + key + "\n  issuer: erp\n":                                                  "map[jwt:key:secret]",
		"auth:\n  - jwt: # signing\n      issuer: erp\n\n      key: " + key + "\n":                   "map[jwt:key:secret]",
		"\"jwt\":\r\n  key: " + key + "\r\n":                                                         "map[jwt:key:secret]",
		"Jwt__Key=" + key + "\nJwt__Issuer=erp\n":                                                    "map[Jwt__Key:secret]",
		"cache:\n  key: " + key + "\n":                                                               "map[]",
	} {
		ms := Find(text, Options{Context: Config})
		if got := keysOf(ms); fmt.Sprint(got) != want {
			t.Fatalf("%q: got %v, want %s", text, got, want)
		}
		noRaw(t, ms, key)
	}
	// In a list, a key has no object to be named by.
	if ms := Find(`{"items": [{"key": "a1b2c3d4e5f6"}]}`, Options{Context: Data}); len(ms) != 0 {
		t.Fatalf("list: %v", rulesOf(ms))
	}
	if p := (&finder{text: strings.Repeat(" ", 10) + `"a": {"key": "v"}`}).parentKey(len(`          "a": {"key": "`)); p != "a" {
		t.Fatalf("parent %q", p)
	}
}
