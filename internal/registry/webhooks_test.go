package registry

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
	"github.com/BerkeKartal/kartal-gozu/internal/scanner"
)

// sink takes webhooks, answering the nth with answer(n) (200 without one).
type sink struct {
	t      *testing.T
	srv    *httptest.Server
	mu     sync.Mutex
	got    []sunk
	answer func(n int) int
}

type sunk struct {
	path   string
	header http.Header
	body   []byte
}

func newSink(t *testing.T, answer func(int) int) *sink {
	k := &sink{t: t, answer: answer}
	k.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		buf := make([]byte, 64<<10)
		for {
			n, err := r.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		k.mu.Lock()
		k.got = append(k.got, sunk{path: r.URL.RequestURI(), header: r.Header.Clone(), body: []byte(b.String())})
		n := len(k.got)
		k.mu.Unlock()
		code := 200
		if k.answer != nil {
			code = k.answer(n)
		}
		w.WriteHeader(code)
		w.Write([]byte("Webhook received and processing"))
	}))
	t.Cleanup(k.srv.Close)
	return k
}

// wait is what the sink got once it got n, or the test fails.
func (k *sink) wait(n int) []sunk {
	k.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		k.mu.Lock()
		got := append([]sunk(nil), k.got...)
		k.mu.Unlock()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			k.t.Fatalf("the sink got %d webhooks, not %d", len(got), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (k *sink) count() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.got)
}

// hookEnv is an env whose events go to its webhooks.
func hookEnv(t *testing.T) *env {
	e := newEnv(t)
	e.reg.cfg.SourcesKey = SourcesKey("webhooks-test")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.db.SetOnEvent(e.reg.HandEvent)
	go e.reg.runHooks(ctx)
	return e
}

func (e *env) hook(project string, in WebhookInput) meta.Webhook {
	e.t.Helper()
	w, err := e.reg.AddWebhook(project, in, "root")
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

// waitDelivery is a webhook's last delivery once it ended (ok or failed).
func (e *env) waitDelivery(id string) Delivery {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if d := e.reg.Deliveries(id); len(d) > 0 && d[0].Status != "retrying" {
			return d[0]
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("the webhook %s delivered nothing: %+v", id, e.reg.Deliveries(id))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func str(s string) *string { return &s }

// imageUpdaterHarbor reads an event as ArgoCD Image Updater's Harbor
// handler does (v1.2.2): a push of a tag only; the registry is the host of
// resource_url, the repository repo_full_name (or namespace/name).
func imageUpdaterHarbor(body []byte) (string, string, string, error) {
	var p struct {
		Type      string `json:"type"`
		EventData struct {
			Resources []struct {
				Digest      string `json:"digest"`
				Tag         string `json:"tag"`
				ResourceURL string `json:"resource_url"`
			} `json:"resources"`
			Repository struct {
				Name         string `json:"name"`
				Namespace    string `json:"namespace"`
				RepoFullName string `json:"repo_full_name"`
			} `json:"repository"`
		} `json:"event_data"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return "", "", "", err
	}
	if p.Type != "PUSH_ARTIFACT" {
		return "", "", "", errors.New("unsupported event type")
	}
	if len(p.EventData.Resources) == 0 || p.EventData.Resources[0].Tag == "" {
		return "", "", "", errors.New("tag not found in webhook payload")
	}
	repo := p.EventData.Repository.RepoFullName
	if repo == "" && p.EventData.Repository.Namespace != "" && p.EventData.Repository.Name != "" {
		repo = p.EventData.Repository.Namespace + "/" + p.EventData.Repository.Name
	}
	host := "harbor"
	if ru := p.EventData.Resources[0].ResourceURL; ru != "" {
		if !strings.HasPrefix(ru, "http://") && !strings.HasPrefix(ru, "https://") {
			ru = "https://" + ru
		}
		if u, err := url.Parse(ru); err == nil {
			host = u.Host
		}
	}
	return host, repo, p.EventData.Resources[0].Tag, nil
}

func TestWebhookPushAsHarborSendsIt(t *testing.T) {
	e := hookEnv(t)
	e.reg.cfg.PublicURL = "https://registry.example.org"
	k := newSink(t, nil)
	secret := "image-updater-secret"
	w := e.hook("shop", WebhookInput{Name: "Image Updater", URL: k.srv.URL + "/webhook?type=harbor", Format: FormatHarbor,
		Events: []string{HookPush}, Headers: []HeaderInput{{Name: "Authorization", Value: &secret}}, Secret: str("sign")})
	tok := e.token("ci", "repository:shop/web:push,pull")
	digest, _ := e.pushImage("shop/web", "v1", tok, "amd64")
	got := k.wait(1)[0]
	if got.path != "/webhook?type=harbor" || got.header.Get("Authorization") != secret || !strings.HasPrefix(got.header.Get("Content-Type"), "application/json") ||
		got.header.Get("X-Kartal-Event") != HookPush || got.header.Get("X-Kartal-Webhook") != w.ID {
		t.Fatalf("what was sent: %s %v", got.path, got.header)
	}
	mac := hmac.New(sha256.New, []byte("sign"))
	mac.Write(got.body)
	if got.header.Get(hookHeader) != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Errorf("the signature: %q", got.header.Get(hookHeader))
	}
	// Image Updater matches it to an image named registry.example.org/shop/web.
	host, repo, tag, err := imageUpdaterHarbor(got.body)
	if err != nil || host != "registry.example.org" || repo != "shop/web" || tag != "v1" {
		t.Fatalf("as Image Updater reads it: %q %q %q %v\n%s", host, repo, tag, err, got.body)
	}
	var p map[string]any
	json.Unmarshal(got.body, &p)
	data := p["event_data"].(map[string]any)
	res := data["resources"].([]any)[0].(map[string]any)
	r := data["repository"].(map[string]any)
	if res["digest"] != digest || res["resource_url"] != "registry.example.org/shop/web:v1" || p["operator"] != "ci" ||
		r["namespace"] != "shop" || r["name"] != "web" || r["repo_type"] != "private" {
		t.Errorf("the event: %s", got.body)
	}
	if d := e.waitDelivery(w.ID); d.Status != "ok" || d.Code != 200 || d.Attempts != 1 || d.Tag != "v1" || d.Repository != "shop/web" ||
		!strings.Contains(d.Request, `"PUSH_ARTIFACT"`) || d.Response != "Webhook received and processing" {
		t.Errorf("the delivery: %+v", d)
	}

	// A manifest pushed by digest alone (an image's part, a signature) is
	// no push of a tag.
	m := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"` +
		e.pushBlob("shop/web", tok, []byte("{}")) + `","size":2},"layers":[]}`)
	sum := sha256.Sum256(m)
	if a := e.do("PUT", "/v2/shop/web/manifests/sha256:"+hex.EncodeToString(sum[:]), tok, m, "Content-Type", "application/vnd.oci.image.manifest.v1+json"); a.code != 201 {
		t.Fatalf("a push by digest: %d %s", a.code, a.body)
	}
	// Another project's push goes to its own webhooks.
	e.pushImage("infra/tool", "v1", e.token("ci", "repository:infra/tool:push,pull"), "amd64")
	time.Sleep(200 * time.Millisecond)
	if n := k.count(); n != 1 {
		t.Errorf("%d webhooks, not 1", n)
	}
}

func TestWebhookFilters(t *testing.T) {
	e := hookEnv(t)
	k := newSink(t, nil)
	e.hook("shop", WebhookInput{Name: "api", URL: k.srv.URL + "/api", Format: FormatKartal, Events: []string{HookPush}, Repositories: "api-*, tools/**", Tags: "v*"})
	off := e.hook("shop", WebhookInput{Name: "off", URL: k.srv.URL + "/off", Format: FormatKartal, Events: []string{HookPush}})
	e.reg.ChangeWebhook("shop", off.ID, WebhookInput{Name: "off", Format: FormatKartal, Events: []string{HookPush}, Enabled: new(bool)}, "root")
	tok := e.token("ci", "repository:shop/web:push,pull", "repository:shop/api-orders:push,pull", "repository:shop/tools/lint:push,pull")
	e.pushImage("shop/web", "v1", tok, "amd64")
	e.pushImage("shop/api-orders", "latest", tok, "amd64")
	e.pushImage("shop/api-orders", "v2", tok, "amd64")
	e.pushImage("shop/tools/lint", "v3", tok, "amd64")
	got := k.wait(2)
	time.Sleep(200 * time.Millisecond)
	if k.count() != 2 {
		t.Fatalf("%d webhooks, not 2", k.count())
	}
	var seen []string
	for _, g := range got {
		var p map[string]any
		json.Unmarshal(g.body, &p)
		seen = append(seen, p["repository"].(string)+":"+p["tag"].(string))
		if g.path != "/api" || p["registryUrl"] != "kartal-registry" || p["imageTag"] != p["tag"] || p["repositoryName"] != p["repository"] {
			t.Errorf("sent: %s %s", g.path, g.body)
		}
	}
	if strings.Join(seen, " ") != "shop/api-orders:v2 shop/tools/lint:v3" && strings.Join(seen, " ") != "shop/tools/lint:v3 shop/api-orders:v2" {
		t.Errorf("sent of %v", seen)
	}
}

func TestWebhookRetries(t *testing.T) {
	old := hookRetries
	hookRetries = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	t.Cleanup(func() { hookRetries = old })
	e := hookEnv(t)
	// Down twice, then up.
	flaky := newSink(t, func(n int) int {
		if n < 3 {
			return 503
		}
		return 200
	})
	w := e.hook("shop", WebhookInput{Name: "flaky", URL: flaky.srv.URL, Format: FormatHarbor, Events: []string{HookPush}})
	// What refuses the event refuses it again: no more tries.
	refusing := newSink(t, func(int) int { return 400 })
	r := e.hook("shop", WebhookInput{Name: "refusing", URL: refusing.srv.URL, Format: FormatHarbor, Events: []string{HookPush}})
	// Never up: four tries, then it failed.
	down := newSink(t, func(int) int { return 500 })
	dw := e.hook("shop", WebhookInput{Name: "down", URL: down.srv.URL, Format: FormatHarbor, Events: []string{HookPush}})
	e.pushImage("shop/web", "v1", e.token("ci", "repository:shop/web:push,pull"), "amd64")
	if d := e.waitDelivery(w.ID); d.Status != "ok" || d.Attempts != 3 {
		t.Errorf("flaky: %+v", d)
	}
	if d := e.waitDelivery(r.ID); d.Status != "failed" || d.Attempts != 1 || d.Code != 400 {
		t.Errorf("refusing: %+v", d)
	}
	if d := e.waitDelivery(dw.ID); d.Status != "failed" || d.Attempts != 4 || down.count() != 4 {
		t.Errorf("down: %+v, %d tries", d, down.count())
	}
	if len(e.reg.Deliveries(w.ID)) != 1 {
		t.Errorf("a delivery's tries are one delivery: %+v", e.reg.Deliveries(w.ID))
	}
	views := map[string]WebhookView{}
	for _, v := range e.webhookViews("shop") {
		views[v.Name] = v
	}
	if views["down"].Failures != 1 || views["flaky"].Failures != 0 || views["down"].Last == nil || views["down"].Last.Request != "" {
		t.Errorf("the views: %+v", views)
	}
	// An address that cannot be reached is tried again too; its error names
	// only the host.
	gone := e.hook("shop", WebhookInput{Name: "gone", URL: "http://127.0.0.1:1/hook?token=SECRET", Format: FormatKartal, Events: []string{HookPush}})
	d, err := e.reg.TestWebhook(context.Background(), "shop", gone.ID, "root")
	if err != nil || d.Status != "failed" || !strings.Contains(d.Error, "posting to 127.0.0.1:1") || strings.Contains(d.Error, "SECRET") {
		t.Errorf("gone: %+v %v", d, err)
	}
}

func (e *env) webhookViews(project string) []WebhookView {
	e.t.Helper()
	a := e.do("GET", "/admin/v1/projects/"+project+"/webhooks", "admin-secret", nil)
	if a.code != 200 {
		e.t.Fatalf("listing the webhooks: %d %s", a.code, a.body)
	}
	var out []WebhookView
	if err := json.Unmarshal(a.body, &out); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func TestWebhookSecretsStayHidden(t *testing.T) {
	e := hookEnv(t)
	k := newSink(t, nil)
	in := `{"name":"Teams","url":"` + k.srv.URL + `/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=TOPSECRET","format":"teams",
		"events":["PUSH_ARTIFACT","SCANNING_COMPLETED"],"headers":[{"name":"X-Api-Key","value":"KEYSECRET"}],"secret":"SIGNSECRET"}`
	a := e.do("POST", "/admin/v1/projects/shop/webhooks", "admin-secret", []byte(in), UserHeader, "ayse")
	if a.code != 201 {
		t.Fatalf("adding: %d %s", a.code, a.body)
	}
	var v WebhookView
	json.Unmarshal(a.body, &v)
	list := e.do("GET", "/admin/v1/projects/shop/webhooks", "admin-secret", nil)
	for _, b := range [][]byte{a.body, list.body} {
		for _, secret := range []string{"TOPSECRET", "KEYSECRET", "SIGNSECRET", "/abc"} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s shows %s", b, secret)
			}
		}
	}
	if v.Target != k.srv.URL+"/workflows/…?api-version=…&sig=…" || !v.HasSecret || len(v.Headers) != 1 || v.Headers[0].Name != "X-Api-Key" || v.By != "ayse" || !v.Enabled {
		t.Errorf("the view: %+v", v)
	}
	// The metadata keeps them sealed.
	w, _ := e.db.Webhook(v.ID)
	if strings.Contains(w.URL, "TOPSECRET") || strings.Contains(w.Headers[0].Value, "KEYSECRET") || strings.Contains(w.Secret, "SIGNSECRET") {
		t.Errorf("not sealed: %+v", w)
	}
	// A change without the address, the header's value or the secret keeps them.
	a = e.do("PUT", "/admin/v1/projects/shop/webhooks/"+v.ID, "admin-secret",
		[]byte(`{"name":"Teams","format":"teams","events":["PUSH_ARTIFACT"],"headers":[{"name":"X-Api-Key"}]}`), UserHeader, "mert")
	if a.code != 200 {
		t.Fatalf("changing: %d %s", a.code, a.body)
	}
	json.Unmarshal(a.body, &v)
	if v.ChangedBy != "mert" || !v.HasSecret || len(v.Events) != 1 {
		t.Errorf("changed: %+v", v)
	}
	if a := e.do("POST", "/admin/v1/projects/shop/webhooks/"+v.ID+"/test", "admin-secret", nil, UserHeader, "mert"); a.code != 200 || !strings.Contains(string(a.body), `"status":"ok"`) {
		t.Fatalf("testing: %d %s", a.code, a.body)
	}
	got := k.wait(1)[0]
	if got.path != "/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=TOPSECRET" || got.header.Get("X-Api-Key") != "KEYSECRET" || got.header.Get(hookHeader) == "" {
		t.Errorf("sent to %s with %v", got.path, got.header)
	}
	var card map[string]any
	json.Unmarshal(got.body, &card)
	att := card["attachments"].([]any)[0].(map[string]any)
	if card["type"] != "message" || att["contentType"] != "application/vnd.microsoft.card.adaptive" ||
		!strings.Contains(string(got.body), "[test] Pushed shop/kartal-webhook-test:test") {
		t.Errorf("the card: %s", got.body)
	}
	// An empty secret removes it.
	a = e.do("PUT", "/admin/v1/projects/shop/webhooks/"+v.ID, "admin-secret", []byte(`{"name":"Teams","format":"teams","events":["PUSH_ARTIFACT"],"secret":""}`))
	json.Unmarshal(a.body, &v)
	if a.code != 200 || v.HasSecret || len(v.Headers) != 0 {
		t.Errorf("secret and header removed: %d %+v", a.code, v)
	}
	// Another project's path does not reach it.
	for _, p := range []string{"/admin/v1/projects/infra/webhooks/" + v.ID + "/test", "/admin/v1/projects/infra/webhooks/" + v.ID + "/deliveries"} {
		if a := e.do(map[bool]string{true: "POST", false: "GET"}[strings.HasSuffix(p, "test")], p, "admin-secret", nil); a.code != 404 {
			t.Errorf("%s: %d", p, a.code)
		}
	}
	if a := e.do("DELETE", "/admin/v1/projects/infra/webhooks/"+v.ID, "admin-secret", nil); a.code != 404 {
		t.Errorf("deleting from another project: %d", a.code)
	}
	if a := e.do("GET", "/admin/v1/projects/shop/webhooks/"+v.ID+"/deliveries", "admin-secret", nil); a.code != 200 || !strings.Contains(string(a.body), `"test":true`) {
		t.Errorf("the deliveries: %d %s", a.code, a.body)
	}
	if a := e.do("DELETE", "/admin/v1/projects/shop/webhooks/"+v.ID, "admin-secret", nil); a.code != 204 || len(e.db.Webhooks("shop")) != 0 || len(e.reg.Deliveries(v.ID)) != 0 {
		t.Errorf("deleting: %d", a.code)
	}
}

func TestWebhookInput(t *testing.T) {
	e := hookEnv(t)
	ok := WebhookInput{Name: "w", URL: "https://example.org/hook", Format: FormatHarbor, Events: []string{HookPush}}
	cases := map[string]func(*WebhookInput){
		"name":          func(in *WebhookInput) { in.Name = "two\nlines" },
		"no name":       func(in *WebhookInput) { in.Name = "  " },
		"long name":     func(in *WebhookInput) { in.Name = strings.Repeat("n", 81) },
		"scheme":        func(in *WebhookInput) { in.URL = "ftp://example.org" },
		"no host":       func(in *WebhookInput) { in.URL = "https:///x" },
		"format":        func(in *WebhookInput) { in.Format = "jenkins" },
		"no events":     func(in *WebhookInput) { in.Events = nil },
		"unknown event": func(in *WebhookInput) { in.Events = []string{"PUSH"} },
		"distribution":  func(in *WebhookInput) { in.Format, in.Events = FormatDistribution, []string{HookScanned} },
		"own header":    func(in *WebhookInput) { in.Headers = []HeaderInput{{Name: "Content-Type", Value: str("x")}} },
		"signature":     func(in *WebhookInput) { in.Headers = []HeaderInput{{Name: hookHeader, Value: str("x")}} },
		"header name":   func(in *WebhookInput) { in.Headers = []HeaderInput{{Name: "a b", Value: str("x")}} },
		"line break":    func(in *WebhookInput) { in.Headers = []HeaderInput{{Name: "X-A", Value: str("x\r\nHost: evil")}} },
		"twice": func(in *WebhookInput) {
			in.Headers = []HeaderInput{{Name: "X-A", Value: str("1")}, {Name: "x-a", Value: str("2")}}
		},
		"no value":        func(in *WebhookInput) { in.Headers = []HeaderInput{{Name: "X-A"}} },
		"pattern":         func(in *WebhookInput) { in.Repositories = "[a" },
		"tag pattern":     func(in *WebhookInput) { in.Tags = "v[" },
		"secret too long": func(in *WebhookInput) { in.Secret = str(strings.Repeat("s", 300)) },
	}
	for name, change := range cases {
		in := ok
		change(&in)
		if _, err := e.reg.AddWebhook("shop", in, "root"); !errors.Is(err, ErrWebhook) {
			t.Errorf("%s: %v", name, err)
		}
	}
	w := e.hook("shop", ok)
	if !w.Enabled || len(w.Events) != 1 {
		t.Errorf("added: %+v", w)
	}
	if _, err := e.reg.AddWebhook("shop", ok, "root"); !errors.Is(err, meta.ErrExists) {
		t.Errorf("the same name twice: %v", err)
	}
	if _, err := e.reg.AddWebhook("nowhere", ok, "root"); !errors.Is(err, meta.ErrNoProject) {
		t.Errorf("no project: %v", err)
	}
	// Another project may have one named the same.
	e.hook("infra", ok)
	if _, err := e.reg.ChangeWebhook("infra", w.ID, ok, "root"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("changing another project's: %v", err)
	}
	// Events given twice are kept once; a distribution webhook says pushes,
	// pulls and deletes.
	dist := ok
	dist.Name, dist.Format, dist.Events = "d", FormatDistribution, []string{HookPush, HookPull, HookPush, HookDelete}
	if d := e.hook("shop", dist); strings.Join(d.Events, ",") != "PUSH_ARTIFACT,PULL_ARTIFACT,DELETE_ARTIFACT" {
		t.Errorf("events: %v", d.Events)
	}
	// Without the registry's key nothing is sealed, nor added.
	e.reg.cfg.SourcesKey = nil
	in := ok
	in.Name = "keyless"
	if _, err := e.reg.AddWebhook("shop", in, "root"); err == nil {
		t.Error("a webhook without a key to seal its address with")
	}
}

func TestWebhookTargets(t *testing.T) {
	for raw, want := range map[string]string{
		"http://argocd-image-updater-webhook.argocd.svc:8080/webhook?type=harbor": "http://argocd-image-updater-webhook.argocd.svc:8080/webhook?type=…",
		"https://hooks.slack.com/services/T000/B000/XXXX":                         "https://hooks.slack.com/services/…",
		"https://discord.com/api/webhooks/1/token":                                "https://discord.com/api/…",
		"https://jenkins.example.org":                                             "https://jenkins.example.org",
		"https://user:pw@example.org/a?sig=x&b=1":                                 "https://example.org/a?b=…&sig=…",
		"https://webhook.site/0f3c2a9e-1b2c-4d5e-8f90-123456789abc":               "https://webhook.site/…",
		"https://ntfy.sh/kartal4f9a2c7d1":                                         "https://ntfy.sh/…",
	} {
		u, _ := url.Parse(raw)
		if got := hookTarget(u); got != want {
			t.Errorf("%s: %s, not %s", raw, got, want)
		}
	}
}

func TestWebhookPullsAndDeletes(t *testing.T) {
	e := hookEnv(t)
	k := newSink(t, nil)
	e.hook("shop", WebhookInput{Name: "registry", URL: k.srv.URL, Format: FormatDistribution, Events: []string{HookPull, HookDelete}})
	tok := e.token("ci", "repository:shop/web:push,pull,delete")
	digest, _ := e.pushImage("shop/web", "v1", tok, "amd64")
	if a := e.do("GET", "/v2/shop/web/manifests/v1", tok, nil, "Accept", "application/vnd.oci.image.manifest.v1+json"); a.code != 200 {
		t.Fatalf("pull by tag: %d", a.code)
	}
	// By digest, of an image with a tag: the tag is told.
	if a := e.do("GET", "/v2/shop/web/manifests/"+digest, tok, nil); a.code != 200 {
		t.Fatalf("pull by digest: %d", a.code)
	}
	// A HEAD is no pull.
	e.do("HEAD", "/v2/shop/web/manifests/v1", tok, nil)
	got := k.wait(2)
	for _, g := range got {
		var p struct {
			Events []struct {
				Action string `json:"action"`
				Target struct {
					Repository string `json:"repository"`
					Digest     string `json:"digest"`
					Tag        string `json:"tag"`
					MediaType  string `json:"mediaType"`
					Size       int64  `json:"size"`
				} `json:"target"`
				Actor struct {
					Name string `json:"name"`
				} `json:"actor"`
			} `json:"events"`
		}
		json.Unmarshal(g.body, &p)
		ev := p.Events[0]
		if g.header.Get("Content-Type") != "application/vnd.docker.distribution.events.v1+json" || ev.Action != "pull" || ev.Target.Repository != "shop/web" ||
			ev.Target.Digest != digest || ev.Target.Tag != "v1" || ev.Target.MediaType == "" || ev.Target.Size == 0 || ev.Actor.Name != "ci" {
			t.Errorf("pull: %s", g.body)
		}
	}
	if a := e.do("DELETE", "/v2/shop/web/manifests/"+digest, tok, nil); a.code != 202 {
		t.Fatalf("delete: %d %s", a.code, a.body)
	}
	got = k.wait(3)
	if !strings.Contains(string(got[2].body), `"action":"delete"`) || !strings.Contains(string(got[2].body), digest) {
		t.Errorf("delete: %s", got[2].body)
	}
	time.Sleep(200 * time.Millisecond)
	if k.count() != 3 {
		t.Errorf("%d webhooks, not 3", k.count())
	}
}

func TestWebhookProjectDeleteTakesThem(t *testing.T) {
	e := hookEnv(t)
	if err := e.db.CreateProject(meta.Project{Name: "tmp"}, "root"); err != nil {
		t.Fatal(err)
	}
	in := WebhookInput{Name: "w", URL: "https://example.org/hook", Format: FormatSlack, Events: []string{HookPush}}
	e.hook("tmp", in)
	keep := e.hook("shop", in)
	if err := e.db.DeleteProject("tmp", "root"); err != nil {
		t.Fatal(err)
	}
	if len(e.db.Webhooks("tmp")) != 0 || len(e.db.Webhooks("")) != 1 {
		t.Fatalf("after the project went: %+v", e.db.Webhooks(""))
	}
	// So it stays, read back from the log and from a snapshot.
	dir := t.TempDir()
	db, err := meta.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a", "b"} {
		db.CreateProject(meta.Project{Name: p}, "root")
	}
	reg := New(Config{DB: db, SourcesKey: SourcesKey("x")})
	reg.AddWebhook("a", in, "root")
	w, _ := reg.AddWebhook("b", in, "root")
	db.DeleteProject("a", "root")
	db.Close()
	for round := range 2 {
		db, err = meta.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if hooks := db.Webhooks(""); len(hooks) != 1 || hooks[0].ID != w.ID || hooks[0].Target != "https://example.org/hook" {
			t.Errorf("round %d: %+v", round, hooks)
		}
		if round == 0 {
			db.Snapshot()
		}
		db.Close()
	}
	_ = keep
}

func TestWebhookFormatsOfEveryEvent(t *testing.T) {
	e := hookEnv(t)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	sum := scanner.Summary{Critical: 1, High: 2, Fixable: 1}
	scan := meta.Scan{Digest: "sha256:abc", Repo: "shop/web", Status: meta.ScanDone, Start: &now, Scanned: &now, Summary: &sum, Scanner: "0.69.3"}
	job := meta.Job{ID: "j1", Kind: JobReplication, Status: meta.JobFailed, Error: "upstream down", Summary: "0 of 3 copied", Started: now, Finished: &now}
	rule := meta.ReplicationRule{Name: "Migration of shop", Project: "shop", Repositories: "shop/**"}
	src := meta.Source{Name: "harbor", Kind: "harbor", URL: "https://harbor.example.org"}
	events := []hookEvent{
		{Type: HookPush, Repo: "shop/web", Project: "shop", Tag: "v1", Digest: "sha256:abc", MediaType: "application/vnd.oci.image.manifest.v1+json", Size: 10},
		{Type: HookPull, Repo: "shop/web", Project: "shop", Tag: "v1", Digest: "sha256:abc"},
		{Type: HookDelete, Repo: "shop/web", Project: "shop", Digest: "sha256:abc"},
		{Type: HookDelete, Repo: "shop/old", Project: "shop"},
		{Type: HookScanned, Repo: "shop/web", Project: "shop", Tag: "v1", Digest: "sha256:abc", Scan: &scan},
		{Type: HookScanFailed, Repo: "shop/web", Project: "shop", Digest: "sha256:abc", Scan: &meta.Scan{Status: meta.ScanFailed, Error: "timeout"}, Detail: "timeout"},
		{Type: HookQuota, Repo: "shop/web", Project: "shop", Tag: "v2", Digest: "sha256:def", Detail: "the project's quota of 1 GiB would be exceeded"},
		{Type: HookReplication, Project: "shop", Job: &job, Rule: &rule, Source: &src},
		{Type: HookRetention, Project: "shop", Job: &meta.Job{Kind: JobRetention, Status: meta.JobDone, Summary: "2 deleted", Started: now}},
	}
	for _, ev := range events {
		ev.Time, ev.Operator = now, "ci"
		for _, f := range HookFormats {
			if !formatTakes(f, ev.Type) {
				continue
			}
			ctype, body, err := e.reg.hookBody(f, "id1", ev)
			var v map[string]any
			if err != nil || json.Unmarshal(body, &v) != nil || ctype == "" {
				t.Errorf("%s as %s: %v %s", ev.Type, f, err, body)
				continue
			}
			switch f {
			case FormatHarbor:
				if v["type"] != ev.Type || v["occur_at"].(float64) != float64(now.Unix()) {
					t.Errorf("harbor %s: %s", ev.Type, body)
				}
			case FormatCloudEvents:
				if v["specversion"] != "1.0" || v["id"] != "id1" || !strings.HasPrefix(v["type"].(string), "io.kartal.registry.") || v["data"] == nil {
					t.Errorf("cloudevents %s: %s", ev.Type, body)
				}
			case FormatSlack:
				if v["text"] == "" {
					t.Errorf("slack %s: %s", ev.Type, body)
				}
			case FormatDiscord:
				if v["content"] == "" {
					t.Errorf("discord %s: %s", ev.Type, body)
				}
			}
		}
	}
	// What each says of the scan, the quota and the replication.
	_, b, _ := e.reg.hookBody(FormatHarbor, "x", events[4])
	if !strings.Contains(string(b), `"severity":"Critical"`) || !strings.Contains(string(b), `"Critical":1`) || !strings.Contains(string(b), `"scan_status":"Success"`) {
		t.Errorf("harbor scan: %s", b)
	}
	_, b, _ = e.reg.hookBody(FormatHarbor, "x", events[6])
	if !strings.Contains(string(b), `"custom_attributes":{"Details":"the project's quota of 1 GiB would be exceeded"}`) {
		t.Errorf("harbor quota: %s", b)
	}
	_, b, _ = e.reg.hookBody(FormatHarbor, "x", events[7])
	if !strings.Contains(string(b), `"job_status":"Failed"`) || !strings.Contains(string(b), `"endpoint":"https://harbor.example.org"`) || !strings.Contains(string(b), `"policy_name":"Migration of shop"`) {
		t.Errorf("harbor replication: %s", b)
	}
	_, b, _ = e.reg.hookBody(FormatSlack, "x", events[4])
	if !strings.Contains(string(b), "Scanned shop/web:v1: 1 critical, 2 high, 0 medium, 0 low") {
		t.Errorf("slack scan: %s", b)
	}
	_, b, _ = e.reg.hookBody(FormatCloudEvents, "x", events[0])
	var ce struct {
		Type    string         `json:"type"`
		Subject string         `json:"subject"`
		Data    map[string]any `json:"data"`
	}
	json.Unmarshal(b, &ce)
	// Image Updater's cloudevents handler takes a type with "image" in it,
	// and these names of its data.
	if !strings.Contains(ce.Type, "image") || ce.Subject != "shop/web:v1" || ce.Data["repositoryName"] != "shop/web" || ce.Data["imageTag"] != "v1" || ce.Data["registryUrl"] != "kartal-registry" {
		t.Errorf("cloudevents: %s", b)
	}
}

func TestWebhookJobEvents(t *testing.T) {
	e := hookEnv(t)
	k := newSink(t, nil)
	e.hook("shop", WebhookInput{Name: "jobs", URL: k.srv.URL, Format: FormatKartal, Events: []string{HookRetention}})
	e.hook("infra", WebhookInput{Name: "jobs", URL: k.srv.URL, Format: FormatKartal, Events: []string{HookRetention}})
	now := time.Now()
	// A run over every project tells each; a dry run nobody.
	e.reg.hookJob(meta.Job{Kind: JobRetention, Status: meta.JobDone, Summary: "nothing deleted", Started: now, Finished: &now})
	e.reg.hookJob(meta.Job{Kind: JobRetention, Status: meta.JobDone, DryRun: true, Started: now})
	got := k.wait(2)
	time.Sleep(200 * time.Millisecond)
	projects := map[string]bool{}
	for _, g := range got {
		var p map[string]any
		json.Unmarshal(g.body, &p)
		projects[p["project"].(string)] = true
		if p["event"] != HookRetention || p["job"].(map[string]any)["summary"] != "nothing deleted" {
			t.Errorf("%s", g.body)
		}
	}
	if k.count() != 2 || !projects["shop"] || !projects["infra"] {
		t.Errorf("%d webhooks, of %v", k.count(), projects)
	}
}

// The nightly scan of every image tells no webhook; a scan on a push, or
// asked for, does.
func TestWebhookScansOfTheSchedule(t *testing.T) {
	e := hookEnv(t)
	k := newSink(t, nil)
	e.hook("shop", WebhookInput{Name: "scans", URL: k.srv.URL, Format: FormatKartal, Events: []string{HookScanned, HookScanFailed}})
	sum := scanner.Summary{High: 1}
	e.reg.hookScanned(meta.Scan{Repo: "shop/web", Digest: "sha256:a", Status: meta.ScanDone, By: ScheduledBy, Summary: &sum})
	e.reg.hookScanned(meta.Scan{Repo: "shop/web", Digest: "sha256:b", Status: meta.ScanFailed, By: ScheduledBy, Error: "x"})
	e.reg.hookScanned(meta.Scan{Repo: "shop/web", Digest: "sha256:c", Status: meta.ScanDone, By: "ci", Summary: &sum})
	got := k.wait(1)
	time.Sleep(200 * time.Millisecond)
	if k.count() != 1 || !strings.Contains(string(got[0].body), `"digest":"sha256:c"`) || !strings.Contains(string(got[0].body), `"severity":"High"`) {
		t.Errorf("%d webhooks: %s", k.count(), got[0].body)
	}
}

// A retry goes as the webhook is then: to an address fixed meanwhile; a
// webhook turned off meanwhile says it was not tried again.
func TestWebhookRetryTakesTheChange(t *testing.T) {
	old := hookRetries
	hookRetries = []time.Duration{300 * time.Millisecond, 300 * time.Millisecond, 300 * time.Millisecond}
	t.Cleanup(func() { hookRetries = old })
	e := hookEnv(t)
	wrong := newSink(t, func(int) int { return 502 })
	right := newSink(t, nil)
	w := e.hook("shop", WebhookInput{Name: "typo", URL: wrong.srv.URL, Format: FormatHarbor, Events: []string{HookPush}})
	off := e.hook("shop", WebhookInput{Name: "off", URL: wrong.srv.URL, Format: FormatKartal, Events: []string{HookPush}})
	e.pushImage("shop/web", "v1", e.token("ci", "repository:shop/web:push,pull"), "amd64")
	wrong.wait(2)
	// Fixed, and its format changed; the other turned off.
	if _, err := e.reg.ChangeWebhook("shop", w.ID, WebhookInput{Name: "typo", URL: right.srv.URL, Format: FormatKartal, Events: []string{HookPush}}, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.ChangeWebhook("shop", off.ID, WebhookInput{Name: "off", Format: FormatKartal, Events: []string{HookPush}, Enabled: new(bool)}, "root"); err != nil {
		t.Fatal(err)
	}
	got := right.wait(1)[0]
	if !strings.Contains(string(got.body), `"event":"PUSH_ARTIFACT"`) || !strings.Contains(string(got.body), `"tag":"v1"`) {
		t.Errorf("the retry, in the new format: %s", got.body)
	}
	if d := e.waitDelivery(w.ID); d.Status != "ok" || d.Attempts != 2 || !strings.Contains(d.Request, `"repositoryName"`) {
		t.Errorf("fixed: %+v", d)
	}
	if d := e.waitDelivery(off.ID); d.Status != "failed" || d.Attempts != 1 || !strings.Contains(d.Error, "not tried again") {
		t.Errorf("turned off: %+v", d)
	}
	// What the registry cannot open, another try cannot either.
	e.reg.cfg.SourcesKey = SourcesKey("another key")
	d, err := e.reg.TestWebhook(context.Background(), "shop", w.ID, "root")
	if err != nil || d.Status != "failed" || d.Attempts != 1 || !strings.Contains(d.Error, "the address") {
		t.Errorf("sealed with another key: %+v %v", d, err)
	}
}

func TestWebhookPatterns(t *testing.T) {
	for _, c := range []struct {
		patterns, s string
		want        bool
	}{
		{"", "web", true}, {"web", "web", true}, {"web", "api", false}, {"api-*, web", "api-orders", true},
		{"team/**", "team/a/b", true}, {"team/**", "team", false}, {"team-*/**", "team-web/a", true}, {"team-*/**", "other/a", false},
		{"*/**", "a/b/c", true}, {"*/**", "a", false}, {"**", "a/b", true}, {"*", "a/b", false},
	} {
		if got := anyPattern(c.patterns, c.s); got != c.want {
			t.Errorf("%q on %q: %v", c.patterns, c.s, got)
		}
	}
	if got := clip("aé", 2); got != "a…" {
		t.Errorf("clip cut a character: %q", got)
	}
}

// A test goes on when its asker stops waiting: what came of it is kept, not
// "context canceled".
func TestWebhookTestOutlivesItsAsker(t *testing.T) {
	e := hookEnv(t)
	k := newSink(t, nil)
	w := e.hook("shop", WebhookInput{Name: "slow", URL: k.srv.URL, Format: FormatCloudEvents, Events: []string{HookPush}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d, err := e.reg.TestWebhook(ctx, "shop", w.ID, "root")
	if err != nil || d.Status != "ok" || d.Code != 200 {
		t.Errorf("asked with a canceled context: %+v %v", d, err)
	}
}

// The value of a header a webhook sends is not shown to who may change the
// webhook; nor does it go to an address of their choosing.
func TestWebhookSecretsStayWithTheirAddress(t *testing.T) {
	e := hookEnv(t)
	there, elsewhere := newSink(t, nil), newSink(t, nil)
	w := e.hook("shop", WebhookInput{Name: "ci", URL: there.srv.URL + "/hook", Format: "kartal", Events: []string{HookPush},
		Headers: []HeaderInput{{Name: "Authorization", Value: str("Bearer KEYSECRET")}}})
	put := func(body string) answer {
		return e.do("PUT", "/admin/v1/projects/shop/webhooks/"+w.ID, "admin-secret", []byte(body), UserHeader, "mert")
	}
	a := put(`{"name":"ci","format":"kartal","events":["PUSH_ARTIFACT"],"url":"` + elsewhere.srv.URL + `","headers":[{"name":"Authorization"}]}`)
	if a.code != 400 || !strings.Contains(string(a.body), "address changed") {
		t.Fatalf("a new address with the saved header: %d %s", a.code, a.body)
	}
	// The same address typed again is no change; nor is the header given
	// again a problem, or left out.
	for _, body := range []string{
		`{"name":"ci","format":"kartal","events":["PUSH_ARTIFACT"],"url":"` + there.srv.URL + `/hook","headers":[{"name":"Authorization"}]}`,
		`{"name":"ci","format":"kartal","events":["PUSH_ARTIFACT"],"url":"` + elsewhere.srv.URL + `","headers":[{"name":"Authorization","value":"Bearer NEW"}]}`,
		`{"name":"ci","format":"kartal","events":["PUSH_ARTIFACT"],"url":"` + there.srv.URL + `"}`,
	} {
		if a := put(body); a.code != 200 {
			t.Errorf("%s: %d %s", body, a.code, a.body)
		}
	}
}
