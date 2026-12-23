package registry

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
	"github.com/BerkeKartal/kartal-gozu/internal/scanner"
)

// The events a webhook may send, named as Harbor names them.
const (
	HookPush        = "PUSH_ARTIFACT"
	HookPull        = "PULL_ARTIFACT"
	HookDelete      = "DELETE_ARTIFACT"
	HookScanned     = "SCANNING_COMPLETED"
	HookScanFailed  = "SCANNING_FAILED"
	HookQuota       = "QUOTA_EXCEED"
	HookReplication = "REPLICATION"
	HookRetention   = "TAG_RETENTION"
)

// HookEvents are the events, in the order they are offered.
var HookEvents = []string{HookPush, HookPull, HookDelete, HookScanned, HookScanFailed, HookQuota, HookReplication, HookRetention}

// The formats an event is written in:
//   - harbor: Harbor's own, which ArgoCD Image Updater (?type=harbor),
//     Keel, Jenkins and the rest that take Harbor's webhooks read;
//   - cloudevents: a CloudEvents 1.0 event (Knative, Argo Events, Image
//     Updater's ?type=cloudevents);
//   - distribution: the notifications of the Distribution registry (push,
//     pull and delete only);
//   - kartal: plain JSON of Kartal Gözü's;
//   - slack, discord, teams: a message for people (Slack's is taken by
//     Mattermost, Rocket.Chat and Google Chat too; Teams' is a Workflows
//     webhook's).
const (
	FormatHarbor       = "harbor"
	FormatCloudEvents  = "cloudevents"
	FormatDistribution = "distribution"
	FormatKartal       = "kartal"
	FormatSlack        = "slack"
	FormatDiscord      = "discord"
	FormatTeams        = "teams"
)

// HookFormats are the formats, in the order they are offered.
var HookFormats = []string{FormatHarbor, FormatCloudEvents, FormatDistribution, FormatKartal, FormatSlack, FormatDiscord, FormatTeams}

// formatTakes tells whether a format can say an event.
func formatTakes(format, event string) bool {
	if format == FormatDistribution {
		return event == HookPush || event == HookPull || event == HookDelete
	}
	return true
}

// How many senders there are, how long a delivery may take, and the waits
// before each try after the first: an address that is down a while gets
// the event once it is back, within about six minutes.
const (
	hookSenders  = 4
	hookTimeout  = 10 * time.Second
	keepHookLogs = 50
)

var hookRetries = []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute}

// hookEvent is what happened, as fully as every format needs it.
type hookEvent struct {
	Type     string
	Time     time.Time
	Operator string
	Project  string
	// Repo is the repository's whole name, its project first.
	Repo   string
	Tag    string
	Digest string
	Detail string
	Scan   *meta.Scan
	Job    *meta.Job
	// Rule is a replication's rule, and Source what it copies from.
	Rule   *meta.ReplicationRule
	Source *meta.Source
	// These are read from the metadata once a webhook wants the event.
	MediaType   string
	Size        int64
	Public      bool
	RepoCreated time.Time
	Test        bool
}

// Delivery is an event sent to a webhook, or being sent.
type Delivery struct {
	ID         string    `json:"id"`
	Event      string    `json:"event"`
	Time       time.Time `json:"time"`
	Repository string    `json:"repository,omitempty"`
	Tag        string    `json:"tag,omitempty"`
	Test       bool      `json:"test,omitempty"`
	// Status is ok, failed, or retrying; Attempts how many tries so far.
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
	Code     int    `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
	Millis   int64  `json:"millis"`
	// Request is the body sent, Response the start of the answer.
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
}

// delivery is a delivery under way: the event, as it was written for the
// webhook, and the last try's record.
type delivery struct {
	hook    meta.Webhook
	ev      hookEvent
	rec     Delivery
	last    Delivery
	ctype   string
	body    []byte
	attempt int
}

// permanent is an error another try would meet again.
type permanent struct{ error }

// clip cuts s to at most n bytes, where a character starts.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// ---------------------------------------------------------------- what is sent

// HandEvent hears of the metadata's events, for the webhooks. The metadata
// is locked meanwhile: it only queues them.
func (s *Server) HandEvent(e meta.Event) {
	s.accessEvent(e)
	ev := hookEvent{Time: e.Time, Operator: e.User, Project: e.Project, Repo: e.Repo, Tag: e.Tag, Digest: e.Digest, Detail: e.Detail}
	switch e.Action {
	case "push", "tag":
		// An image's parts, and what refers to an image, come by digest: a
		// tag comes with the image people push.
		if e.Tag == "" {
			return
		}
		ev.Type = HookPush
	case "delete", "repository-delete":
		ev.Type = HookDelete
	default:
		return
	}
	s.queueHook(ev)
}

func (s *Server) queueHook(ev hookEvent) {
	select {
	case s.hookQueue <- ev:
	default:
		s.cfg.Log.Warn("registry: too many events for the webhooks at once; one is not sent", "event", ev.Type, "repo", ev.Repo)
	}
}

// wantsHook tells whether a webhook of a project takes an event: so that
// pulls, which are many, are looked at only when one does.
func (s *Server) wantsHook(project, event string) bool {
	for _, w := range s.cfg.DB.Webhooks(project) {
		if w.Enabled && slices.Contains(w.Events, event) {
			return true
		}
	}
	return false
}

// hookPulled tells the webhooks of a pull of a manifest, by tag or digest.
func (s *Server) hookPulled(repo, ref, digest, user string) {
	project := meta.ProjectOf(repo)
	if !s.wantsHook(project, HookPull) {
		return
	}
	tag := ""
	if !strings.HasPrefix(ref, "sha256:") {
		tag = ref
	}
	s.queueHook(hookEvent{Type: HookPull, Time: s.now().UTC(), Operator: user, Project: project, Repo: repo, Tag: tag, Digest: digest})
}

// hookScanned tells the webhooks of a scan that ended: on a push, or asked
// for. The nightly scan of every image tells none, or a chat would get a
// message for each; its job's alarm tells of what failed.
func (s *Server) hookScanned(sc meta.Scan) {
	if sc.By == ScheduledBy {
		return
	}
	kind := HookScanned
	if sc.Status == meta.ScanFailed {
		kind = HookScanFailed
	}
	project := meta.ProjectOf(sc.Repo)
	if !s.wantsHook(project, kind) {
		return
	}
	s.queueHook(hookEvent{Type: kind, Time: s.now().UTC(), Operator: sc.By, Project: project, Repo: sc.Repo, Digest: sc.Digest, Scan: &sc, Detail: sc.Error})
}

// hookQuota tells the webhooks of a push the quota refused.
func (s *Server) hookQuota(repo, tag, digest, user, why string) {
	s.queueHook(hookEvent{Type: HookQuota, Time: s.now().UTC(), Operator: user, Project: meta.ProjectOf(repo), Repo: repo, Tag: tag, Digest: digest, Detail: why})
}

// hookJob tells the webhooks of a replication or a tag retention that
// ended; a dry run tells nobody.
func (s *Server) hookJob(j meta.Job) {
	if j.DryRun {
		return
	}
	// It happened when the job ended.
	ev := hookEvent{Time: jobTime(&j).UTC(), Operator: j.By, Job: &j}
	switch j.Kind {
	case JobReplication:
		r, ok := s.cfg.DB.Rule(j.Rule)
		if !ok {
			return
		}
		ev.Type, ev.Project, ev.Rule = HookReplication, r.Project, &r
		if src, ok := s.cfg.DB.Source(r.Source); ok {
			ev.Source = &src
		}
		s.queueHook(ev)
	case JobRetention:
		ev.Type = HookRetention
		// A run over every project tells each project's webhooks.
		projects := []string{j.Project}
		if j.Project == "" {
			projects = nil
			for _, p := range s.cfg.DB.Projects() {
				projects = append(projects, p.Name)
			}
		}
		for _, p := range projects {
			if s.wantsHook(p, HookRetention) {
				ev.Project = p
				s.queueHook(ev)
			}
		}
	}
}

// ---------------------------------------------------------------- sending

// runHooks hands each event to the webhooks that take it, until ctx ends.
func (s *Server) runHooks(ctx context.Context) {
	for range hookSenders {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case d := <-s.hookSend:
					_ = guard.Do(s.cfg.Log, "sending a webhook's event", func() { s.deliver(ctx, d) })
				}
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.hookQueue:
			_ = guard.Do(s.cfg.Log, "a webhook's event", func() { s.fanOut(ctx, ev) })
		}
	}
}

func (s *Server) fanOut(ctx context.Context, ev hookEvent) {
	var hooks []meta.Webhook
	for _, w := range s.cfg.DB.Webhooks(ev.Project) {
		if w.Enabled && slices.Contains(w.Events, ev.Type) && formatTakes(w.Format, ev.Type) {
			hooks = append(hooks, w)
		}
	}
	if len(hooks) == 0 || !s.fill(&ev) {
		return
	}
	for _, w := range hooks {
		if !hookPicks(w, ev) {
			continue
		}
		d, err := s.newDelivery(w, ev)
		if err != nil {
			s.cfg.Log.Warn("registry: writing a webhook's event", "webhook", w.ID, "err", err)
			continue
		}
		select {
		case s.hookSend <- d:
		case <-ctx.Done():
			return
		}
	}
}

// fill reads what the metadata knows of an event's image; false drops it:
// the pull of an image's part, which the pull of the image tells of.
func (s *Server) fill(ev *hookEvent) bool {
	if p, ok := s.cfg.DB.Project(ev.Project); ok {
		ev.Public = p.Public
	}
	if ev.Repo == "" {
		return true
	}
	ev.RepoCreated, _ = s.cfg.DB.RepositoryCreated(ev.Repo)
	if ev.Digest != "" {
		if a, ok := s.cfg.DB.Artifact(ev.Repo, ev.Digest); ok {
			ev.MediaType, ev.Size = a.MediaType, a.Size
		}
		if ev.Tag == "" && ev.Type != HookDelete {
			tags := s.cfg.DB.TagsOf(ev.Repo, ev.Digest)
			if len(tags) > 0 {
				ev.Tag = tags[0]
			} else if ev.Type == HookPull {
				return false
			}
		}
	}
	return true
}

// hookPicks tells whether a webhook's patterns pick an event: of a
// repository (named within its project) and a tag. With tags named, an
// event of no tag is not sent.
func hookPicks(w meta.Webhook, ev hookEvent) bool {
	if ev.Repo == "" {
		return true
	}
	if !anyPattern(w.Repositories, strings.TrimPrefix(ev.Repo, ev.Project+"/")) {
		return false
	}
	if strings.TrimSpace(w.Tags) == "" {
		return true
	}
	return ev.Tag != "" && anyPattern(w.Tags, ev.Tag)
}

// anyPattern tells whether one of patterns, separated by commas, matches s;
// no pattern matches all. "**" is anything, "a/**" anything under what a
// matches (team-*/** is anything under team-web/).
func anyPattern(patterns, s string) bool {
	some := false
	for _, p := range strings.Split(patterns, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		some = true
		if p == "**" {
			return true
		}
		if base, ok := strings.CutSuffix(p, "/**"); ok {
			parts, n := strings.Split(s, "/"), strings.Count(base, "/")+1
			if len(parts) > n {
				if ok, _ := path.Match(base, strings.Join(parts[:n], "/")); ok {
					return true
				}
			}
			continue
		}
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return !some
}

func hookID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) newDelivery(w meta.Webhook, ev hookEvent) (*delivery, error) {
	id := hookID()
	ctype, body, err := s.hookBody(w.Format, id, ev)
	if err != nil {
		return nil, err
	}
	return &delivery{hook: w, ev: ev, ctype: ctype, body: body, rec: Delivery{ID: id, Event: ev.Type, Time: s.now().UTC(),
		Repository: ev.Repo, Tag: ev.Tag, Test: ev.Test, Request: clip(string(body), 16<<10)}}, nil
}

// deliver sends a delivery once, and again later while it may succeed.
func (s *Server) deliver(ctx context.Context, d *delivery) {
	// A retry goes as the webhook is now: to its address, with its headers,
	// in its format. One removed takes no more tries; one turned off, or
	// that no longer takes the event, says so.
	if d.attempt > 0 {
		w, ok := s.cfg.DB.Webhook(d.hook.ID)
		if !ok {
			return
		}
		if !w.Enabled || !slices.Contains(w.Events, d.ev.Type) || !formatTakes(w.Format, d.ev.Type) || !hookPicks(w, d.ev) {
			rec := d.last
			rec.Status, rec.Error = "failed", rec.Error+"; not tried again: the webhook was turned off, or no longer takes it"
			s.keepDelivery(w.ID, rec)
			return
		}
		if w.Format != d.hook.Format {
			ctype, body, err := s.hookBody(w.Format, d.rec.ID, d.ev)
			if err != nil {
				return
			}
			d.ctype, d.body, d.rec.Request = ctype, body, clip(string(body), 16<<10)
		}
		d.hook = w
	}
	d.attempt++
	rec := s.post(ctx, d)
	if rec.Status == "retrying" && d.attempt > len(hookRetries) {
		rec.Status = "failed"
	}
	d.last = rec
	if rec.Status == "failed" {
		s.cfg.Log.Warn("registry: a webhook's event did not get through", "project", d.hook.Project, "webhook", d.hook.Name,
			"event", rec.Event, "tries", rec.Attempts, "err", rec.Error)
	}
	s.keepDelivery(d.hook.ID, rec)
	// The next try is set once this one is done with d.
	if rec.Status == "retrying" {
		time.AfterFunc(hookRetries[d.attempt-1], func() {
			select {
			case s.hookSend <- d:
			case <-ctx.Done():
			}
		})
	}
}

// post makes one try of a delivery.
func (s *Server) post(ctx context.Context, d *delivery) Delivery {
	rec := d.rec
	rec.Attempts = d.attempt
	start := time.Now()
	code, answer, err := s.postHook(ctx, d)
	rec.Millis = time.Since(start).Milliseconds()
	rec.Code, rec.Response = code, answer
	var p permanent
	switch {
	case err == nil && code >= 200 && code < 300:
		rec.Status, rec.Error = "ok", ""
	case errors.As(err, &p):
		rec.Status, rec.Error = "failed", err.Error()
	case err != nil:
		rec.Status, rec.Error = "retrying", err.Error()
	case code >= 500 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests:
		rec.Status, rec.Error = "retrying", http.StatusText(code)
	default:
		// The address refused what it was sent: another try would be too.
		rec.Status, rec.Error = "failed", http.StatusText(code)
	}
	if rec.Error == "" && rec.Status != "ok" {
		rec.Error = fmt.Sprintf("HTTP %d", code)
	}
	return rec
}

// hookHeader is the header of a body's signature: an HMAC-SHA256 with the
// webhook's secret, as sha256=<hex>, which GitHub's take too.
const hookHeader = "X-Kartal-Signature-256"

// postHook posts a delivery's body. Errors name only the host: an address
// may carry a secret.
func (s *Server) postHook(ctx context.Context, d *delivery) (int, string, error) {
	target, err := s.unseal(d.hook.URL)
	if err != nil {
		return 0, "", permanent{fmt.Errorf("the address: %w", err)}
	}
	ctx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(d.body))
	if err != nil {
		return 0, "", permanent{errors.New("the address is not valid")}
	}
	req.Header.Set("Content-Type", d.ctype)
	req.Header.Set("User-Agent", "Kartal-Gozu-Registry")
	req.Header.Set("X-Kartal-Event", d.rec.Event)
	req.Header.Set("X-Kartal-Delivery", d.rec.ID)
	req.Header.Set("X-Kartal-Webhook", d.hook.ID)
	for _, h := range d.hook.Headers {
		v, err := s.unseal(h.Value)
		if err != nil {
			return 0, "", permanent{fmt.Errorf("the header %s: %w", h.Name, err)}
		}
		req.Header.Set(h.Name, v)
	}
	if d.hook.Secret != "" {
		key, err := s.unseal(d.hook.Secret)
		if err != nil {
			return 0, "", permanent{fmt.Errorf("the signing secret: %w", err)}
		}
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(d.body)
		req.Header.Set(hookHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.hookClient(d.hook.Insecure).Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, "", fmt.Errorf("posting to %s: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	answer := strings.ToValidUTF8(string(b), "?")
	if utf8.RuneCountInString(answer) > 500 {
		answer = string([]rune(answer)[:500]) + "…"
	}
	return resp.StatusCode, answer, nil
}

// hookClient is the client of the webhooks: it follows no redirect, which
// could take an event, and its headers, somewhere else.
func (s *Server) hookClient(insecure bool) *http.Client {
	if s.cfg.HookHTTP != nil {
		return s.cfg.HookHTTP
	}
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	c := s.hookClients[insecure]
	if c == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		if insecure {
			t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
		c = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		s.hookClients[insecure] = c
	}
	return c
}

// keepDelivery keeps a delivery among its webhook's last; a retry replaces
// the try before.
func (s *Server) keepDelivery(id string, rec Delivery) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	list := s.hookLog[id]
	if i := slices.IndexFunc(list, func(d Delivery) bool { return d.ID == rec.ID }); i >= 0 {
		// A retry keeps its place among the deliveries.
		list[i] = rec
	} else {
		list = append([]Delivery{rec}, list...)
		if len(list) > keepHookLogs {
			list = list[:keepHookLogs]
		}
	}
	s.hookLog[id] = list
	switch rec.Status {
	case "ok":
		s.hookFails[id] = 0
	case "failed":
		if !rec.Test {
			s.hookFails[id]++
		}
	}
}

// Deliveries are a webhook's last deliveries, the newest first. They are
// kept while the registry runs.
func (s *Server) Deliveries(id string) []Delivery {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	return append([]Delivery{}, s.hookLog[id]...)
}

// ---------------------------------------------------------------- the formats

// hookHost is the registry's host as clients name it, and hookBase its
// address, with its scheme.
func (s *Server) hookHost() string {
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Host != "" {
		return u.Host
	}
	return "kartal-registry"
}

func (s *Server) hookBase() string {
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
		return u.Scheme + "://" + u.Host
	}
	return "https://" + s.hookHost()
}

// imageRef is an event's image as docker names it.
func imageRef(host string, ev hookEvent) string {
	switch {
	case ev.Repo == "":
		return ""
	case ev.Tag != "":
		return host + "/" + ev.Repo + ":" + ev.Tag
	case ev.Digest != "":
		return host + "/" + ev.Repo + "@" + ev.Digest
	}
	return host + "/" + ev.Repo
}

// hookBody writes an event in a format: its content type and body.
func (s *Server) hookBody(format, id string, ev hookEvent) (string, []byte, error) {
	host, base := s.hookHost(), s.hookBase()
	var v any
	ctype := "application/json"
	switch format {
	case FormatHarbor:
		v = harborEvent(host, base, ev)
	case FormatCloudEvents:
		v, ctype = cloudEvent(host, base, id, ev), "application/cloudevents+json"
	case FormatDistribution:
		v, ctype = distributionEvent(host, base, id, ev), "application/vnd.docker.distribution.events.v1+json"
	case FormatKartal:
		v = kartalEvent(host, id, ev)
	case FormatSlack:
		title, facts := hookMessage(host, ev)
		v = map[string]string{"text": "*" + title + "*\n" + factLines(facts)}
	case FormatDiscord:
		title, facts := hookMessage(host, ev)
		text := "**" + title + "**\n" + factLines(facts)
		if utf8.RuneCountInString(text) > 2000 {
			text = string([]rune(text)[:1999]) + "…"
		}
		v = map[string]string{"content": text}
	case FormatTeams:
		v = teamsEvent(host, ev)
	default:
		return "", nil, fmt.Errorf("no format %q", format)
	}
	b, err := json.Marshal(v)
	return ctype, b, err
}

func repoType(ev hookEvent) string {
	if ev.Public {
		return "public"
	}
	return "private"
}

// harborEvent is an event as Harbor writes it.
func harborEvent(host, base string, ev hookEvent) map[string]any {
	data := map[string]any{}
	if ev.Repo != "" {
		res := map[string]any{"resource_url": imageRef(host, ev)}
		if ev.Digest != "" {
			res["digest"] = ev.Digest
		}
		if ev.Tag != "" {
			res["tag"] = ev.Tag
		}
		if ev.Scan != nil {
			res["scan_overview"] = map[string]any{"application/vnd.security.vulnerability.report; version=1.1": harborScan(ev.Scan)}
		}
		data["resources"] = []any{res}
		created := ev.RepoCreated
		if created.IsZero() {
			created = ev.Time
		}
		data["repository"] = map[string]any{"date_created": created.Unix(), "name": strings.TrimPrefix(ev.Repo, ev.Project+"/"),
			"namespace": ev.Project, "repo_full_name": ev.Repo, "repo_type": repoType(ev)}
	}
	if ev.Type == HookQuota {
		data["custom_attributes"] = map[string]any{"Details": ev.Detail}
	}
	if ev.Job != nil {
		status := "Success"
		if ev.Job.Status == meta.JobFailed {
			status = "Failed"
		}
		trigger := "MANUAL"
		if ev.Job.By == ScheduledBy {
			trigger = "SCHEDULED"
		}
		switch ev.Type {
		case HookReplication:
			rep := map[string]any{"harbor_hostname": host, "job_status": status, "trigger_type": trigger, "policy_creator": ev.Job.By,
				"execution_timestamp": jobTime(ev.Job).Unix(), "summary": ev.Job.Summary,
				"dest_resource": map[string]any{"registry_name": "Kartal Gözü", "registry_type": "kartal", "endpoint": base, "namespace": ev.Project}}
			if ev.Rule != nil {
				rep["policy_name"] = ev.Rule.Name
				src := map[string]any{"namespace": ev.Rule.Repositories}
				if ev.Source != nil {
					src["registry_name"], src["registry_type"], src["endpoint"], src["provider"] = ev.Source.Name, ev.Source.Kind, ev.Source.URL, ev.Source.Kind
				}
				rep["src_resource"] = src
			}
			if ev.Job.Error != "" {
				rep["error"] = ev.Job.Error
			}
			data["replication"] = rep
		case HookRetention:
			ret := map[string]any{"harbor_hostname": host, "project_name": ev.Project, "status": status, "trigger_type": trigger,
				"execution_timestamp": jobTime(ev.Job).Unix(), "summary": ev.Job.Summary}
			if ev.Job.Error != "" {
				ret["error"] = ev.Job.Error
			}
			data["retention"] = ret
		}
	}
	return map[string]any{"type": ev.Type, "occur_at": ev.Time.Unix(), "operator": ev.Operator, "event_data": data}
}

func jobTime(j *meta.Job) time.Time {
	if j.Finished != nil {
		return *j.Finished
	}
	return j.Started
}

// scannerSample is what a test of a scan's event found.
var scannerSample = scanner.Summary{Critical: 1, High: 2, Medium: 3, Low: 4, Fixable: 5}

// harborScan is a scan as Harbor's scan overview has it.
func harborScan(sc *meta.Scan) map[string]any {
	out := map[string]any{"report_id": sc.Digest, "scan_status": "Success", "complete_percent": 100,
		"scanner": map[string]any{"name": "Trivy", "vendor": "Aqua Security", "version": sc.Scanner}}
	if sc.Status == meta.ScanFailed {
		out["scan_status"], out["complete_percent"] = "Error", 0
	}
	if sc.Start != nil {
		out["start_time"] = sc.Start.UTC().Format(time.RFC3339)
	}
	if sc.Scanned != nil {
		out["end_time"] = sc.Scanned.UTC().Format(time.RFC3339)
		if sc.Start != nil {
			out["duration"] = int(sc.Scanned.Sub(*sc.Start).Seconds())
		}
	}
	if sum := sc.Summary; sum != nil {
		total := sum.Critical + sum.High + sum.Medium + sum.Low + sum.Unknown
		out["summary"] = map[string]any{"total": total, "fixable": sum.Fixable, "summary": map[string]int{
			"Critical": sum.Critical, "High": sum.High, "Medium": sum.Medium, "Low": sum.Low, "Unknown": sum.Unknown}}
		out["severity"] = severityOf(sc)
	}
	return out
}

// severityOf is a scan's worst finding, as Harbor names it.
func severityOf(sc *meta.Scan) string {
	sum := sc.Summary
	switch {
	case sum == nil:
		return "Unknown"
	case sum.Critical > 0:
		return "Critical"
	case sum.High > 0:
		return "High"
	case sum.Medium > 0:
		return "Medium"
	case sum.Low > 0:
		return "Low"
	case sum.Unknown > 0:
		return "Unknown"
	}
	return "None"
}

// kartalEvent is an event as plain JSON. Its names are those of Image
// Updater's and others' generic handlers too: repositoryName, imageTag,
// registryUrl.
func kartalEvent(host, id string, ev hookEvent) map[string]any {
	out := map[string]any{"event": ev.Type, "id": id, "time": ev.Time.UTC().Format(time.RFC3339Nano), "registry": host, "registryUrl": host}
	put := func(k string, v any) {
		switch x := v.(type) {
		case string:
			if x == "" {
				return
			}
		case int64:
			if x == 0 {
				return
			}
		}
		out[k] = v
	}
	put("operator", ev.Operator)
	put("project", ev.Project)
	put("repository", ev.Repo)
	put("repositoryName", ev.Repo)
	put("tag", ev.Tag)
	put("imageTag", ev.Tag)
	put("digest", ev.Digest)
	put("mediaType", ev.MediaType)
	put("size", ev.Size)
	put("image", imageRef(host, ev))
	put("detail", ev.Detail)
	if ev.Repo != "" {
		out["public"] = ev.Public
	}
	if sc := ev.Scan; sc != nil {
		scan := map[string]any{"status": sc.Status, "severity": severityOf(sc)}
		if sc.Summary != nil {
			scan["summary"] = sc.Summary
		}
		if sc.Error != "" {
			scan["error"] = sc.Error
		}
		out["scan"] = scan
	}
	if j := ev.Job; j != nil {
		job := map[string]any{"id": j.ID, "kind": j.Kind, "status": j.Status, "summary": j.Summary}
		if j.Error != "" {
			job["error"] = j.Error
		}
		if ev.Rule != nil {
			job["rule"] = ev.Rule.Name
		}
		out["job"] = job
	}
	if ev.Test {
		out["test"] = true
	}
	return out
}

// cloudTypes are the CloudEvents types of the events.
var cloudTypes = map[string]string{
	HookPush: "io.kartal.registry.image.pushed", HookPull: "io.kartal.registry.image.pulled", HookDelete: "io.kartal.registry.image.deleted",
	HookScanned: "io.kartal.registry.image.scanned", HookScanFailed: "io.kartal.registry.image.scan-failed",
	HookQuota: "io.kartal.registry.quota.exceeded", HookReplication: "io.kartal.registry.replication.finished",
	HookRetention: "io.kartal.registry.retention.finished",
}

// cloudEvent is an event as a CloudEvent, structured, its data as kartal
// writes it.
func cloudEvent(host, base, id string, ev hookEvent) map[string]any {
	out := map[string]any{"specversion": "1.0", "id": id, "type": cloudTypes[ev.Type], "source": base + "/projects/" + ev.Project,
		"time": ev.Time.UTC().Format(time.RFC3339Nano), "datacontenttype": "application/json", "data": kartalEvent(host, id, ev)}
	if ref := imageRef(host, ev); ref != "" {
		out["subject"] = strings.TrimPrefix(ref, host+"/")
	}
	if ev.Operator != "" {
		out["operator"] = ev.Operator
	}
	return out
}

// distributionEvent is an event as the Distribution registry notifies one.
func distributionEvent(host, base, id string, ev hookEvent) map[string]any {
	action, method := "push", http.MethodPut
	switch ev.Type {
	case HookPull:
		action, method = "pull", http.MethodGet
	case HookDelete:
		action, method = "delete", http.MethodDelete
	}
	target := map[string]any{"repository": ev.Repo}
	if ev.Digest != "" {
		target["digest"], target["url"] = ev.Digest, base+"/v2/"+ev.Repo+"/manifests/"+ev.Digest
	}
	if ev.MediaType != "" {
		target["mediaType"] = ev.MediaType
	}
	if ev.Size > 0 {
		target["size"], target["length"] = ev.Size, ev.Size
	}
	if ev.Tag != "" {
		target["tag"] = ev.Tag
	}
	return map[string]any{"events": []any{map[string]any{
		"id": id, "timestamp": ev.Time.UTC().Format(time.RFC3339Nano), "action": action, "target": target,
		"request": map[string]any{"id": id, "host": host, "method": method, "useragent": "kartal-registry"},
		"actor":   map[string]any{"name": ev.Operator},
		"source":  map[string]any{"addr": host, "instanceID": "kartal-registry"},
	}}}
}

// hookMessage is an event for people: a title and its facts.
func hookMessage(host string, ev hookEvent) (string, [][2]string) {
	ref := strings.TrimPrefix(imageRef(host, ev), host+"/")
	var title string
	switch ev.Type {
	case HookPush:
		title = "Pushed " + ref
	case HookPull:
		title = "Pulled " + ref
	case HookDelete:
		if ev.Digest == "" {
			title = "Deleted the repository " + ev.Repo
		} else {
			title = "Deleted " + ref
		}
	case HookScanned:
		title = "Scanned " + ref
		if sum := ev.Scan.Summary; sum != nil {
			title += fmt.Sprintf(": %d critical, %d high, %d medium, %d low", sum.Critical, sum.High, sum.Medium, sum.Low)
		}
	case HookScanFailed:
		title = "The scan of " + ref + " failed"
	case HookQuota:
		title = "The quota refused " + ref
	case HookReplication:
		name := ev.Project
		if ev.Rule != nil {
			name = ev.Rule.Name
		}
		title = "Replication " + name + ": " + ev.Job.Status
	case HookRetention:
		title = "Tag retention of " + ev.Project + ": " + ev.Job.Status
	}
	if ev.Test {
		title = "[test] " + title
	}
	facts := [][2]string{{"Registry", host}}
	add := func(k, v string) {
		if v != "" {
			facts = append(facts, [2]string{k, v})
		}
	}
	add("Project", ev.Project)
	add("Repository", ev.Repo)
	add("Tag", ev.Tag)
	add("Digest", ev.Digest)
	add("By", ev.Operator)
	if ev.Type == HookScanned && ev.Scan.Summary != nil {
		add("Fixable", fmt.Sprint(ev.Scan.Summary.Fixable))
	}
	add("Detail", ev.Detail)
	if ev.Job != nil {
		add("Summary", ev.Job.Summary)
		add("Error", ev.Job.Error)
	}
	return title, facts
}

func factLines(facts [][2]string) string {
	var b strings.Builder
	for _, f := range facts {
		b.WriteString(f[0] + ": " + f[1] + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// teamsEvent is an event as a Teams Workflows webhook takes it: an
// Adaptive Card.
func teamsEvent(host string, ev hookEvent) map[string]any {
	title, facts := hookMessage(host, ev)
	var fs []map[string]string
	for _, f := range facts {
		fs = append(fs, map[string]string{"title": f[0], "value": f[1]})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
		"body": []map[string]any{
			{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": true, "text": title},
			{"type": "FactSet", "facts": fs},
		},
	}
	return map[string]any{"type": "message",
		"attachments": []map[string]any{{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
}

// ---------------------------------------------------------------- the webhooks

// WebhookView is a webhook as its project's admins see it: with no secret,
// and its address as it may be shown.
type WebhookView struct {
	ID           string       `json:"id"`
	Project      string       `json:"project"`
	Name         string       `json:"name"`
	Enabled      bool         `json:"enabled"`
	Target       string       `json:"target"`
	Format       string       `json:"format"`
	Events       []string     `json:"events"`
	Repositories string       `json:"repositories,omitempty"`
	Tags         string       `json:"tags,omitempty"`
	Headers      []HeaderView `json:"headers"`
	HasSecret    bool         `json:"hasSecret"`
	Insecure     bool         `json:"insecure,omitempty"`
	Created      time.Time    `json:"created"`
	By           string       `json:"by,omitempty"`
	Changed      *time.Time   `json:"changed,omitempty"`
	ChangedBy    string       `json:"changedBy,omitempty"`
	// Last is the last delivery; Failures how many failed since one did not.
	Last     *Delivery `json:"last,omitempty"`
	Failures int       `json:"failures"`
}

// HeaderView is a header a webhook sends, without its value.
type HeaderView struct {
	Name string `json:"name"`
}

func (s *Server) webhookView(w meta.Webhook) WebhookView {
	v := WebhookView{ID: w.ID, Project: w.Project, Name: w.Name, Enabled: w.Enabled, Target: w.Target, Format: w.Format, Events: w.Events,
		Repositories: w.Repositories, Tags: w.Tags, Headers: []HeaderView{}, HasSecret: w.Secret != "", Insecure: w.Insecure,
		Created: w.Created, By: w.By, Changed: w.Changed, ChangedBy: w.ChangedBy}
	for _, h := range w.Headers {
		v.Headers = append(v.Headers, HeaderView{Name: h.Name})
	}
	s.hookMu.Lock()
	if list := s.hookLog[w.ID]; len(list) > 0 {
		last := list[0]
		last.Request, last.Response = "", ""
		v.Last = &last
	}
	v.Failures = s.hookFails[w.ID]
	s.hookMu.Unlock()
	return v
}

// WebhookInput is a webhook as its project's admins set it. On a change,
// an address left empty stays as it was; so does a header given without a
// value (nil), and the secret (nil; an empty one is none). A header's value
// does not go along to another address: it must be given again.
type WebhookInput struct {
	Name         string        `json:"name"`
	Enabled      *bool         `json:"enabled"`
	URL          string        `json:"url"`
	Format       string        `json:"format"`
	Events       []string      `json:"events"`
	Repositories string        `json:"repositories"`
	Tags         string        `json:"tags"`
	Headers      []HeaderInput `json:"headers"`
	Secret       *string       `json:"secret"`
	Insecure     bool          `json:"insecure"`
}

// HeaderInput is a header as an admin sets it.
type HeaderInput struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// ErrWebhook is a webhook that cannot be as asked.
var ErrWebhook = errors.New("not a webhook")

var headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// ownHeaders are those the registry sets itself.
var ownHeaders = []string{"content-type", "content-length", "host", "connection", "transfer-encoding", "user-agent",
	"x-kartal-event", "x-kartal-delivery", "x-kartal-webhook", strings.ToLower(hookHeader)}

// hookTarget is an address as it may be shown: its host, and of its path
// the first part unless it looks like a token; its query by name only.
// Slack's, Discord's and Teams' carry their secrets in the rest, others
// (webhook.site, ntfy) in that first part.
func hookTarget(u *url.URL) string {
	t := u.Scheme + "://" + u.Host
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	switch {
	case parts[0] == "":
	case len(parts[0]) > 20 || (len(parts[0]) > 12 && strings.ContainsAny(parts[0], "0123456789")):
		t += "/…"
	default:
		t += "/" + parts[0]
		if len(parts) > 1 {
			t += "/…"
		}
	}
	if u.RawQuery != "" {
		var names []string
		for k := range u.Query() {
			names = append(names, k+"=…")
		}
		slices.Sort(names)
		t += "?" + strings.Join(names, "&")
	}
	return t
}

func validPatterns(patterns string) bool {
	for _, p := range strings.Split(patterns, ",") {
		if p = strings.TrimSpace(p); p == "" || p == "**" {
			continue
		}
		if _, err := path.Match(strings.TrimSuffix(p, "/**"), ""); err != nil {
			return false
		}
	}
	return true
}

// webhook makes a webhook of what an admin sent, onto what was there.
func (s *Server) webhook(in WebhookInput, cur meta.Webhook) (meta.Webhook, error) {
	in.Name, in.URL = strings.TrimSpace(in.Name), strings.TrimSpace(in.URL)
	bad := func(format string, a ...any) (meta.Webhook, error) {
		return meta.Webhook{}, fmt.Errorf("%w: "+format, append([]any{ErrWebhook}, a...)...)
	}
	switch {
	case in.Name == "" || utf8.RuneCountInString(in.Name) > 80 || strings.IndexFunc(in.Name, unicode.IsControl) >= 0:
		return bad("a name is at most 80 characters, of one line")
	case !slices.Contains(HookFormats, in.Format):
		return bad("the format is one of %s", strings.Join(HookFormats, ", "))
	case len(in.Events) == 0:
		return bad("a webhook sends one event at least")
	case !validPatterns(in.Repositories) || !validPatterns(in.Tags):
		return bad("a pattern of the repositories or tags is not one")
	case len(in.Repositories) > 1024 || len(in.Tags) > 1024 || len(in.URL) > 2048 || len(in.Headers) > 20:
		return bad("the address, the patterns or the headers are too long")
	case in.Secret != nil && len(*in.Secret) > 256:
		return bad("the secret is at most 256 characters")
	}
	w := cur
	w.Name, w.Format, w.Repositories, w.Tags, w.Insecure = in.Name, in.Format, strings.TrimSpace(in.Repositories), strings.TrimSpace(in.Tags), in.Insecure
	if in.Enabled != nil {
		w.Enabled = *in.Enabled
	}
	w.Events = nil
	for _, e := range in.Events {
		switch {
		case !slices.Contains(HookEvents, e):
			return bad("no event %q", e)
		case !formatTakes(in.Format, e):
			return bad("the %s format says no %s", in.Format, e)
		case !slices.Contains(w.Events, e):
			w.Events = append(w.Events, e)
		}
	}
	moved := false
	if in.URL != "" || cur.URL == "" {
		if cur.URL != "" {
			was, err := s.unseal(cur.URL)
			moved = err != nil || was != in.URL
		}
		u, err := url.Parse(in.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return bad("the address is an http or https URL")
		}
		sealed, err := s.seal(in.URL)
		if err != nil {
			return meta.Webhook{}, err
		}
		w.URL, w.Target = sealed, hookTarget(u)
	}
	var headers []meta.WebhookHeader
	for _, h := range in.Headers {
		h.Name = strings.TrimSpace(h.Name)
		if !headerName.MatchString(h.Name) || slices.Contains(ownHeaders, strings.ToLower(h.Name)) {
			return bad("%q is not a header a webhook may set", h.Name)
		}
		if slices.ContainsFunc(headers, func(o meta.WebhookHeader) bool { return strings.EqualFold(o.Name, h.Name) }) {
			return bad("the header %s is given twice", h.Name)
		}
		if h.Value == nil {
			i := slices.IndexFunc(cur.Headers, func(o meta.WebhookHeader) bool { return strings.EqualFold(o.Name, h.Name) })
			if i < 0 {
				return bad("the header %s has no value", h.Name)
			}
			// Who may change a webhook may not read what it sends.
			if moved {
				return bad("the address changed: give the value of the header %s again, as the saved one is not sent to a new address", h.Name)
			}
			headers = append(headers, meta.WebhookHeader{Name: h.Name, Value: cur.Headers[i].Value})
			continue
		}
		if len(*h.Value) > 4096 || strings.ContainsAny(*h.Value, "\r\n") {
			return bad("the header %s's value is too long or has a line break", h.Name)
		}
		sealed, err := s.seal(*h.Value)
		if err != nil {
			return meta.Webhook{}, err
		}
		headers = append(headers, meta.WebhookHeader{Name: h.Name, Value: sealed})
	}
	w.Headers = headers
	if in.Secret != nil {
		sealed, err := s.seal(*in.Secret)
		if err != nil {
			return meta.Webhook{}, err
		}
		w.Secret = sealed
	}
	return w, nil
}

// AddWebhook adds a webhook to a project.
func (s *Server) AddWebhook(project string, in WebhookInput, by string) (meta.Webhook, error) {
	if in.Enabled == nil {
		on := true
		in.Enabled = &on
	}
	w, err := s.webhook(in, meta.Webhook{ID: hookID()[:16], Project: project, Created: s.now().UTC(), By: by})
	if err != nil {
		return meta.Webhook{}, err
	}
	return w, s.cfg.DB.PutWebhook(w, by)
}

// ChangeWebhook changes a project's webhook.
func (s *Server) ChangeWebhook(project, id string, in WebhookInput, by string) (meta.Webhook, error) {
	cur, ok := s.cfg.DB.Webhook(id)
	if !ok || cur.Project != project {
		return meta.Webhook{}, meta.ErrNotFound
	}
	w, err := s.webhook(in, cur)
	if err != nil {
		return meta.Webhook{}, err
	}
	now := s.now().UTC()
	w.Changed, w.ChangedBy = &now, by
	return w, s.cfg.DB.PutWebhook(w, by)
}

// TestWebhook sends a webhook an event made up for it, of the first of its
// events (a push, when it sends those), once, and says how it went.
func (s *Server) TestWebhook(ctx context.Context, project, id, by string) (Delivery, error) {
	w, ok := s.cfg.DB.Webhook(id)
	if !ok || w.Project != project {
		return Delivery{}, meta.ErrNotFound
	}
	kind := w.Events[0]
	if slices.Contains(w.Events, HookPush) {
		kind = HookPush
	}
	now := s.now().UTC()
	ev := hookEvent{Type: kind, Time: now, Operator: by, Project: project, Repo: project + "/kartal-webhook-test", Tag: "test",
		Digest: "sha256:" + strings.Repeat("0", 64), MediaType: "application/vnd.oci.image.manifest.v1+json", Size: 1024, RepoCreated: now, Test: true}
	if p, ok := s.cfg.DB.Project(project); ok {
		ev.Public = p.Public
	}
	switch kind {
	case HookScanned, HookScanFailed:
		sc := meta.Scan{Digest: ev.Digest, Repo: ev.Repo, Status: meta.ScanDone, Start: &now, Scanned: &now, Summary: &scannerSample}
		if kind == HookScanFailed {
			sc.Status, sc.Summary, sc.Error, ev.Detail = meta.ScanFailed, nil, "a test", "a test"
		}
		ev.Scan = &sc
	case HookQuota:
		ev.Detail = "a test: the project's quota would be exceeded"
	case HookReplication, HookRetention:
		kindOf := JobReplication
		if kind == HookRetention {
			kindOf = JobRetention
		}
		ev.Repo, ev.Tag, ev.Digest, ev.MediaType, ev.Size = "", "", "", "", 0
		ev.Job = &meta.Job{ID: "test", Kind: kindOf, Status: meta.JobDone, Started: now, Finished: &now, By: by, Summary: "a test"}
		if kind == HookReplication {
			ev.Rule = &meta.ReplicationRule{Name: "test", Project: project, Repositories: "test/**"}
		}
	}
	if kind == HookDelete {
		ev.Tag = ""
	}
	d, err := s.newDelivery(w, ev)
	if err != nil {
		return Delivery{}, err
	}
	d.attempt = 1
	// Its own timeout ends it, not the asker's going: a client that gives
	// up first would leave "context canceled" instead of what happened.
	rec := s.post(context.WithoutCancel(ctx), d)
	if rec.Status == "retrying" {
		// A test is tried once.
		rec.Status = "failed"
	}
	s.keepDelivery(w.ID, rec)
	return rec, nil
}

// ---------------------------------------------------------------- admin API

func webhookError(w http.ResponseWriter, s *Server, what string, err error) {
	switch {
	case errors.Is(err, ErrWebhook), errors.Is(err, ErrSource):
		adminError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, meta.ErrExists):
		adminError(w, http.StatusConflict, err.Error())
	case errors.Is(err, meta.ErrNoProject):
		adminError(w, http.StatusNotFound, "no such project")
	case errors.Is(err, meta.ErrNotFound):
		adminError(w, http.StatusNotFound, "no such webhook")
	default:
		s.adminInternal(w, what, err)
	}
}

func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("name")
	if _, ok := s.cfg.DB.Project(project); !ok {
		adminError(w, http.StatusNotFound, "no such project")
		return
	}
	out := []WebhookView{}
	for _, h := range s.cfg.DB.Webhooks(project) {
		out = append(out, s.webhookView(h))
	}
	adminJSON(w, http.StatusOK, out)
}

func (s *Server) createWebhook(w http.ResponseWriter, r *http.Request) {
	var in WebhookInput
	if !readBody(w, r, &in) {
		return
	}
	h, err := s.AddWebhook(r.PathValue("name"), in, actor(r))
	if err != nil {
		webhookError(w, s, "adding a webhook", err)
		return
	}
	adminJSON(w, http.StatusCreated, s.webhookView(h))
}

func (s *Server) updateWebhook(w http.ResponseWriter, r *http.Request) {
	var in WebhookInput
	if !readBody(w, r, &in) {
		return
	}
	h, err := s.ChangeWebhook(r.PathValue("name"), r.PathValue("id"), in, actor(r))
	if err != nil {
		webhookError(w, s, "changing a webhook", err)
		return
	}
	adminJSON(w, http.StatusOK, s.webhookView(h))
}

func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h, ok := s.cfg.DB.Webhook(id)
	if !ok || h.Project != r.PathValue("name") {
		adminError(w, http.StatusNotFound, "no such webhook")
		return
	}
	if err := s.cfg.DB.DeleteWebhook(id, actor(r)); err != nil {
		webhookError(w, s, "deleting a webhook", err)
		return
	}
	s.hookMu.Lock()
	delete(s.hookLog, id)
	delete(s.hookFails, id)
	s.hookMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request) {
	d, err := s.TestWebhook(r.Context(), r.PathValue("name"), r.PathValue("id"), actor(r))
	if err != nil {
		webhookError(w, s, "testing a webhook", err)
		return
	}
	adminJSON(w, http.StatusOK, d)
}

func (s *Server) webhookDeliveries(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	h, ok := s.cfg.DB.Webhook(id)
	if !ok || h.Project != r.PathValue("name") {
		adminError(w, http.StatusNotFound, "no such webhook")
		return
	}
	adminJSON(w, http.StatusOK, s.Deliveries(id))
}
