package registry

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/manifest"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
	"github.com/BerkeKartal/kartal-gozu/internal/scanner"
)

// UserHeader names the person on whose behalf kartal-server calls the
// admin API, for the registry's own log.
const UserHeader = "X-Kartal-User"

// Admin serves the API kartal-server shows and manages the registry with.
// Every call needs the secret both share; who may do what was decided by
// kartal-server already.
func (s *Server) Admin(secret string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/status", s.status)
	mux.HandleFunc("GET /admin/v1/projects", s.listProjects)
	mux.HandleFunc("POST /admin/v1/projects", s.createProject)
	mux.HandleFunc("GET /admin/v1/projects/{name}", s.getProject)
	mux.HandleFunc("PUT /admin/v1/projects/{name}", s.updateProject)
	mux.HandleFunc("DELETE /admin/v1/projects/{name}", s.deleteProject)
	mux.HandleFunc("GET /admin/v1/projects/{name}/repositories", s.listRepositories)
	mux.HandleFunc("GET /admin/v1/projects/{name}/webhooks", s.listWebhooks)
	mux.HandleFunc("POST /admin/v1/projects/{name}/webhooks", s.createWebhook)
	mux.HandleFunc("PUT /admin/v1/projects/{name}/webhooks/{id}", s.updateWebhook)
	mux.HandleFunc("DELETE /admin/v1/projects/{name}/webhooks/{id}", s.deleteWebhook)
	mux.HandleFunc("POST /admin/v1/projects/{name}/webhooks/{id}/test", s.testWebhook)
	mux.HandleFunc("GET /admin/v1/projects/{name}/webhooks/{id}/deliveries", s.webhookDeliveries)
	mux.HandleFunc("GET /admin/v1/repository", s.getRepository)
	mux.HandleFunc("DELETE /admin/v1/repository", s.deleteRepository)
	mux.HandleFunc("GET /admin/v1/artifact", s.getArtifact)
	mux.HandleFunc("DELETE /admin/v1/artifact", s.deleteArtifact)
	mux.HandleFunc("PUT /admin/v1/tag", s.putTag)
	mux.HandleFunc("DELETE /admin/v1/tag", s.deleteTag)
	mux.HandleFunc("GET /admin/v1/events", s.events)
	mux.HandleFunc("GET /admin/v1/access", s.accessLogAPI)
	mux.HandleFunc("GET /admin/v1/jobs", s.listJobs)
	mux.HandleFunc("POST /admin/v1/jobs", s.startJob)
	mux.HandleFunc("GET /admin/v1/jobs/{id}", s.getJob)
	mux.HandleFunc("PUT /admin/v1/schedules/{kind}", s.putSchedule)
	mux.HandleFunc("GET /admin/v1/sources", s.listSources)
	mux.HandleFunc("POST /admin/v1/sources", s.createSource)
	mux.HandleFunc("POST /admin/v1/sources/test", s.testSource)
	mux.HandleFunc("PUT /admin/v1/sources/{id}", s.updateSource)
	mux.HandleFunc("DELETE /admin/v1/sources/{id}", s.deleteSource)
	mux.HandleFunc("GET /admin/v1/sources/{id}/projects", s.sourceProjects)
	mux.HandleFunc("POST /admin/v1/sources/{id}/migrate", s.migrate)
	mux.HandleFunc("GET /admin/v1/rules", s.listRules)
	mux.HandleFunc("POST /admin/v1/rules", s.createRule)
	mux.HandleFunc("PUT /admin/v1/rules/{id}", s.updateRule)
	mux.HandleFunc("DELETE /admin/v1/rules/{id}", s.deleteRule)
	mux.HandleFunc("DELETE /admin/v1/jobs/{id}", s.cancelJob)
	mux.HandleFunc("POST /admin/v1/scan", s.startScan)
	mux.HandleFunc("GET /admin/v1/vulnerabilities", s.vulnerabilities)
	mux.HandleFunc("GET /admin/v1/sbom", s.sbom)
	mux.HandleFunc("GET /admin/v1/scanner", s.scannerStatus)
	mux.HandleFunc("POST /admin/v1/scanner/db", s.updateScannerDB)
	mux.HandleFunc("POST /admin/v1/scans/lookup", s.lookupScans)
	mux.HandleFunc("GET /admin/v1/stores", s.listStores)
	mux.HandleFunc("POST /admin/v1/stores", s.createStore)
	mux.HandleFunc("POST /admin/v1/stores/test", s.testStore)
	mux.HandleFunc("PUT /admin/v1/stores/{name}", s.updateStore)
	mux.HandleFunc("DELETE /admin/v1/stores/{name}", s.deleteStore)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		tok := ""
		if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
			tok = strings.TrimSpace(h[7:])
		}
		if secret == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(secret)) != 1 {
			adminError(w, http.StatusUnauthorized, "the registry's shared secret is needed")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func adminJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func adminError(w http.ResponseWriter, status int, msg string) {
	adminJSON(w, status, map[string]string{"error": msg})
}

func actor(r *http.Request) string { return r.Header.Get(UserHeader) }

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(v); err != nil {
		adminError(w, http.StatusBadRequest, "the body is not the JSON expected: "+err.Error())
		return false
	}
	return true
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	// By the metadata: walking a bucket at each look would cost too much.
	size, blobs := s.cfg.DB.StoreUsage("")
	projects := s.cfg.DB.Projects()
	var repos, artifacts int
	for _, p := range projects {
		repos += p.Repositories
		artifacts += p.Artifacts
	}
	out := map[string]any{"projects": len(projects), "repositories": repos, "artifacts": artifacts, "blobs": blobs, "size": size,
		"scanner": s.cfg.Scanner != nil}
	if err := s.cfg.DB.Healthy(); err != nil {
		out["problem"] = "the metadata snapshot fails: " + err.Error()
	}
	out["stores"] = len(s.cfg.DB.BlobStores()) + 1
	adminJSON(w, http.StatusOK, out)
}

func (s *Server) listProjects(w http.ResponseWriter, _ *http.Request) {
	adminJSON(w, http.StatusOK, s.cfg.DB.Projects())
}

type projectInput struct {
	Name        string   `json:"name"`
	Public      bool     `json:"public"`
	Description string   `json:"description"`
	Immutable   []string `json:"immutable"`
	Quota       int64    `json:"quota"`
	ScanOnPush  bool     `json:"scanOnPush"`
	Store       string   `json:"store"`
}

// projectRules checks a project's immutable tags and quota, answering the
// request when they are wrong.
func projectRules(w http.ResponseWriter, immutable []string, quota int64, retention []meta.RetentionRule) bool {
	if err := ValidRetention(retention); err != nil {
		adminError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if len(immutable) > 20 {
		adminError(w, http.StatusBadRequest, "at most 20 patterns of immutable tags")
		return false
	}
	for _, p := range immutable {
		if !meta.ValidTagPattern(p) {
			adminError(w, http.StatusBadRequest, fmt.Sprintf("%q is not a pattern of tags, such as v* or release-?.*", p))
			return false
		}
	}
	if quota < 0 {
		adminError(w, http.StatusBadRequest, "a quota is a number of bytes, 0 for no limit")
		return false
	}
	return true
}

// adminDenied answers a change the project's rules refuse, and tells
// whether it did.
func adminDenied(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, meta.ErrImmutable), errors.Is(err, meta.ErrInUse):
		adminError(w, http.StatusConflict, err.Error())
	case errors.Is(err, meta.ErrQuota):
		adminError(w, http.StatusForbidden, err.Error())
	default:
		return false
	}
	return true
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	var in projectInput
	if !readBody(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if !ValidProject(in.Name) {
		adminError(w, http.StatusBadRequest, "a project name is lowercase letters and digits, which . _ - may join, at most 64")
		return
	}
	if utf8.RuneCountInString(in.Description) > 500 {
		adminError(w, http.StatusBadRequest, "the description is longer than 500 characters")
		return
	}
	if !projectRules(w, in.Immutable, in.Quota, nil) {
		return
	}
	if len(in.Immutable) == 0 {
		in.Immutable = nil
	}
	err := s.cfg.DB.CreateProject(meta.Project{Name: in.Name, Public: in.Public, Description: in.Description, Immutable: in.Immutable,
		Quota: in.Quota, ScanOnPush: in.ScanOnPush, Store: in.Store}, actor(r))
	if errors.Is(err, meta.ErrExists) {
		adminError(w, http.StatusConflict, "a project of that name exists")
		return
	}
	if errors.Is(err, meta.ErrNotFound) {
		adminError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		s.adminInternal(w, "making a project", err)
		return
	}
	p, _ := s.cfg.DB.Project(in.Name)
	adminJSON(w, http.StatusCreated, p)
}

func (s *Server) adminInternal(w http.ResponseWriter, what string, err error) {
	s.cfg.Log.Error("registry: "+what, "err", err)
	adminError(w, http.StatusInternalServerError, what+" failed: "+err.Error())
}

func (s *Server) projectInfo(name string) (meta.ProjectInfo, bool) {
	for _, p := range s.cfg.DB.Projects() {
		if p.Name == name {
			return p, true
		}
	}
	return meta.ProjectInfo{}, false
}

func (s *Server) getProject(w http.ResponseWriter, r *http.Request) {
	p, ok := s.projectInfo(r.PathValue("name"))
	if !ok {
		adminError(w, http.StatusNotFound, "no such project")
		return
	}
	adminJSON(w, http.StatusOK, p)
}

func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	var in meta.ProjectChange
	if !readBody(w, r, &in) {
		return
	}
	if in.Description != nil && utf8.RuneCountInString(*in.Description) > 500 {
		adminError(w, http.StatusBadRequest, "the description is longer than 500 characters")
		return
	}
	var immutable []string
	var quota int64
	var retention []meta.RetentionRule
	if in.Immutable != nil {
		immutable = *in.Immutable
	}
	if in.Quota != nil {
		quota = *in.Quota
	}
	if in.Retention != nil {
		retention = *in.Retention
	}
	if !projectRules(w, immutable, quota, retention) {
		return
	}
	if err := scanPolicy(in.BlockSeverity, in.Allowlist); err != nil {
		adminError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.cfg.DB.UpdateProject(r.PathValue("name"), in, actor(r))
	if errors.Is(err, meta.ErrNoProject) {
		adminError(w, http.StatusNotFound, "no such project")
		return
	}
	if errors.Is(err, meta.ErrNotFound) {
		adminError(w, http.StatusBadRequest, err.Error())
		return
	}
	if errors.Is(err, meta.ErrNotEmpty) {
		adminError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.adminInternal(w, "changing a project", err)
		return
	}
	adminJSON(w, http.StatusOK, p)
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) {
	err := s.cfg.DB.DeleteProject(r.PathValue("name"), actor(r))
	switch {
	case errors.Is(err, meta.ErrNoProject):
		adminError(w, http.StatusNotFound, "no such project")
	case errors.Is(err, meta.ErrNotEmpty):
		adminError(w, http.StatusConflict, "the project still has repositories; delete them first")
	case errors.Is(err, meta.ErrInUse):
		adminError(w, http.StatusConflict, err.Error())
	case err != nil:
		s.adminInternal(w, "deleting a project", err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) listRepositories(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.cfg.DB.Project(name); !ok {
		adminError(w, http.StatusNotFound, "no such project")
		return
	}
	repos := s.cfg.DB.Repositories(name)
	if repos == nil {
		repos = []meta.RepoInfo{}
	}
	adminJSON(w, http.StatusOK, repos)
}

// ArtifactSummary is an artifact as lists show it.
type ArtifactSummary struct {
	meta.ArtifactInfo
	// Total is the manifest with everything it refers to that the
	// repository holds: an image's config and layers, an index's images.
	Total int64 `json:"total"`
	// Referrers counts the signatures, SBOMs and other artifacts about it.
	Referrers int `json:"referrers"`
	// Scan is what is known of its vulnerabilities, or of its images'.
	Scan *ScanView `json:"scan,omitempty"`
}

// total sums an artifact and what it refers to.
func total(a meta.Artifact, byDigest map[string]meta.Artifact) int64 {
	n := a.Size
	if a.Config != nil {
		n += a.Config.Size
	}
	for _, l := range a.Layers {
		n += l.Size
	}
	for _, m := range a.Manifests {
		if child, ok := byDigest[m.Digest]; ok {
			n += total(child, nil)
		} else {
			n += m.Size
		}
	}
	return n
}

func (s *Server) getRepository(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	arts, ok := s.cfg.DB.Artifacts(name)
	if !ok {
		adminError(w, http.StatusNotFound, "no such repository")
		return
	}
	byDigest := map[string]meta.Artifact{}
	refs := map[string]int{}
	for _, a := range arts {
		byDigest[a.Digest] = a.Artifact
		if about := a.About(a.Tags); about != "" {
			refs[about]++
		}
	}
	project, _ := s.cfg.DB.Project(meta.ProjectOf(name))
	out := make([]ArtifactSummary, 0, len(arts))
	for _, a := range arts {
		out = append(out, ArtifactSummary{ArtifactInfo: a, Total: total(a.Artifact, byDigest), Referrers: refs[a.Digest],
			Scan: s.withPolicy(s.scanView(a.Artifact, byDigest), project, a.Artifact, byDigest)})
	}
	var info meta.RepoInfo
	for _, ri := range s.cfg.DB.Repositories(meta.ProjectOf(name)) {
		if ri.Name == name {
			info = ri
		}
	}
	adminJSON(w, http.StatusOK, map[string]any{"repository": info, "artifacts": out})
}

func (s *Server) deleteRepository(w http.ResponseWriter, r *http.Request) {
	defer s.serverRequest(actor(r), r.URL.Query().Get("name"))()
	err := s.cfg.DB.DeleteRepository(r.URL.Query().Get("name"), actor(r))
	if adminDenied(w, err) {
		return
	}
	if errors.Is(err, meta.ErrNotFound) {
		adminError(w, http.StatusNotFound, "no such repository")
		return
	}
	if err != nil {
		s.adminInternal(w, "deleting a repository", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ArtifactDetail is everything about one artifact.
type ArtifactDetail struct {
	ArtifactSummary
	// Manifest is the manifest as pushed.
	Manifest json.RawMessage `json:"manifest"`
	// Config is an image's config: its platform, creation, labels and the
	// steps that built it.
	Config *manifest.Config `json:"config,omitempty"`
	// Children are an index's images, as the repository holds them.
	Children []ArtifactSummary `json:"children,omitempty"`
	// ReferrerList are the artifacts whose subject this is.
	ReferrerList []meta.Artifact `json:"referrerList"`
}

func (s *Server) getArtifact(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repo, ref := q.Get("repo"), q.Get("ref")
	digest, ok := s.cfg.DB.Resolve(repo, ref)
	if !ok {
		adminError(w, http.StatusNotFound, "no such artifact")
		return
	}
	arts, _ := s.cfg.DB.Artifacts(repo)
	byDigest := map[string]meta.Artifact{}
	var info meta.ArtifactInfo
	for _, a := range arts {
		byDigest[a.Digest] = a.Artifact
		if a.Digest == digest {
			info = a
		}
	}
	referrers := s.cfg.DB.About(repo, digest)
	if referrers == nil {
		referrers = []meta.Artifact{}
	}
	project, _ := s.cfg.DB.Project(meta.ProjectOf(repo))
	d := ArtifactDetail{ArtifactSummary: ArtifactSummary{ArtifactInfo: info, Total: total(info.Artifact, byDigest), Referrers: len(referrers),
		Scan: s.withPolicy(s.scanView(info.Artifact, byDigest), project, info.Artifact, byDigest)}, ReferrerList: referrers}
	if f, _, err := s.openBlob(repo, digest); err == nil {
		b, err := io.ReadAll(io.LimitReader(f, manifest.MaxSize))
		f.Close()
		if err == nil && json.Valid(b) {
			d.Manifest = b
		}
	}
	if info.Config != nil && manifest.IsImageConfig(info.Config.MediaType) {
		d.Config = s.readConfig(repo, info.Config.Digest)
	}
	for _, m := range info.Manifests {
		if child, ok := byDigest[m.Digest]; ok {
			d.Children = append(d.Children, ArtifactSummary{ArtifactInfo: meta.ArtifactInfo{Artifact: child, Tags: []string{}}, Total: total(child, nil),
				Scan: s.withPolicy(s.scanView(child, byDigest), project, child, byDigest)})
		}
	}
	adminJSON(w, http.StatusOK, d)
}

func (s *Server) deleteArtifact(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !blobstore.ValidDigest(q.Get("digest")) {
		adminError(w, http.StatusBadRequest, "an artifact is deleted by its digest")
		return
	}
	defer s.serverRequest(actor(r), q.Get("repo"))()
	err := s.cfg.DB.DeleteArtifact(q.Get("repo"), q.Get("digest"), actor(r))
	if errors.Is(err, meta.ErrNotFound) {
		adminError(w, http.StatusNotFound, "no such artifact")
		return
	}
	if errors.Is(err, meta.ErrInUse) {
		adminError(w, http.StatusConflict, err.Error()+"; delete the index first")
		return
	}
	if adminDenied(w, err) {
		return
	}
	if err != nil {
		s.adminInternal(w, "deleting an artifact", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) putTag(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	defer s.serverRequest(actor(r), q.Get("repo"))()
	var in struct {
		Digest string `json:"digest"`
	}
	if !readBody(w, r, &in) {
		return
	}
	if !ValidTag(q.Get("tag")) {
		adminError(w, http.StatusBadRequest, "a tag is letters, digits, _ . -, at most 128, not starting with . or -")
		return
	}
	err := s.cfg.DB.Tag(q.Get("repo"), q.Get("tag"), in.Digest, actor(r))
	if adminDenied(w, err) {
		return
	}
	if errors.Is(err, meta.ErrNotFound) {
		adminError(w, http.StatusNotFound, "no such artifact")
		return
	}
	if err != nil {
		s.adminInternal(w, "tagging", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteTag(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	defer s.serverRequest(actor(r), q.Get("repo"))()
	err := s.cfg.DB.Untag(q.Get("repo"), q.Get("tag"), actor(r))
	if adminDenied(w, err) {
		return
	}
	if errors.Is(err, meta.ErrNotFound) {
		adminError(w, http.StatusNotFound, "no such tag")
		return
	}
	if err != nil {
		s.adminInternal(w, "removing a tag", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ScheduleView is a schedule with when it runs next.
type ScheduleView struct {
	meta.Schedule
	Next *time.Time `json:"next,omitempty"`
}

func (s *Server) scheduleView(sc meta.Schedule) ScheduleView {
	v := ScheduleView{Schedule: sc}
	if next := s.NextRun(sc); !next.IsZero() {
		next = next.UTC()
		v.Next = &next
	}
	return v
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	schedules := []ScheduleView{}
	for _, sc := range s.cfg.DB.Schedules() {
		schedules = append(schedules, s.scheduleView(sc))
	}
	jobs := s.cfg.DB.Jobs(limit)
	// ?brief=true leaves the reports out: who looks for failures every
	// minute (kartal-server) needs no more, and reports of a thousand jobs
	// run to tens of MiB.
	brief := r.URL.Query().Get("brief") == "true"
	for i := range jobs {
		jobs[i] = s.withProgress(jobs[i])
		if brief {
			jobs[i].Report = nil
		}
	}
	adminJSON(w, http.StatusOK, map[string]any{"jobs": jobs, "schedules": schedules, "zone": s.zone().String()})
}

func (s *Server) startJob(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind    string `json:"kind"`
		DryRun  bool   `json:"dryRun"`
		Project string `json:"project"`
		Rule    string `json:"rule"`
		Store   string `json:"store"`
	}
	if !readBody(w, r, &in) {
		return
	}
	var j meta.Job
	var err error
	switch in.Kind {
	case JobReplication:
		j, err = s.StartReplication(in.Rule, in.DryRun, actor(r))
	case JobMove:
		j, err = s.StartMove(in.Project, in.Store, in.DryRun, actor(r))
	default:
		j, err = s.StartJob(in.Kind, in.DryRun, in.Project, actor(r))
	}
	switch {
	case errors.Is(err, ErrRunning):
		adminError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrJob):
		adminError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		s.adminInternal(w, "starting a job", err)
	default:
		adminJSON(w, http.StatusAccepted, j)
	}
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	j, ok := s.cfg.DB.Job(r.PathValue("id"))
	if !ok {
		adminError(w, http.StatusNotFound, "no such job")
		return
	}
	adminJSON(w, http.StatusOK, s.withProgress(j))
}

func (s *Server) putSchedule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Cron    string `json:"cron"`
		Enabled bool   `json:"enabled"`
	}
	if !readBody(w, r, &in) {
		return
	}
	sc, err := s.SetSchedule(r.PathValue("kind"), in.Cron, in.Enabled, actor(r))
	switch {
	case errors.Is(err, ErrJob):
		adminError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrSchedule):
		adminError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		s.adminInternal(w, "setting a schedule", err)
	default:
		adminJSON(w, http.StatusOK, s.scheduleView(sc))
	}
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 200
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2000 {
			limit = n
		}
	}
	var keep func(string) bool
	if p := q.Get("project"); p != "" {
		keep = func(project string) bool { return project == p }
	}
	adminJSON(w, http.StatusOK, s.cfg.DB.Events(keep, limit))
}

// ---------------------------------------------------------------- scans

func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Repo   string `json:"repo"`
		Digest string `json:"digest"`
	}
	if !readBody(w, r, &in) {
		return
	}
	images, err := s.QueueScan(in.Repo, in.Digest, actor(r))
	switch {
	case errors.Is(err, ErrNoScanner):
		adminError(w, http.StatusConflict, err.Error())
	case errors.Is(err, meta.ErrNotFound):
		adminError(w, http.StatusNotFound, "no such artifact")
	case errors.Is(err, ErrNotScannable):
		adminError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		s.adminInternal(w, "queueing a scan", err)
	default:
		adminJSON(w, http.StatusAccepted, map[string]any{"images": images})
	}
}

// withPolicy adds to a scan's view what the project's policy says of it.
func (s *Server) withPolicy(v *ScanView, p meta.Project, a meta.Artifact, byDigest map[string]meta.Artifact) *ScanView {
	if v != nil {
		v.Blocked = s.blocked(p, a, byDigest)
	}
	return v
}

// VulnerabilityView is an image's last scan with its report.
type VulnerabilityView struct {
	Scan ScanView `json:"scan"`
	// Report is what the last scan that ended found, if one did; SBOM says
	// whether the image's SBOM is there.
	Report *scanner.Report `json:"report,omitempty"`
	SBOM   bool            `json:"sbom"`
}

// scannedImage reads ?repo= and ?digest= (or ?ref=, a tag or a digest), an
// image of that repository, answering the request itself when it is not
// one.
func (s *Server) scannedImage(w http.ResponseWriter, r *http.Request) (meta.Artifact, bool) {
	q := r.URL.Query()
	ref := q.Get("digest")
	if ref == "" {
		ref = q.Get("ref")
	}
	var a meta.Artifact
	digest, ok := s.cfg.DB.Resolve(q.Get("repo"), ref)
	if ok {
		a, ok = s.cfg.DB.Artifact(q.Get("repo"), digest)
	}
	if !ok {
		adminError(w, http.StatusNotFound, "no such artifact")
		return a, false
	}
	if a.Kind != "image" {
		adminError(w, http.StatusBadRequest, "only images are scanned; an index's images are, each")
		return a, false
	}
	return a, true
}

func (s *Server) vulnerabilities(w http.ResponseWriter, r *http.Request) {
	a, ok := s.scannedImage(w, r)
	if !ok {
		return
	}
	sc, known := s.cfg.DB.Scan(a.Digest)
	out := VulnerabilityView{Scan: viewOf(sc, known)}
	res, err := s.readReport(a.Digest)
	switch {
	case err == nil:
		out.Report, out.SBOM = &res.Report, len(res.SBOM) > 0
		// ?severity= keeps those of it and worse, of the secrets too,
		// ?fixable=true those with a fix: for who asks in words, not on a
		// page.
		q := r.URL.Query()
		least := scanner.Rank(q.Get("severity"))
		if least > 0 {
			var kept []scanner.Secret
			for _, x := range res.Report.Secrets {
				if scanner.Rank(x.Severity) >= least {
					kept = append(kept, x)
				}
			}
			out.Report.Secrets = kept
		}
		if least > 0 || q.Get("fixable") == "true" {
			kept := []scanner.Vulnerability{}
			for _, v := range res.Report.Vulnerabilities {
				if scanner.Rank(v.Severity) >= least && (q.Get("fixable") != "true" || v.Fixed != "") {
					kept = append(kept, v)
				}
			}
			out.Report.Vulnerabilities = kept
		}
	case !errors.Is(err, os.ErrNotExist):
		s.adminInternal(w, "reading a scan's report", err)
		return
	}
	adminJSON(w, http.StatusOK, out)
}

func (s *Server) sbom(w http.ResponseWriter, r *http.Request) {
	a, ok := s.scannedImage(w, r)
	if !ok {
		return
	}
	res, err := s.readReport(a.Digest)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(res.SBOM) == 0) {
		adminError(w, http.StatusNotFound, "the image has no SBOM yet; scan it")
		return
	}
	if err != nil {
		s.adminInternal(w, "reading an SBOM", err)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(res.SBOM)
}

// ScannerView is the scanner as the registry sees it.
type ScannerView struct {
	// Configured says the registry has a scanner; Status is what it says
	// of itself, or Problem why it could not be asked.
	Configured bool            `json:"configured"`
	Status     *scanner.Status `json:"status,omitempty"`
	Problem    string          `json:"problem,omitempty"`
	// Queued are the images waiting or being scanned; Address where the
	// scanner pulls them from.
	Queued  int    `json:"queued"`
	Address string `json:"address,omitempty"`
}

func (s *Server) scannerView(st scanner.Status, err error) ScannerView {
	v := ScannerView{Configured: s.cfg.Scanner != nil, Queued: s.QueuedScans()}
	if host, insecure, aerr := s.scanTarget(); aerr == nil {
		v.Address = "https://" + host
		if insecure {
			v.Address = "http://" + host
		}
	}
	if err != nil {
		v.Problem = err.Error()
		if st.Scanner != "" {
			v.Status = &st
		}
	} else if v.Configured {
		v.Status = &st
	}
	return v
}

func (s *Server) scannerStatus(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Scanner == nil {
		adminJSON(w, http.StatusOK, s.scannerView(scanner.Status{}, nil))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	st, err := s.cfg.Scanner.Status(ctx)
	adminJSON(w, http.StatusOK, s.scannerView(st, err))
}

// updateScannerDB has the scanner get its databases anew. That takes
// minutes; it answers at once, and the scanner's status tells how it goes.
func (s *Server) updateScannerDB(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Scanner == nil {
		adminError(w, http.StatusConflict, ErrNoScanner.Error())
		return
	}
	by := actor(r)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		detail := ""
		var st scanner.Status
		var err error
		if caught := guard.Do(s.cfg.Log, "updating the scanner's databases", func() { st, err = s.cfg.Scanner.UpdateDB(ctx) }); caught != nil {
			err = caught
		}
		if err != nil {
			s.cfg.Log.Warn("registry: updating the scanner's databases", "err", err)
			detail = "failed: " + err.Error()
		} else {
			detail = st.Scanner
			if st.DB != nil && st.DB.UpdatedAt != nil {
				detail += ", DB of " + st.DB.UpdatedAt.UTC().Format(time.DateTime)
			}
		}
		if err := s.cfg.DB.Record(by, "scanner-db", "", "", "", "", detail); err != nil {
			s.cfg.Log.Warn("registry: recording a DB update", "err", err)
		}
	}()
	adminJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}
