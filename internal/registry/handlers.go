package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/registry/blobstore"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/manifest"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
)

// denied answers a change that its project's rules refuse: an immutable
// tag, or the quota. It tells whether it did.
func denied(w http.ResponseWriter, err error) bool {
	if e := deniedError(err); e != nil {
		writeError(w, e)
		return true
	}
	return false
}

func noProject(name string) *apiError {
	return errorf(http.StatusNotFound, "NAME_UNKNOWN", "project %s does not exist; an admin makes it first, in Kartal Gözü", meta.ProjectOf(name))
}

// ---------------------------------------------------------------- blobs

func (s *Server) blob(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	if !blobstore.ValidDigest(t.ref) {
		writeError(w, errorf(http.StatusBadRequest, "DIGEST_INVALID", "%q is not a sha256 digest", t.ref))
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.may(w, r, g, t.name, "pull") {
			return
		}
		linked, ok := s.cfg.DB.Blob(t.name, t.ref)
		if !ok {
			writeError(w, errorf(http.StatusNotFound, "BLOB_UNKNOWN", "%s is not in %s", t.ref, t.name))
			return
		}
		// A client that may push asks whether the blob is there before
		// uploading it: it will use it, which renews the link that spares
		// it from collecting garbage meanwhile.
		if g != nil && g.access["repository:"+t.name]["push"] {
			if err := s.cfg.DB.LinkBlob(t.name, t.ref, linked); err != nil && !errors.Is(err, meta.ErrQuota) {
				s.cfg.Log.Warn("registry: renewing a link", "repo", t.name, "digest", t.ref, "err", err)
			}
		}
		f, size, err := s.openBlob(t.name, t.ref)
		if errors.Is(err, blobstore.ErrNotFound) {
			writeError(w, errorf(http.StatusNotFound, "BLOB_UNKNOWN", "%s is gone from the store", t.ref))
			return
		}
		if err != nil {
			s.noStore(w, err)
			return
		}
		defer f.Close()
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Docker-Content-Digest", t.ref)
		h.Set("ETag", `"`+t.ref+`"`)
		h.Set("Cache-Control", "max-age=31536000")
		if r.Method == http.MethodHead {
			h.Set("Content-Length", strconv.FormatInt(size, 10))
			h.Set("Accept-Ranges", "bytes")
			return
		}
		// Ranges, If-None-Match: content addressed by its digest never
		// changes, which ServeContent works with.
		http.ServeContent(w, r, "", time.Time{}, f)
	case http.MethodDelete:
		if !s.may(w, r, g, t.name, "delete") {
			return
		}
		if err := s.cfg.DB.UnlinkBlob(t.name, t.ref); errors.Is(err, meta.ErrNotFound) {
			writeError(w, errorf(http.StatusNotFound, "BLOB_UNKNOWN", "%s is not in %s", t.ref, t.name))
			return
		} else if errors.Is(err, meta.ErrInUse) {
			writeError(w, errorf(http.StatusConflict, "DENIED", "%s", err))
			return
		} else if err != nil {
			s.internal(w, "unlinking a blob", err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	default:
		w.Header().Set("Allow", "GET, HEAD, DELETE")
		writeError(w, errorf(http.StatusMethodNotAllowed, "UNSUPPORTED", "not a method for blobs"))
	}
}

func (s *Server) internal(w http.ResponseWriter, what string, err error) {
	s.cfg.Log.Error("registry: "+what, "err", err)
	writeError(w, errorf(http.StatusInternalServerError, "UNKNOWN", "%s failed", what))
}

// ---------------------------------------------------------------- uploads

func (s *Server) uploadURL(name, id string) string { return "/v2/" + name + "/blobs/uploads/" + id }

// uploadRef is where an upload was started: a repository, and the blob
// store it goes to, which a project moved meanwhile does not change.
type uploadRef struct{ repo, store string }

// uploadIn is the blob store of an upload started in the repository, and
// its name; a restart forgets it, and the client starts over.
func (s *Server) uploadIn(id, name string) (blobstore.Store, string, bool) {
	s.mu.Lock()
	ref, ok := s.uploads[id]
	s.mu.Unlock()
	if id == "" || !ok || ref.repo != name {
		return nil, "", false
	}
	st, err := s.storeNamed(ref.store)
	return st, ref.store, err == nil
}

func (s *Server) forget(id string) {
	s.mu.Lock()
	delete(s.uploads, id)
	s.mu.Unlock()
}

func (s *Server) progress(w http.ResponseWriter, name, id string, size int64, status int) {
	h := w.Header()
	h.Set("Location", s.uploadURL(name, id))
	h.Set("Docker-Upload-UUID", id)
	h.Set("Range", "0-"+strconv.FormatInt(max(size-1, 0), 10))
	h.Set("Content-Length", "0")
	w.WriteHeader(status)
}

func (s *Server) created(w http.ResponseWriter, name, digest string) {
	h := w.Header()
	h.Set("Location", "/v2/"+name+"/blobs/"+digest)
	h.Set("Docker-Content-Digest", digest)
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// finish makes an upload a blob of the repository.
func (s *Server) finish(w http.ResponseWriter, st blobstore.Store, storeName, name, id, digest string) {
	if !blobstore.ValidDigest(digest) {
		writeError(w, errorf(http.StatusBadRequest, "DIGEST_INVALID", "%q is not a sha256 digest", digest))
		return
	}
	size, err := st.Finish(id, digest)
	switch {
	case errors.Is(err, blobstore.ErrDigestMismatch):
		writeError(w, errorf(http.StatusBadRequest, "DIGEST_INVALID", "the content uploaded is not %s", digest))
		return
	case errors.Is(err, blobstore.ErrNotFound):
		writeError(w, errorf(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "no such upload"))
		return
	case err != nil:
		s.internal(w, "finishing an upload", err)
		return
	}
	s.forget(id)
	if err := s.cfg.DB.LinkBlob(name, digest, size); errors.Is(err, meta.ErrNoProject) {
		writeError(w, noProject(name))
		return
	} else if denied(w, err) {
		return
	} else if err != nil {
		s.internal(w, "recording a blob", err)
		return
	}
	// The project moved to another store while the upload went on.
	if err := s.settle(name, storeName, digest); err != nil {
		s.internal(w, "copying a blob into the project's new store", err)
		return
	}
	s.created(w, name, digest)
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	if !s.may(w, r, g, t.name, "push") {
		return
	}
	if _, ok := s.cfg.DB.Project(meta.ProjectOf(t.name)); !ok {
		writeError(w, noProject(t.name))
		return
	}
	if t.ref == "" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, errorf(http.StatusMethodNotAllowed, "UNSUPPORTED", "start an upload with POST"))
			return
		}
		s.startUpload(w, r, g, t)
		return
	}
	st, storeName, ok := s.uploadIn(t.ref, t.name)
	if !ok {
		writeError(w, errorf(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "no such upload in %s", t.name))
		return
	}
	switch r.Method {
	case http.MethodGet:
		size, err := st.UploadSize(t.ref)
		if err != nil {
			writeError(w, errorf(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "no such upload"))
			return
		}
		s.progress(w, t.name, t.ref, size, http.StatusNoContent)
	case http.MethodPatch:
		size, err := st.UploadSize(t.ref)
		if err != nil {
			writeError(w, errorf(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "no such upload"))
			return
		}
		offset := size
		if cr := r.Header.Get("Content-Range"); cr != "" {
			start, _, ok := strings.Cut(strings.TrimPrefix(cr, "bytes "), "-")
			n, err := strconv.ParseInt(start, 10, 64)
			if !ok || err != nil || n != size {
				w.Header().Set("Range", "0-"+strconv.FormatInt(max(size-1, 0), 10))
				w.Header().Set("Location", s.uploadURL(t.name, t.ref))
				writeError(w, errorf(http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "the chunk must start at %d", size))
				return
			}
			offset = n
		}
		size, err = st.Append(t.ref, offset, r.Body)
		if errors.Is(err, blobstore.ErrOffset) {
			w.Header().Set("Range", "0-"+strconv.FormatInt(max(size-1, 0), 10))
			writeError(w, errorf(http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "the chunk must start at %d", size))
			return
		}
		if err != nil {
			s.internal(w, "writing a chunk", err)
			return
		}
		s.progress(w, t.name, t.ref, size, http.StatusAccepted)
	case http.MethodPut:
		size, err := st.UploadSize(t.ref)
		if err != nil {
			writeError(w, errorf(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "no such upload"))
			return
		}
		// The last chunk may come with the PUT.
		if _, err := st.Append(t.ref, size, r.Body); err != nil {
			s.internal(w, "writing the last chunk", err)
			return
		}
		s.finish(w, st, storeName, t.name, t.ref, r.URL.Query().Get("digest"))
	case http.MethodDelete:
		s.forget(t.ref)
		if err := st.Cancel(t.ref); err != nil && !errors.Is(err, blobstore.ErrNotFound) {
			s.internal(w, "cancelling an upload", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PATCH, PUT, DELETE")
		writeError(w, errorf(http.StatusMethodNotAllowed, "UNSUPPORTED", "not a method for uploads"))
	}
}

// startUpload starts an upload, or takes a blob whole, or mounts one; upload
// checked that the project is there. It may go meanwhile, while the
// repository is not made yet.
func (s *Server) startUpload(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	q := r.URL.Query()
	st, storeName, err := s.storeOf(t.name)
	if err != nil {
		s.noStore(w, err)
		return
	}
	// A blob another repository has is linked here without a copy, when the
	// client may read it there, and it is in this project's blob store.
	if mount := q.Get("mount"); mount != "" && blobstore.ValidDigest(mount) {
		if from := q.Get("from"); ValidName(from) && g != nil && g.access["repository:"+from]["pull"] {
			if size, ok := s.cfg.DB.Blob(from, mount); ok {
				if _, err := st.Stat(mount); err == nil {
					if err := s.cfg.DB.LinkBlob(t.name, mount, size); errors.Is(err, meta.ErrNoProject) {
						writeError(w, noProject(t.name))
						return
					} else if denied(w, err) {
						return
					} else if err != nil {
						s.internal(w, "mounting a blob", err)
						return
					}
					if err := s.settle(t.name, storeName, mount); err != nil {
						s.internal(w, "copying a blob into the project's new store", err)
						return
					}
					s.created(w, t.name, mount)
					return
				}
			}
		}
	}
	id, err := st.StartUpload()
	if err != nil {
		s.internal(w, "starting an upload", err)
		return
	}
	s.mu.Lock()
	s.uploads[id] = uploadRef{repo: t.name, store: storeName}
	s.mu.Unlock()
	// The whole blob in the POST.
	if digest := q.Get("digest"); digest != "" {
		if _, err := st.Append(id, 0, r.Body); err != nil {
			st.Cancel(id)
			s.forget(id)
			s.internal(w, "writing a blob", err)
			return
		}
		if !blobstore.ValidDigest(digest) {
			st.Cancel(id)
			s.forget(id)
			writeError(w, errorf(http.StatusBadRequest, "DIGEST_INVALID", "%q is not a sha256 digest", digest))
			return
		}
		size, err := st.Finish(id, digest)
		if err != nil {
			st.Cancel(id)
			s.forget(id)
			if errors.Is(err, blobstore.ErrDigestMismatch) {
				writeError(w, errorf(http.StatusBadRequest, "DIGEST_INVALID", "the content uploaded is not %s", digest))
				return
			}
			s.internal(w, "finishing a blob", err)
			return
		}
		s.forget(id)
		if err := s.cfg.DB.LinkBlob(t.name, digest, size); errors.Is(err, meta.ErrNoProject) {
			writeError(w, noProject(t.name))
			return
		} else if denied(w, err) {
			return
		} else if err != nil {
			s.internal(w, "recording a blob", err)
			return
		}
		if err := s.settle(t.name, storeName, digest); err != nil {
			s.internal(w, "copying a blob into the project's new store", err)
			return
		}
		s.created(w, t.name, digest)
		return
	}
	s.progress(w, t.name, id, 0, http.StatusAccepted)
}

// ---------------------------------------------------------------- manifests

func (s *Server) manifest(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if !s.may(w, r, g, t.name, "pull") {
			return
		}
		digest, ok := s.cfg.DB.Resolve(t.name, t.ref)
		if !ok {
			writeError(w, errorf(http.StatusNotFound, "MANIFEST_UNKNOWN", "%s:%s is not there", t.name, t.ref))
			return
		}
		a, _ := s.cfg.DB.Artifact(t.name, digest)
		// The project's policy may refuse an image with vulnerabilities;
		// the scanner pulls them all.
		if r.Method == http.MethodGet && (g == nil || !g.scanner) {
			if e := s.pullPolicy(t.name, a); e != nil {
				s.accessDenied(r, g, t.name, t.ref, digest, e.message)
				writeError(w, e)
				return
			}
		}
		f, size, err := s.openBlob(t.name, digest)
		if errors.Is(err, blobstore.ErrNotFound) {
			writeError(w, errorf(http.StatusNotFound, "MANIFEST_UNKNOWN", "the manifest %s is gone from the store", digest))
			return
		}
		if err != nil {
			s.noStore(w, err)
			return
		}
		defer f.Close()
		h := w.Header()
		h.Set("Content-Type", a.MediaType)
		h.Set("Docker-Content-Digest", digest)
		h.Set("ETag", `"`+digest+`"`)
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		if r.Method == http.MethodHead {
			return
		}
		// The scanner's pulls are not people's: retention goes by those, and
		// the webhooks tell of those.
		if _, err := io.Copy(w, f); err == nil && (g == nil || !g.scanner) {
			s.cfg.DB.RecordPull(t.name, digest)
			s.hookPulled(t.name, t.ref, digest, subject(g))
			s.accessPulled(r, g, t.name, t.ref, digest)
		}
	case http.MethodPut:
		if !s.may(w, r, g, t.name, "push") {
			return
		}
		defer s.requestBy(r, subject(g), t.name)()
		s.putManifest(w, r, g, t)
	case http.MethodDelete:
		if !s.may(w, r, g, t.name, "delete") {
			return
		}
		defer s.requestBy(r, subject(g), t.name)()
		var err error
		if blobstore.ValidDigest(t.ref) {
			err = s.cfg.DB.DeleteArtifact(t.name, t.ref, subject(g))
		} else {
			err = s.cfg.DB.Untag(t.name, t.ref, subject(g))
		}
		if errors.Is(err, meta.ErrNotFound) {
			writeError(w, errorf(http.StatusNotFound, "MANIFEST_UNKNOWN", "%s:%s is not there", t.name, t.ref))
			return
		}
		if errors.Is(err, meta.ErrInUse) {
			writeError(w, errorf(http.StatusConflict, "DENIED", "%s; delete the index first", err))
			return
		}
		if denied(w, err) {
			return
		}
		if err != nil {
			s.internal(w, "deleting a manifest", err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		writeError(w, errorf(http.StatusMethodNotAllowed, "UNSUPPORTED", "not a method for manifests"))
	}
}

func (s *Server) putManifest(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	body, err := io.ReadAll(io.LimitReader(r.Body, manifest.MaxSize+1))
	if err != nil {
		writeError(w, errorf(http.StatusBadRequest, "MANIFEST_INVALID", "the manifest could not be read"))
		return
	}
	digest, m, e := s.storeManifest(t.name, t.ref, r.Header.Get("Content-Type"), body, subject(g))
	if e != nil {
		writeError(w, e)
		return
	}
	h := w.Header()
	h.Set("Location", "/v2/"+t.name+"/manifests/"+digest)
	h.Set("Docker-Content-Digest", digest)
	if m.Subject != nil {
		h.Set("OCI-Subject", m.Subject.Digest)
	}
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// deniedError is a change that its project's rules refuse, or nil.
func deniedError(err error) *apiError {
	switch {
	case errors.Is(err, meta.ErrImmutable):
		return errorf(http.StatusConflict, "DENIED", "%s", err)
	case errors.Is(err, meta.ErrQuota):
		return errorf(http.StatusForbidden, "DENIED", "%s", err)
	}
	return nil
}

// storeManifest checks a manifest for a repository, under ref (a tag, or
// its digest), and keeps it: everything it refers to must be there. A push
// and replication keep manifests alike.
func (s *Server) storeManifest(repo, ref, contentType string, body []byte, user string) (string, *manifest.Manifest, *apiError) {
	byDigest := strings.HasPrefix(ref, "sha256:")
	if !byDigest && !ValidTag(ref) {
		return "", nil, errorf(http.StatusBadRequest, "MANIFEST_INVALID", "%q is not a tag: letters, digits, _ . -, at most 128", ref)
	}
	if len(body) > manifest.MaxSize {
		return "", nil, errorf(http.StatusRequestEntityTooLarge, "SIZE_INVALID", "a manifest may be at most %d bytes", manifest.MaxSize)
	}
	digest := blobstore.Digest(body)
	if byDigest && ref != digest {
		return "", nil, errorf(http.StatusBadRequest, "DIGEST_INVALID", "the manifest's digest is %s, not %s", digest, ref)
	}
	m, err := manifest.Parse(contentType, body)
	if err != nil {
		return "", nil, errorf(http.StatusBadRequest, "MANIFEST_INVALID", "%s", err.Error())
	}
	project, ok := s.cfg.DB.Project(meta.ProjectOf(repo))
	if !ok {
		return "", nil, noProject(repo)
	}
	// Everything it refers to must be in this repository already.
	for _, d := range m.References() {
		if _, ok := s.cfg.DB.Blob(repo, d.Digest); !ok {
			e := errorf(http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "blob %s is not in %s; push it first", d.Digest, repo)
			e.detail = map[string]string{"digest": d.Digest}
			return "", nil, e
		}
	}
	for _, child := range m.Manifests {
		if _, ok := s.cfg.DB.Artifact(repo, child.Digest); !ok {
			e := errorf(http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "manifest %s is not in %s; push it first", child.Digest, repo)
			e.detail = map[string]string{"digest": child.Digest}
			return "", nil, e
		}
	}
	a := meta.Artifact{Digest: digest, MediaType: m.MediaType, ArtifactType: m.ArtifactType, Kind: m.Kind(), Size: int64(len(body)),
		Config: m.Config, Layers: m.Layers, Manifests: m.Manifests, Annotations: m.Annotations}
	if m.Subject != nil {
		a.Subject = m.Subject.Digest
	}
	st, storeName, err := s.storeOf(repo)
	if err != nil {
		s.cfg.Log.Error("registry: a blob store", "err", err)
		return "", nil, errorf(http.StatusServiceUnavailable, "UNAVAILABLE", "the project's blob store is not available now")
	}
	if m.Config != nil && manifest.IsImageConfig(m.Config.MediaType) && m.Config.Size <= manifest.MaxConfigSize {
		if c := s.readConfig(repo, m.Config.Digest); c != nil {
			p := c.Platform
			if p.OS != "" || p.Architecture != "" {
				a.Platform = &p
			}
			a.Created, a.Labels = c.Created, c.Labels
		}
	}
	if err := st.Put(digest, body); err != nil {
		s.cfg.Log.Error("registry: storing a manifest", "err", err)
		return "", nil, errorf(http.StatusInternalServerError, "UNKNOWN", "storing a manifest failed")
	}
	tag := ""
	if !byDigest {
		tag = ref
	}
	if err := s.cfg.DB.PutArtifact(repo, a, tag, user); errors.Is(err, meta.ErrNoProject) {
		return "", nil, noProject(repo)
	} else if e := deniedError(err); e != nil {
		if errors.Is(err, meta.ErrQuota) {
			s.hookQuota(repo, tag, digest, user, err.Error())
		}
		return "", nil, e
	} else if err != nil {
		s.cfg.Log.Error("registry: recording a manifest", "err", err)
		return "", nil, errorf(http.StatusInternalServerError, "UNKNOWN", "recording a manifest failed")
	}
	// The project moved to another store as the manifest was stored.
	if err := s.settle(repo, storeName, digest); err != nil {
		s.cfg.Log.Error("registry: copying a manifest into the project's new store", "err", err)
		return "", nil, errorf(http.StatusInternalServerError, "UNKNOWN", "copying the manifest into the project's new blob store failed")
	}
	// An image pushed into a project that scans them is scanned, unless it
	// was (pushed again, or by another tag) and the scan did not fail; an
	// index's images were each pushed before it.
	last, scanned := s.cfg.DB.Scan(digest)
	if a.Kind == "image" && project.ScanOnPush && s.cfg.Scanner != nil && (!scanned || last.Status == meta.ScanFailed) {
		if _, err := s.queue(repo, digest, user); err != nil {
			s.cfg.Log.Warn("registry: queueing a scan", "repo", repo, "digest", digest, "err", err)
		}
	}
	return digest, m, nil
}

// readConfig reads an image's config from its repository's store, or nil.
func (s *Server) readConfig(repo, digest string) *manifest.Config {
	f, size, err := s.openBlob(repo, digest)
	if err != nil || size > manifest.MaxConfigSize {
		if f != nil {
			f.Close()
		}
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil
	}
	c, err := manifest.ImageConfig(b)
	if err != nil {
		return nil
	}
	return c
}

// ---------------------------------------------------------------- tags, referrers

func (s *Server) tags(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	if r.Method != http.MethodGet {
		writeError(w, errorf(http.StatusMethodNotAllowed, "UNSUPPORTED", "use GET"))
		return
	}
	if !s.may(w, r, g, t.name, "pull") {
		return
	}
	n, last, e := page(r)
	if e != nil {
		writeError(w, e)
		return
	}
	tags, ok := s.cfg.DB.Tags(t.name, last, max(n+1, 0))
	if !ok {
		writeError(w, errorf(http.StatusNotFound, "NAME_UNKNOWN", "%s is not there", t.name))
		return
	}
	switch {
	case n == 0:
		// None were asked for: an empty list, without a next page.
		tags = tags[:0]
	case n > 0 && len(tags) > n:
		tags = tags[:n]
		next(w, "/v2/"+t.name+"/tags/list", n, tags[n-1])
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"name": t.name, "tags": tags})
}

func (s *Server) referrers(w http.ResponseWriter, r *http.Request, g *grant, t target) {
	if r.Method != http.MethodGet {
		writeError(w, errorf(http.StatusMethodNotAllowed, "UNSUPPORTED", "use GET"))
		return
	}
	if !blobstore.ValidDigest(t.ref) {
		writeError(w, errorf(http.StatusBadRequest, "DIGEST_INVALID", "%q is not a sha256 digest", t.ref))
		return
	}
	if !s.may(w, r, g, t.name, "pull") {
		return
	}
	artifactType := r.URL.Query().Get("artifactType")
	descs := []manifest.Descriptor{}
	for _, a := range s.cfg.DB.Referrers(t.name, t.ref, artifactType) {
		at := a.ArtifactType
		if at == "" && a.Config != nil {
			at = a.Config.MediaType
		}
		descs = append(descs, manifest.Descriptor{MediaType: a.MediaType, Digest: a.Digest, Size: a.Size, ArtifactType: at, Annotations: a.Annotations})
	}
	if artifactType != "" {
		w.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	var buf bytes.Buffer
	json.NewEncoder(&buf).Encode(map[string]any{"schemaVersion": 2, "mediaType": manifest.OCIIndex, "manifests": descs})
	w.Header().Set("Content-Type", manifest.OCIIndex)
	w.Write(buf.Bytes())
}
