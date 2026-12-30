package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/settings"
	"github.com/BerkeKartal/kartal-gozu/internal/slo"
)

// routeSLOs adds the SLOs. They are made of metrics, and like all metrics
// for the admins of every cluster and namespace; their alerts are seen as
// those of the log rules are.
func (s *Server) routeSLOs(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/slos", s.requireEverywhere(auth.Admin, s.sloList))
	mux.HandleFunc("POST /api/v1/slos", s.requireEverywhere(auth.Admin, s.addSLO))
	mux.HandleFunc("PUT /api/v1/slos/{id}", s.requireEverywhere(auth.Admin, s.changeSLO))
	mux.HandleFunc("DELETE /api/v1/slos/{id}", s.requireEverywhere(auth.Admin, s.removeSLO))
	mux.HandleFunc("POST /api/v1/slos/try", s.requireEverywhere(auth.Admin, s.trySLO))
	mux.HandleFunc("POST /api/v1/slos/dashboard", s.requireEverywhere(auth.Admin, s.sloDashboard))
}

const sloFields = `{"name", "service", "target", "window", "source", "dataSource"}`

// sloView is what the SLOs' list needs: Dashboard is the ID of the one
// made for them, if it is there; Kept whether their results are kept as
// metrics, for one.
type sloView struct {
	SLOs      []slo.Status `json:"slos"`
	Dashboard string       `json:"dashboard,omitempty"`
	Kept      bool         `json:"kept"`
}

func viewSLOs(m *slo.Monitor) *sloView {
	return &sloView{SLOs: m.List(), Dashboard: m.DashboardID(), Kept: m.Kept()}
}

func (s *Server) slos(w http.ResponseWriter) *slo.Monitor {
	if s.cfg.SLOs == nil {
		writeError(w, http.StatusNotFound, "SLOs are not available on this server")
	}
	return s.cfg.SLOs
}

func (s *Server) sloList(w http.ResponseWriter, _ *http.Request) {
	if m := s.slos(w); m != nil {
		writeJSON(w, http.StatusOK, struct {
			*sloView
			Where     string `json:"where"`
			LoadError string `json:"loadError"`
		}{viewSLOs(m), m.Where(), m.LoadError()})
	}
}

// sloError answers for a change that failed; it reports whether one did.
func sloError(w http.ResponseWriter, err error) bool {
	var invalid *settings.InvalidError
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, slo.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "the SLOs could not be saved: "+err.Error())
	}
	return true
}

func (s *Server) addSLO(w http.ResponseWriter, r *http.Request) {
	m := s.slos(w)
	var x settings.SLO
	if m == nil || !readJSON(w, r, &x, sloFields) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := m.Add(ctx, x)
	s.noteSLO(r, "add-slo", x, err)
	if sloError(w, err) {
		return
	}
	// The first SLO brings its dashboard along. Without it the SLO is as
	// good: it can still be made from the list.
	if s.cfg.Dashboards != nil && m.Kept() {
		d, made, err := m.MakeDashboard(ctx, s.cfg.Dashboards, r.URL.Query().Get("lang"), userOf(r).Name, true)
		if made || err != nil {
			s.noteDashboard(r, "add-dashboard", d, err)
		}
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) changeSLO(w http.ResponseWriter, r *http.Request) {
	m := s.slos(w)
	var x settings.SLO
	if m == nil || !readJSON(w, r, &x, sloFields) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	saved, err := m.Change(ctx, r.PathValue("id"), x)
	s.noteSLO(r, "change-slo", x, err)
	if !sloError(w, err) {
		writeJSON(w, http.StatusOK, saved)
	}
}

func (s *Server) removeSLO(w http.ResponseWriter, r *http.Request) {
	m := s.slos(w)
	if m == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	x, err := m.Remove(ctx, r.PathValue("id"))
	if x.Name == "" {
		x.Name = r.PathValue("id")
	}
	s.noteSLO(r, "remove-slo", x, err)
	if !sloError(w, err) {
		writeJSON(w, http.StatusOK, map[string]string{"message": "removed " + x.Name})
	}
}

// trySLO measures the SLO in the body once, so admins see its numbers
// before they save it.
func (s *Server) trySLO(w http.ResponseWriter, r *http.Request) {
	m := s.slos(w)
	var x settings.SLO
	if m == nil || !readJSON(w, r, &x, sloFields) {
		return
	}
	res, err := m.Try(r.Context(), x)
	if !sloError(w, err) {
		writeJSON(w, http.StatusOK, res)
	}
}

// sloDashboard gives the SLOs' dashboard, and makes it when it is not
// there.
func (s *Server) sloDashboard(w http.ResponseWriter, r *http.Request) {
	m := s.slos(w)
	if m == nil {
		return
	}
	all := s.dashboards(w)
	if all == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	d, made, err := m.MakeDashboard(ctx, all, r.URL.Query().Get("lang"), userOf(r).Name, false)
	if made || err != nil {
		s.noteDashboard(r, "add-dashboard", d, err)
	}
	if !dashboardError(w, err) {
		writeJSON(w, http.StatusOK, map[string]string{"id": d.ID})
	}
}

// noteSLO adds a change to the SLOs to the audit log, unless it was
// refused before anything was tried, as a bad or unknown SLO is.
func (s *Server) noteSLO(r *http.Request, action string, x settings.SLO, err error) {
	var invalid *settings.InvalidError
	if errors.As(err, &invalid) || errors.Is(err, slo.ErrNotFound) {
		return
	}
	s.note(r, action, "slo/"+x.Name, x.Service, err)
}
