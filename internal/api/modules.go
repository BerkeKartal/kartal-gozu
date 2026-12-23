package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/auth"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/store"
)

// Modules are parts of the server that admins switch on and off in the
// UI. The image registry and the log store are programs of their own,
// which the environment sets up; switched off, the server stops showing,
// watching and managing them, and what others rely on goes on: nodes and
// CI still sign in to the registry, and the logs are still stored.
const (
	moduleRegistry = "registry"
	moduleLogs     = "logs"
	// ModuleDatabases and ModuleBuckets are named for the demo to switch
	// them on.
	ModuleDatabases = "databases"
	ModuleBuckets   = "buckets"
)

type module struct {
	name string
	// on is whether it is, until an admin says otherwise.
	on bool
	// installed tells whether the server was set up with it.
	installed func(*Server) bool
}

// The registry and the logs are on where they are installed, as they were
// before they could be switched. The databases change clusters (CronJobs),
// and the buckets' files leave them: both wait for an admin.
var modules = []module{
	{moduleRegistry, true, func(s *Server) bool { return s.cfg.RegistryURL != "" }},
	{moduleLogs, true, func(s *Server) bool { return s.cfg.LogsURL != "" }},
	{ModuleDatabases, false, func(s *Server) bool { return s.cfg.Databases != nil }},
	{ModuleBuckets, false, func(s *Server) bool { return s.cfg.Buckets != nil }},
}

// moduleAgents is what an agent says it can do for a module that needs it
// to.
var moduleAgents = map[string]string{ModuleDatabases: protocol.CapabilityDatabases, ModuleBuckets: protocol.CapabilityBuckets}

// moduleOn tells whether a module is installed and switched on.
func (s *Server) moduleOn(name string) bool {
	i := slices.IndexFunc(modules, func(m module) bool { return m.name == name })
	if i < 0 || !modules[i].installed(s) {
		return false
	}
	if s.cfg.Settings != nil {
		if on, set := s.cfg.Settings.Module(name); set {
			return on
		}
	}
	return modules[i].on
}

func (s *Server) routeModules(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/modules", s.requireEverywhere(auth.Admin, s.moduleList))
	mux.HandleFunc("PUT /api/v1/modules/{name}", s.requireEverywhere(auth.Admin, s.moduleSwitch))
}

// moduleOf is the module that a request is to, if it is to one. What the
// registry itself asks the server is not: who signs in to it, so that
// nodes and CI go on pulling and pushing; which images run, which keeps
// them from being deleted; and what happened in it, for the audit log.
func moduleOf(r *http.Request) string {
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v1/")
	if !ok {
		return ""
	}
	parts := strings.Split(path, "/")
	switch parts[0] {
	case "registry":
		if len(parts) == 2 && (parts[1] == "authorize" || parts[1] == "running" || parts[1] == "events" && r.Method == http.MethodPost) {
			return ""
		}
		return moduleRegistry
	case "logs":
		return moduleLogs
	case "databases":
		return ModuleDatabases
	case "buckets", "downloads":
		return ModuleBuckets
	case "clusters":
		if len(parts) > 2 && (parts[2] == ModuleDatabases || parts[2] == ModuleBuckets) {
			return parts[2]
		}
	}
	return ""
}

// modulesOnly answers for the modules that are switched off.
func (s *Server) modulesOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := moduleOf(r)
		if name == "" || s.moduleOn(name) {
			next.ServeHTTP(w, r)
			return
		}
		for _, m := range modules {
			if m.name == name && !m.installed(s) {
				writeError(w, http.StatusNotFound, "this server has no "+name+" module")
				return
			}
		}
		writeError(w, http.StatusNotFound, "the "+name+" module is switched off; an admin of everything switches it on")
	})
}

type moduleView struct {
	Name      string `json:"name"`
	On        bool   `json:"on"`
	Installed bool   `json:"installed"`
	// Clusters are those whose agents are set up for it, for a module that
	// needs them; All is how many there are.
	Clusters []string `json:"clusters,omitempty"`
	All      int      `json:"all,omitempty"`
}

type modulesView struct {
	Modules []moduleView `json:"modules"`
	// Where says where the switches are kept (empty: in memory).
	Where string `json:"where"`
}

func (s *Server) moduleViews() modulesView {
	v := modulesView{Modules: []moduleView{}}
	if s.cfg.Settings != nil {
		v.Where = s.cfg.Settings.Where()
	}
	for _, m := range modules {
		x := moduleView{Name: m.name, On: s.moduleOn(m.name), Installed: m.installed(s)}
		if needs := moduleAgents[m.name]; needs != "" {
			for _, ci := range s.st.Clusters() {
				x.All++
				if capable(ci, needs) {
					x.Clusters = append(x.Clusters, ci.Name)
				}
			}
		}
		v.Modules = append(v.Modules, x)
	}
	return v
}

// capable tells whether a cluster's agent said it can do something.
func capable(ci store.ClusterInfo, what string) bool {
	return ci.Snapshot != nil && slices.Contains(ci.Snapshot.Capabilities, what)
}

func (s *Server) moduleList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.moduleViews())
}

func (s *Server) moduleSwitch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On *bool `json:"on"`
	}
	if !readJSON(w, r, &body, `{"on": true|false}`) {
		return
	}
	if body.On == nil {
		writeError(w, http.StatusBadRequest, `body must be {"on": true|false}`)
		return
	}
	name := r.PathValue("name")
	i := slices.IndexFunc(modules, func(m module) bool { return m.name == name })
	if i < 0 || s.cfg.Settings == nil {
		writeError(w, http.StatusNotFound, "no such module")
		return
	}
	if !modules[i].installed(s) {
		writeError(w, http.StatusConflict, "the "+name+" module is not installed: the server's environment sets it up")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := s.cfg.Settings.SetModule(ctx, name, *body.On)
	action := "module-off"
	if *body.On {
		action = "module-on"
	}
	s.note(r, action, name, "", err)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the switch could not be saved: "+err.Error())
		return
	}
	switch name {
	case ModuleDatabases:
		s.databasesSwitched(*body.On)
	case ModuleBuckets:
		s.scheduleBuckets(s.now())
	}
	writeJSON(w, http.StatusOK, s.moduleViews())
}
