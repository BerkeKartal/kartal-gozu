package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BerkeKartal/kartal-gozu/internal/alert"
	"github.com/BerkeKartal/kartal-gozu/internal/guard"
	"github.com/BerkeKartal/kartal-gozu/internal/protocol"
	"github.com/BerkeKartal/kartal-gozu/internal/registry"
	"github.com/BerkeKartal/kartal-gozu/internal/registry/meta"
)

// The image registry's problems become alerts, notified as any other: it
// cannot be reached, it cannot save its metadata, a job of it failed, its
// blobs are damaged, a project is near its quota, an image that runs has
// critical vulnerabilities.

// registryWatchEvery is how often the server looks at the registry.
const registryWatchEvery = time.Minute

// lastAlerts keeps what each look at the registry last found: a look that
// fails once (a timeout, a restart) keeps its alerts as they were, rather
// than resolving them and telling of them again a minute later.
type lastAlerts struct {
	mu    sync.Mutex
	found map[string][]alert.Alert
	runs  []runningAlert
}

// runningAlert is an alert about an image that runs in these places.
type runningAlert struct {
	alert.Alert
	places []place
}

// place is a namespace of a cluster.
type place struct{ cluster, namespace string }

// running is of for the images that run: what was last found to run where
// the pods cannot be listed now (unlisted) may well run there still, and is
// kept besides. What is said of the other places counts at once: an agent
// that may not list some pods must not keep them from alerting. What was
// found of a repository of which an unscanned image runs is kept until its
// scan says whether the new build is any better.
func (l *lastAlerts) running(found []runningAlert, unscanned map[string]bool, unlisted func(place) bool, err error) []alert.Alert {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil {
		for _, was := range l.runs {
			i := slices.IndexFunc(found, func(f runningAlert) bool { return f.Object == was.Object })
			if i < 0 && unscanned[was.Object] {
				found = append(found, was)
				continue
			}
			was.places = slices.DeleteFunc(slices.Clone(was.places), func(p place) bool {
				return !unlisted(p) || i >= 0 && slices.Contains(found[i].places, p)
			})
			switch {
			case len(was.places) == 0:
			case i >= 0:
				found[i].places = append(found[i].places, was.places...)
			default:
				found = append(found, was)
			}
		}
		l.runs = found
	}
	out := make([]alert.Alert, len(l.runs))
	for i, r := range l.runs {
		out[i] = r.Alert
	}
	return out
}

// of is what a look found now, or what it last found when it failed.
func (l *lastAlerts) of(look string, found []alert.Alert, err error) []alert.Alert {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.found == nil {
		l.found = map[string][]alert.Alert{}
	}
	if err != nil {
		return l.found[look]
	}
	l.found[look] = found
	return found
}

func (s *Server) watchRegistry(ctx context.Context) {
	t := time.NewTicker(registryWatchEvery)
	defer t.Stop()
	for {
		_ = guard.Do(s.log, "looking at the image registry", func() {
			if s.moduleOn(moduleRegistry) {
				s.cfg.Alerts.ObserveRegistry(s.registryAlerts(ctx), s.now())
			} else {
				// Switched off, it is not watched, and nobody is told of it.
				s.cfg.Alerts.ObserveRegistry(nil, s.now())
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// registryGet reads the registry's admin API as the server itself.
func (s *Server) registryGet(ctx context.Context, path string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(s.cfg.RegistryURL, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.RegistrySecret)
	req.Header.Set(registry.UserHeader, "kartal-server")
	resp, err := s.registryHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s answered %d: %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(v)
}

// registryAlerts are the registry's problems now.
func (s *Server) registryAlerts(ctx context.Context) []alert.Alert {
	const object = "kartal-registry"
	var status struct {
		Problem string `json:"problem"`
		Scanner bool   `json:"scanner"`
	}
	if err := s.registryGet(ctx, "/admin/v1/status", &status); err != nil {
		return []alert.Alert{{Kind: alert.RegistryUnreachable, Severity: "critical", Object: object, Detail: err.Error()}}
	}
	var out []alert.Alert
	if status.Problem != "" {
		out = append(out, alert.Alert{Kind: alert.RegistryMetadata, Severity: "critical", Object: object, Detail: status.Problem})
	}
	var projects []meta.ProjectInfo
	err := s.registryGet(ctx, "/admin/v1/projects", &projects)
	var quota []alert.Alert
	there := map[string]bool{"": true} // the projects, and the jobs of none
	for _, p := range projects {
		there[p.Name] = true
	}
	projectsKnown := err == nil
	for _, p := range projects {
		if p.Quota <= 0 || p.Size*100 < p.Quota*90 {
			continue
		}
		sev := "warning"
		if p.Size >= p.Quota {
			sev = "critical"
		}
		quota = append(quota, alert.Alert{Kind: alert.RegistryQuota, Severity: sev, Object: p.Name,
			Detail: fmt.Sprintf("%s of %s (%d%%)", meta.HumanBytes(p.Size), meta.HumanBytes(p.Quota), p.Size*100/p.Quota)})
	}
	out = append(out, s.regAlerts.of("quota", quota, err)...)
	// The blob stores: full, or in trouble.
	var stores []registry.StoreView
	err = s.registryGet(ctx, "/admin/v1/stores", &stores)
	var storeAlerts []alert.Alert
	for _, st := range stores {
		if st.Problem != "" {
			storeAlerts = append(storeAlerts, alert.Alert{Kind: alert.RegistryStoreProblem, Severity: "critical", Object: st.Name, Detail: st.Problem})
		}
		if st.Quota > 0 && st.Size*100 >= st.Quota*90 {
			sev := "warning"
			if st.Size >= st.Quota {
				sev = "critical"
			}
			storeAlerts = append(storeAlerts, alert.Alert{Kind: alert.RegistryStoreFull, Severity: sev, Object: st.Name,
				Detail: fmt.Sprintf("%s of %s (%d%%)", meta.HumanBytes(st.Size), meta.HumanBytes(st.Quota), st.Size*100/st.Quota)})
		}
	}
	out = append(out, s.regAlerts.of("stores", storeAlerts, err)...)
	var jobs struct {
		Jobs []meta.Job `json:"jobs"`
	}
	err = s.registryGet(ctx, "/admin/v1/jobs?limit=1000&brief=true", &jobs)
	var rules []struct {
		ID      string `json:"id"`
		Cron    string `json:"cron"`
		Enabled bool   `json:"enabled"`
	}
	if err == nil && slices.ContainsFunc(jobs.Jobs, func(j meta.Job) bool { return j.Rule != "" }) {
		err = s.registryGet(ctx, "/admin/v1/rules", &rules)
	}
	// Nobody can put right what is no longer there: a job of a project or a
	// rule that was deleted, of a rule whose schedule was switched off, a
	// scan where there is no scanner. Its alert would stay for good.
	over := func(j meta.Job) bool {
		if projectsKnown && !there[j.Project] || j.Kind == registry.JobScan && !status.Scanner {
			return true
		}
		if j.Rule == "" {
			return false
		}
		for _, r := range rules {
			if r.ID == j.Rule {
				return r.Cron != "" && !r.Enabled
			}
		}
		return true
	}
	var failed []alert.Alert
	if err == nil {
		// What counts is how each kind of job, of each project, last ended;
		// a dry run did nothing, whatever it says.
		seen := map[string]bool{}
		for _, j := range jobs.Jobs {
			key := j.Kind + "\x00" + j.Project + "\x00" + j.Rule
			if j.Status == meta.JobRunning || j.DryRun || seen[key] || over(j) {
				continue
			}
			seen[key] = true
			what := j.Kind
			switch {
			case j.RuleName != "":
				what += " " + j.RuleName
			case j.Project != "":
				what += " of " + j.Project
			}
			if j.Status == meta.JobFailed {
				failed = append(failed, alert.Alert{Kind: alert.RegistryJobFailed, Severity: "warning", Object: what, Detail: j.Error})
			}
			switch {
			case j.Alarm != "" && j.Kind == registry.JobVerify:
				failed = append(failed, alert.Alert{Kind: alert.RegistryDamaged, Severity: "critical", Object: object, Detail: j.Alarm})
			case j.Alarm != "":
				failed = append(failed, alert.Alert{Kind: alert.RegistryJobFailed, Severity: "warning", Object: what, Detail: j.Alarm})
			}
		}
	}
	out = append(out, s.regAlerts.of("jobs", failed, err)...)
	// What runs with critical vulnerabilities, where images are scanned.
	if status.Scanner {
		clusters := map[string]*protocol.Snapshot{}
		for _, c := range s.st.Clusters() {
			clusters[c.Name] = c.Snapshot
		}
		unlisted := func(p place) bool {
			snap := clusters[p.cluster]
			return snap != nil && snap.MissedIn(p.namespace, "pods")
		}
		vuln, unscanned, err := s.vulnerableRunningAlerts(ctx)
		out = append(out, s.regAlerts.running(vuln, unscanned, unlisted, err)...)
	}
	return out
}
