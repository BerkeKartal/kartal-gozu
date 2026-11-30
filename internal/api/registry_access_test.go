package api

import (
	"encoding/json"
	"testing"
)

// The registry's access log: a project's people see its own, the
// registry's admins everyone's.
func TestRegistryAccessLog(t *testing.T) {
	e := newRegEnv(t)
	for _, p := range []string{"team-a", "team-b"} {
		if code, b := e.call("POST", "/api/v1/registry/projects", bossTok, `{"name":"`+p+`"}`); code != 201 {
			t.Fatalf("make %s: %d %s", p, code, b)
		}
	}
	for _, c := range []struct {
		tok, query string
		want       int
	}{
		{regViewTok, "?project=team-a&action=pull", 200},
		{regTeamTok, "?project=team-a&q=containerd", 200},
		{regViewTok, "?project=team-b", 403},
		{regViewTok, "", 403},
		{regLeadTok, "", 403},
		{clusterTok, "?project=team-a", 403},
		{"", "?project=team-a", 401},
		{bossTok, "", 200},
		{bossTok, "?action=steal", 400},
	} {
		code, b := e.call("GET", "/api/v1/registry/access"+c.query, c.tok, "")
		if code != c.want {
			t.Errorf("%q %s: %d %s", c.tok, c.query, code, b)
			continue
		}
		if code == 200 {
			var p struct {
				Entries []map[string]any `json:"entries"`
			}
			if err := json.Unmarshal(b, &p); err != nil || p.Entries == nil {
				t.Errorf("%q %s: %s", c.tok, c.query, b)
			}
		}
	}
}
