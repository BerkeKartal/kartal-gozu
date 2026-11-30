package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A project's webhooks are its admins', and the registry's.
func TestRegistryWebhooks(t *testing.T) {
	e := newRegEnv(t)
	for _, p := range []string{"team-a", "team-b"} {
		if code, b := e.call("POST", "/api/v1/registry/projects", bossTok, `{"name":"`+p+`"}`); code != 201 {
			t.Fatalf("make %s: %d %s", p, code, b)
		}
	}
	got := make(chan http.Header, 4)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
	}))
	defer sink.Close()
	in := `{"name":"Image Updater","url":"` + sink.URL + `/webhook?type=harbor","format":"harbor","events":["PUSH_ARTIFACT"],
		"headers":[{"name":"Authorization","value":"the-secret"}]}`
	for _, tok := range []string{regTeamTok, regViewTok, clusterTok, ""} {
		if code, _ := e.call("POST", "/api/v1/registry/projects/team-a/webhooks", tok, in); code != 403 && code != 401 {
			t.Errorf("%q added a webhook: %d", tok, code)
		}
		if code, _ := e.call("GET", "/api/v1/registry/projects/team-a/webhooks", tok, ""); code != 403 && code != 401 {
			t.Errorf("%q listed the webhooks: %d", tok, code)
		}
	}
	code, b := e.call("POST", "/api/v1/registry/projects/team-a/webhooks", regLeadTok, in)
	var w struct {
		ID      string
		Target  string
		Headers []struct{ Name string }
		By      string
	}
	if json.Unmarshal(b, &w); code != 201 || w.ID == "" || w.By != "lead" || strings.Contains(string(b), "the-secret") ||
		w.Target != sink.URL+"/webhook?type=…" || len(w.Headers) != 1 {
		t.Fatalf("the project's admin adds one: %d %s", code, b)
	}
	if code, b := e.call("POST", "/api/v1/registry/projects/team-a/webhooks/"+w.ID+"/test", regLeadTok, ""); code != 200 || !strings.Contains(string(b), `"status":"ok"`) {
		t.Fatalf("a test: %d %s", code, b)
	}
	if h := <-got; h.Get("Authorization") != "the-secret" || h.Get("X-Kartal-Event") != "PUSH_ARTIFACT" {
		t.Errorf("what the test sent: %v", h)
	}
	if code, b := e.call("GET", "/api/v1/registry/projects/team-a/webhooks/"+w.ID+"/deliveries", regLeadTok, ""); code != 200 || !strings.Contains(string(b), `"test":true`) {
		t.Errorf("the deliveries: %d %s", code, b)
	}
	if code, b := e.call("PUT", "/api/v1/registry/projects/team-a/webhooks/"+w.ID, bossTok,
		`{"name":"Image Updater","format":"harbor","events":["PUSH_ARTIFACT","DELETE_ARTIFACT"],"headers":[{"name":"Authorization"}]}`); code != 200 ||
		!strings.Contains(string(b), "DELETE_ARTIFACT") {
		t.Errorf("the registry's admin changes it: %d %s", code, b)
	}
	if code, b := e.call("PUT", "/api/v1/registry/projects/team-a/webhooks/"+w.ID, regLeadTok, `{"name":"x","format":"jenkins","events":["PUSH_ARTIFACT"]}`); code != 400 {
		t.Errorf("a format there is not: %d %s", code, b)
	}
	if code, _ := e.call("PUT", "/api/v1/registry/projects/team-a/webhooks/"+w.ID, regLeadTok, `not json`); code != 400 {
		t.Errorf("a body that is not JSON: %d", code)
	}
	// Under a project of its admin's, a webhook of another is not there; and
	// the other project is not the admin's.
	if code, _ := e.call("DELETE", "/api/v1/registry/projects/team-b/webhooks/"+w.ID, bossTok, ""); code != 404 {
		t.Errorf("deleting it under team-b: %d", code)
	}
	if code, _ := e.call("GET", "/api/v1/registry/projects/team-b/webhooks", regLeadTok, ""); code != 403 {
		t.Errorf("team-a's admin listed team-b's webhooks: %d", code)
	}
	if code, _ := e.call("DELETE", "/api/v1/registry/projects/team-a/webhooks/"+w.ID, regLeadTok, ""); code != 204 {
		t.Errorf("deleting: %d", code)
	}
	if code, b := e.call("GET", "/api/v1/registry/projects/team-a/webhooks", regLeadTok, ""); code != 200 || string(b) != "[]\n" {
		t.Errorf("after: %d %q", code, b)
	}
}
