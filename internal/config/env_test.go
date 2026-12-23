package config

import (
	"strings"
	"testing"
)

func TestAgentTokens(t *testing.T) {
	tokens, clusters, err := AgentTokens("demo=aaaaaaaaaaaaaaaa1,\n# yorum satiri\nlocal = bbbbbbbbbbbbbbbb2\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(clusters) != 2 || tokens["aaaaaaaaaaaaaaaa1"] != "demo" || tokens["bbbbbbbbbbbbbbbb2"] != "local" {
		t.Fatalf("tokens=%v clusters=%v", tokens, clusters)
	}

	bad := map[string]string{
		"no separator":  "demo",
		"short token":   "demo=short",
		"shared token":  "a=aaaaaaaaaaaaaaaa1,b=aaaaaaaaaaaaaaaa1",
		"cluster twice": "a=aaaaaaaaaaaaaaaa1,a=bbbbbbbbbbbbbbbb2",
		"empty cluster": "=aaaaaaaaaaaaaaaa1",
	}
	for name, raw := range bad {
		if _, _, err := AgentTokens(raw); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSecretSources(t *testing.T) {
	t.Setenv("KARTAL_X", "direct")
	if v, err := Secret("KARTAL_X"); err != nil || v != "direct" {
		t.Fatalf("v=%q err=%v", v, err)
	}
	t.Setenv("KARTAL_X_FILE", "/does/not/matter")
	if _, err := Secret("KARTAL_X"); err == nil {
		t.Fatal("expected an error when both KEY and KEY_FILE are set")
	}
}

// An entry that cannot be read is a token written wrong: the error, which is
// logged, must not have it.
func TestAgentTokensErrorsHideTokens(t *testing.T) {
	const token = "c2VjcmV0LXRva2Vu"
	for _, raw := range []string{token, "demo:" + token, "=" + token, token + "=", token + "==", "a=aaaaaaaaaaaaaaaa1\n" + token} {
		_, _, err := AgentTokens(raw)
		if err == nil {
			t.Errorf("%q: expected an error", raw)
		} else if strings.Contains(err.Error(), token) {
			t.Errorf("the error has the token: %v", err)
		}
	}
	if _, _, err := AgentTokens("a=aaaaaaaaaaaaaaaa1,b"); err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Errorf("the error does not tell which entry: %v", err)
	}
}

func TestNumber(t *testing.T) {
	for v, ok := range map[string]bool{"": true, "0.5": true, "1": true, "-1": false, "11": false, "x": false, "NaN": false, "Inf": false} {
		t.Setenv("KARTAL_X", v)
		if n, err := Number("KARTAL_X", 2, 0, 10); (err == nil) != ok || (v == "" && n != 2) {
			t.Errorf("%q: %v %v", v, n, err)
		}
	}
}
