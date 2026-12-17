package ui

import (
	"strings"
	"testing"

	"github.com/BerkeKartal/kartal-gozu/internal/appscan"
)

// Every check of the app scan has its words on the page, in English as the
// agent says them (the page adds the agent's title to its own when the two
// differ), in Turkish, and a word on what to do.
func TestAppChecksHaveTheirWords(t *testing.T) {
	page := string(assets["app.js"].body)
	if page == "" {
		t.Fatal("no app.js")
	}
	quote := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	for check, title := range appscan.Titles {
		if want := "'appCheck." + check + "': '" + quote.Replace(title) + "'"; !strings.Contains(page, want) {
			t.Errorf("app.js lacks %s", want)
		}
		for _, key := range []string{"'appCheck." + check + "': ", "'appHelp." + check + "': "} {
			if n := strings.Count(page, key); n != 2 {
				t.Errorf("app.js has %s %d times, not once in English and once in Turkish", key, n)
			}
		}
	}
}
