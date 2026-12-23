package alert

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The server saves the alerts on its way out, whatever its timer is doing:
// two at once must not write into each other's file.
func TestSaveTwiceAtOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.json")
	m := NewManager(time.Minute, nil)
	if err := m.Restore(path, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 40 {
				m.mu.Lock()
				m.recent = []Alert{{Kind: "URLDown", Detail: strings.Repeat("x", (g*i%7)*3000)}}
				m.changed = true
				m.mu.Unlock()
				if err := m.Save(); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var k kept
	if err := json.Unmarshal(b, &k); err != nil {
		t.Fatal(err)
	}
	if len(k.Recent) != 1 || k.Recent[0].Detail != m.recent[0].Detail {
		t.Error("the file does not hold what was there last")
	}
}
