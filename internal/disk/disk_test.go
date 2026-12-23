package disk

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.json")
	for _, text := range []string{"one", "a longer one", ""} {
		// What a crash left aside is no part of it.
		if err := os.WriteFile(path+".tmp", []byte("half of something longer"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Replace(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != text {
			t.Errorf("%q %v", b, err)
		}
	}
	// What cannot take its place, as a directory is there, leaves nothing
	// aside.
	taken := filepath.Join(dir, "taken")
	if err := os.MkdirAll(filepath.Join(taken, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Replace(taken, []byte("x"), 0o600); err == nil {
		t.Error("a directory was replaced")
	}
	if err := Replace(filepath.Join(dir, "none", "a"), nil, 0o600); err == nil {
		t.Error("written into no directory")
	}
	if es, _ := os.ReadDir(dir); len(es) != 2 {
		t.Errorf("left: %v", es)
	}
}
