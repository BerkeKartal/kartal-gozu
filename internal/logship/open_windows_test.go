//go:build windows

package logship

import (
	"os"
	"path/filepath"
	"testing"
)

// A file being followed can still be rotated by the program writing it.
func TestOpenSharedLetsTheFileBeRenamed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.log")
	os.WriteFile(path, []byte("one\n"), 0o644)
	f, err := openShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatalf("renaming a file being read: %v", err)
	}
	b := make([]byte, 4)
	if n, _ := f.ReadAt(b, 0); string(b[:n]) != "one\n" {
		t.Errorf("read %q", b[:n])
	}
}
