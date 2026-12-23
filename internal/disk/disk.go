// Package disk writes files that a crash, a power cut or a full disk must
// not leave half written.
package disk

import (
	"os"
	"path/filepath"
)

// Replace puts b in the file at path, whole or not at all: it is written
// aside, synced and renamed. Without the sync some file systems keep the
// new name of an empty file when the power goes. Where it fails, nothing
// is left aside, which would hold the last room of a full disk. Two calls
// for one path must not run at once.
func Replace(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	SyncDir(filepath.Dir(path))
	return nil
}

// SyncDir syncs the names in a directory: a file renamed is under its new
// name after a power cut only then. Windows, and some file systems, sync
// no directories; the name is there all the same.
func SyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
