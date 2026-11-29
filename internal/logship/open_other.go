//go:build !windows

package logship

import "os"

// openShared opens a file to read; elsewhere than on Windows, holding it
// open keeps no one from renaming or deleting it.
func openShared(path string) (*os.File, error) { return os.Open(path) }
