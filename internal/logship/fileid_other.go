//go:build !unix

package logship

import "os"

// fileID is empty where a file's identity is not at hand by its name, as
// on Windows: a rotation is still seen while the file is open
// (os.SameFile), and a cut by its size.
func fileID(os.FileInfo) string { return "" }
