//go:build unix

package logship

import (
	"os"
	"strconv"
	"syscall"
)

// fileID tells a file apart from the one that takes its name when it is
// rotated: its device and inode.
func fileID(fi os.FileInfo) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(uint64(st.Ino), 10)
	}
	return ""
}
