//go:build unix

package config

import (
	"os"
	"syscall"
)

// keepOwner gives the replacement file the owner of the original (best effort: only root can).
func keepOwner(f *os.File, info os.FileInfo) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(st.Uid), int(st.Gid))
	}
}
