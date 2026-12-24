//go:build unix

package store

import (
	"os"
	"syscall"
)

// lockFile takes an advisory lock on f without waiting; shared or exclusive.
func lockFile(f *os.File, exclusive bool) error {
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	return syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
}
