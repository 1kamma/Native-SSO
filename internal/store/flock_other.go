//go:build !unix

package store

import "os"

// lockFile is a no-op where flock is unavailable (Windows builds, used for development and tests only): the
// maintenance lock then does not exclude other NativeSSO processes on that platform.
func lockFile(f *os.File, exclusive bool) error { return nil }
