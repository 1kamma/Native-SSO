//go:build !unix

package update

import "os"

// lockExclusive is a no-op where flock is unavailable (Windows builds, used for development and tests only).
func lockExclusive(f *os.File) error { return nil }
