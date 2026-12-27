package main

import "fmt"

// requiresLocking lists the commands that read or change live state and so must not run where the maintenance lock
// is a no-op.
var requiresLocking = map[string]bool{"server": true, "worker": true, "ldap": true, "radius": true, "blueprint": true, "update": true, "backup": true, "restore": true, "admin": true}

func checkPlatform(command string, supported bool) error {
	if !supported && requiresLocking[command] {
		return fmt.Errorf("%q is not supported on this operating system: file locking and file modes are unavailable, so maintenance cannot be kept apart from a running server. Run NativeSSO on Linux or another Unix", command)
	}
	return nil
}
