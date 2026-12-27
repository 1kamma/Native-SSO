package main

import "testing"

func TestCheckPlatformRefusesLiveCommandsWithoutLocking(t *testing.T) {
	for _, c := range []string{"server", "worker", "backup", "restore", "admin", "update"} {
		if checkPlatform(c, false) == nil {
			t.Errorf("%s was allowed without locking", c)
		}
		if err := checkPlatform(c, true); err != nil {
			t.Errorf("%s refused on a supported platform: %v", c, err)
		}
	}
	for _, c := range []string{"version", "setup", "migrate-env", "backup-verify"} {
		if err := checkPlatform(c, false); err != nil {
			t.Errorf("%s must work anywhere: %v", c, err)
		}
	}
}
