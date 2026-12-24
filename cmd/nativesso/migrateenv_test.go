package main

import (
	"os"
	"testing"
)

// R-4: an unset role setting does not silently disable a role whose service is installed.
func TestRoleEnabledWithoutTheSetting(t *testing.T) {
	const name = "NATIVESSO_TEST_ROLE_ENABLED"
	os.Unsetenv(name)
	if roleEnabled(name, false, "no-such-role-xyz") {
		t.Error("a role with no service and no setting started")
	}
	t.Setenv(name, "false")
	if roleEnabled(name, false, "no-such-role-xyz") {
		t.Error("an explicit false was ignored")
	}
	if !roleEnabled(name, true, "no-such-role-xyz") {
		t.Error("an explicit true was ignored")
	}
	// the service is installed but the variable is unset: start, with a warning
	dir := t.TempDir()
	old := unitDirs
	unitDirs = []string{dir}
	t.Cleanup(func() { unitDirs = old })
	if err := os.WriteFile(dir+"/nativesso-testrole.service", []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv(name)
	if !roleEnabled(name, false, "testrole") {
		t.Error("an installed role was disabled by a missing setting")
	}
	t.Setenv(name, "false")
	if roleEnabled(name, false, "testrole") {
		t.Error("an explicit false did not win over the installed service")
	}
	if !installed("testrole") || installed("other") {
		t.Error("unit detection is wrong")
	}
}
