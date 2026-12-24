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
	oldAdmin, oldPackage := adminUnitDir, packageUnitDirs
	adminUnitDir, packageUnitDirs = dir, nil
	t.Cleanup(func() { adminUnitDir, packageUnitDirs = oldAdmin, oldPackage })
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

// R-15: a packaged unit that was never enabled is not an installed role; an enabled one is.
func TestPackagedUnitCountsOnlyWhenEnabled(t *testing.T) {
	admin, pkg := t.TempDir(), t.TempDir()
	oldAdmin, oldPackage := adminUnitDir, packageUnitDirs
	adminUnitDir, packageUnitDirs = admin, []string{pkg}
	t.Cleanup(func() { adminUnitDir, packageUnitDirs = oldAdmin, oldPackage })
	unit := pkg + "/nativesso-ldap.service"
	if err := os.WriteFile(unit, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if installed("ldap") {
		t.Fatal("a packaged unit that was never enabled counts as installed")
	}
	if err := os.MkdirAll(admin+"/multi-user.target.wants", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(unit, admin+"/multi-user.target.wants/nativesso-ldap.service"); err != nil {
		t.Fatal(err)
	}
	if !installed("ldap") {
		t.Error("an enabled packaged unit does not count")
	}
	if installed("radius") {
		t.Error("a role with no unit counts")
	}
}
