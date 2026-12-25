package main

import (
	"strings"
	"testing"
)

// CR-18: child tools never see NATIVESSO_* variables.
func TestChildEnvironmentDropsNativeSSOVariables(t *testing.T) {
	t.Setenv("NATIVESSO_ENCRYPTION_KEY", "secret")
	t.Setenv("PATH_KEEP_ME", "1")
	for _, entry := range withoutNativeSSOEnv() {
		if strings.HasPrefix(entry, "NATIVESSO_") {
			t.Fatalf("leaked %s", strings.SplitN(entry, "=", 2)[0])
		}
	}
	found := false
	for _, entry := range withoutNativeSSOEnv() {
		found = found || entry == "PATH_KEEP_ME=1"
	}
	if !found {
		t.Error("unrelated variables were dropped")
	}
}
