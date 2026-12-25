package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n.env")
	content := "# comment\n\nNATIVESSO_TEST_A=plain\nexport NATIVESSO_TEST_B=\"quoted value\"\nNATIVESSO_TEST_C='single'\nNATIVESSO_TEST_D=has=equals\nNATIVESSO_TEST_E=fromfile\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NATIVESSO_TEST_E", "already-set")
	for _, k := range []string{"A", "B", "C", "D"} {
		os.Unsetenv("NATIVESSO_TEST_" + k)
		t.Cleanup(func(k string) func() { return func() { os.Unsetenv("NATIVESSO_TEST_" + k) } }(k))
	}
	n, err := LoadEnvFile(path)
	if err != nil || n != 4 {
		t.Fatalf("loaded %d: %v", n, err)
	}
	for k, want := range map[string]string{"A": "plain", "B": "quoted value", "C": "single", "D": "has=equals", "E": "already-set"} {
		if got := os.Getenv("NATIVESSO_TEST_" + k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.env")
	os.WriteFile(bad, []byte("not a pair\n"), 0o600)
	if _, err = LoadEnvFile(bad); err == nil {
		t.Error("accepted a malformed line")
	}
	if _, err = LoadEnvFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing file must be an error")
	}
}

// C-9: only NATIVESSO_* names are loaded, and a file others can write is refused.
func TestEnvFileIgnoresForeignNamesAndRefusesWritableFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n.env")
	if err := os.WriteFile(path, []byte("LD_PRELOAD=/tmp/evil.so\nPGSSLKEY=/tmp/k\nNATIVESSO_TEST_F=ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv("NATIVESSO_TEST_F")
	os.Unsetenv("LD_PRELOAD")
	os.Unsetenv("PGSSLKEY")
	t.Cleanup(func() { os.Unsetenv("NATIVESSO_TEST_F") })
	n, err := LoadEnvFile(path)
	if err != nil || n != 1 || os.Getenv("NATIVESSO_TEST_F") != "ok" {
		t.Fatalf("loaded %d: %v", n, err)
	}
	if os.Getenv("LD_PRELOAD") != "" || os.Getenv("PGSSLKEY") != "" {
		t.Error("a foreign variable was set from the file")
	}
	if err = os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadEnvFile(path); err == nil {
		t.Error("a world-writable file was loaded")
	}
}

func TestUpgradeEnvFileAddsOnlyMissingSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n.env")
	if err := os.WriteFile(path, []byte("NATIVESSO_ISSUER=https://sso.example.com\nNATIVESSO_RADIUS_ENABLED=false\n# NATIVESSO_ALLOW_PRIVATE_EGRESS=true"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, err := UpgradeEnvFile(path, UpgradeSettings(true, true))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(added, ",") != "NATIVESSO_LDAP_ENABLED,NATIVESSO_ALLOW_PRIVATE_EGRESS" {
		t.Fatalf("added %v", added)
	}
	data, _ := os.ReadFile(path)
	text := string(data)
	for _, want := range []string{"NATIVESSO_ISSUER=https://sso.example.com\n", "NATIVESSO_RADIUS_ENABLED=false\n", "\nNATIVESSO_LDAP_ENABLED=true\n", "\nNATIVESSO_ALLOW_PRIVATE_EGRESS=false\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "RADIUS_ENABLED=true") {
		t.Error("an existing value was overridden")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	if strings.Contains(text, "ALLOW_INSECURE") {
		t.Error("the upgrade must never add the insecure-database opt-in")
	}
	if again, err := UpgradeEnvFile(path, UpgradeSettings(true, true)); err != nil || len(again) != 0 {
		t.Errorf("second run added %v %v", again, err)
	}
	if err = os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err = UpgradeEnvFile(path, UpgradeSettings(false, false)); err == nil {
		t.Error("a writable file was modified")
	}
}
