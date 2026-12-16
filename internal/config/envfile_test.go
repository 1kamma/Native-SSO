package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n.env")
	content := "# comment\n\nNATIVESSO_TEST_A=plain\nexport NATIVESSO_TEST_B=\"quoted value\"\nNATIVESSO_TEST_C='single'\nNATIVESSO_TEST_D=has=equals\nNATIVESSO_TEST_E=fromfile\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { t.Fatal(err) }
	t.Setenv("NATIVESSO_TEST_E", "already-set")
	for _, k := range []string{"A", "B", "C", "D"} { os.Unsetenv("NATIVESSO_TEST_" + k); t.Cleanup(func(k string) func() { return func() { os.Unsetenv("NATIVESSO_TEST_" + k) } }(k)) }
	n, err := LoadEnvFile(path)
	if err != nil || n != 4 { t.Fatalf("loaded %d: %v", n, err) }
	for k, want := range map[string]string{"A": "plain", "B": "quoted value", "C": "single", "D": "has=equals", "E": "already-set"} {
		if got := os.Getenv("NATIVESSO_TEST_" + k); got != want { t.Errorf("%s = %q, want %q", k, got, want) }
	}
	bad := filepath.Join(t.TempDir(), "bad.env")
	os.WriteFile(bad, []byte("not a pair\n"), 0o600)
	if _, err = LoadEnvFile(bad); err == nil { t.Error("accepted a malformed line") }
	if _, err = LoadEnvFile(filepath.Join(t.TempDir(), "missing")); err == nil { t.Error("a missing file must be an error") }
}
