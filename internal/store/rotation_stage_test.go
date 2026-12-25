package store

import (
	"os"
	"path/filepath"
	"testing"
)

// CR-10: a symlink planted at the staging path must not be followed.
func TestWriteStagedFileDoesNotFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "key.rotating")
	if err := os.Symlink(victim, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := writeStagedFile(link, []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "keep" {
		t.Errorf("the symlink target was overwritten: %q", got)
	}
	if got, _ := os.ReadFile(link); string(got) != "sealed" {
		t.Errorf("staged content %q", got)
	}
}
