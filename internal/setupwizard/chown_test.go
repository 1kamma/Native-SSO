package setupwizard

import (
	"path/filepath"
	"testing"
)

// CR-11: only a directory the wizard created (or the service's own state directory) may be chowned.
func TestOwnsDirectoryOnlyForCreatedOrStateDirectories(t *testing.T) {
	if ownsDirectory("/var/lib") || ownsDirectory("/etc") {
		t.Error("a shared system directory would be chowned")
	}
	if !ownsDirectory("/var/lib/nativesso") {
		t.Error("the service state directory must be chowned")
	}
	dir := filepath.Join(t.TempDir(), "new", "db")
	if err := prepareSQLiteDirectory("file:" + filepath.Join(dir, "n.db")); err != nil {
		t.Fatal(err)
	}
	if !ownsDirectory(dir) {
		t.Error("a directory created by the wizard was not recorded")
	}
	existing := t.TempDir()
	if err := prepareSQLiteDirectory("file:" + filepath.Join(existing, "n.db")); err != nil {
		t.Fatal(err)
	}
	if ownsDirectory(existing) {
		t.Error("a pre-existing directory would be chowned")
	}
}
